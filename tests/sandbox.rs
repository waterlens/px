//! Drives `px __enter-sandbox` on the real kernel, playing the supervisor's
//! part. What has to be observed from inside the sandbox is done by this same
//! test binary: see `inside`.
//!
//! Tests for all platforms come first; then one module for each.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use px::types::{ENTER_SANDBOX, EnvMode, EnvPolicy, Plan};

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
use platform::{Mode, modes};

const ROLE: &str = "PX_TEST_ROLE";
const DIR: &str = "PX_TEST_DIR";
const PORT: &str = "PX_TEST_PORT";
const GREETING: &str = "PX_TEST_GREETING";
const BLOCKED: &str = "PX_TEST_BLOCKED";
const TIMEOUT: Duration = Duration::from_secs(60);
const TRANSFER: usize = 16 << 20;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("px-sandbox-{}-{next}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let removed = fs::remove_dir_all(&self.0);
        assert!(thread::panicking() || removed.is_ok(), "{removed:?}");
    }
}

/// One supervisor: temp dir, plan and a stand-in for mihomo that greets every
/// connection with the way it came in and then echoes.
struct Supervisor {
    mode: Mode,
    /// The target cannot write here.
    dir: TempDir,
    /// Programs and whatever they leave behind.
    work: TempDir,
    plan: Plan,
    #[cfg(target_os = "linux")]
    control: linux::Control,
    /// In px and everything below.
    #[cfg(target_os = "linux")]
    broken_syscall: Option<linux::Broken>,
    #[cfg(target_os = "linux")]
    broken_errno: i32,
}

impl Supervisor {
    fn new(mode: Mode) -> Self {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        thread::spawn(move || {
            for client in tcp.incoming().flatten() {
                thread::spawn(move || echo(&client, &client, "tcp\n"));
            }
        });
        Self::with_proxy(mode, port)
    }

    fn with_proxy(mode: Mode, port: u16) -> Self {
        let dir = TempDir::new();
        #[cfg(target_os = "linux")]
        if mode == Mode::Namespaces {
            let bridge = UnixListener::bind(dir.0.join("bridge.sock")).unwrap();
            thread::spawn(move || {
                for client in bridge.incoming().flatten() {
                    thread::spawn(move || echo(&client, &client, "bridge\n"));
                }
            });
        }
        let env = EnvPolicy {
            mode: EnvMode::Inherit,
            keep: Vec::new(),
            unset_prefixes: Vec::new(),
            timezone: None,
            locale: None,
            set: BTreeMap::new(),
        };
        let plan = Plan {
            port,
            proxy_url: format!("http://127.0.0.1:{port}"),
            no_proxy: "localhost".into(),
            env,
            target_env: BTreeMap::new(),
            allow_tailscale: false,
            allow_ssh: false,
            deny_executables: Vec::new(),
            mask_paths: Vec::new(),
            linux: None,
        };
        Self {
            mode,
            dir,
            work: TempDir::new(),
            plan,
            #[cfg(target_os = "linux")]
            control: linux::Control::Broker,
            #[cfg(target_os = "linux")]
            broken_syscall: None,
            #[cfg(target_os = "linux")]
            broken_errno: libc::EPERM,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.0.join(name)
    }

    fn work_path(&self, name: &str) -> PathBuf {
        self.work.0.join(name)
    }

    fn env(&mut self, name: &str, value: impl Into<String>) -> &mut Self {
        self.plan.target_env.insert(name.into(), value.into());
        self
    }

    /// An executable that leaves `<name>.ran` behind.
    fn program(&self, name: &str) -> PathBuf {
        fs::create_dir_all(self.work_path("bin")).unwrap();
        let path = self.work_path("bin").join(name);
        let marker = self.work_path(&format!("{name}.ran"));
        fs::write(&path, format!("#!/bin/sh\n: > '{}'\n", marker.display())).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn ran(&self, name: &str) -> bool {
        self.work_path(&format!("{name}.ran")).exists()
    }

    fn write_plan(&self, plan: &Plan) {
        fs::write(self.path("plan.json"), serde_json::to_vec(plan).unwrap()).unwrap();
    }

    fn command(&self, program: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_px"));
        command
            .arg0("px")
            .arg(ENTER_SANDBOX)
            .args([&self.dir.0, program, program])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "linux")]
        if let Some(broken) = self.broken_syscall {
            linux::fail_in(&mut command, broken, self.broken_errno);
        }
        command
    }

    /// Start px and wait for the target to end.
    fn run(&self, program: impl AsRef<Path>, args: &[&str]) -> Output {
        // px expects a new temp dir. A leftover would make it fail, and with that
        // hide that it does not fail for the reason a test is about.
        let _ = fs::remove_dir_all(self.path("shim"));
        let _ = fs::remove_dir_all(self.path("empty-dir"));
        let _ = fs::remove_file(self.path("empty-file"));
        platform::run(self, self.command(program.as_ref(), args))
    }

    /// Run a role of `inside` without any proxy variable; it must succeed.
    fn run_inside(&mut self, role: &str) {
        self.env(ROLE, role);
        let dir = self.work.0.to_str().unwrap().to_string();
        self.env(DIR, dir);
        self.env(PORT, self.plan.port.to_string());
        self.env(GREETING, platform::greeting(self.mode));
        let mut args = Vec::new();
        for name in [
            "http_proxy",
            "HTTP_PROXY",
            "https_proxy",
            "HTTPS_PROXY",
            "all_proxy",
            "ALL_PROXY",
            "no_proxy",
            "NO_PROXY",
        ] {
            args.extend(["-u", name]);
        }
        let this = std::env::current_exe().unwrap();
        args.push(this.to_str().unwrap());
        args.extend(INSIDE);
        let output = self.run("/usr/bin/env", &args);
        assert!(
            output.status.success(),
            "{role} in {:?} mode: {}\n{}{}",
            self.mode,
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

const INSIDE: [&str; 5] = [
    "--exact",
    "inside",
    "--ignored",
    "--nocapture",
    "--test-threads=1",
];

fn echo(mut from: impl Read, mut to: impl Write, greeting: &str) {
    if to.write_all(greeting.as_bytes()).is_ok() {
        let _ = io::copy(&mut from, &mut to);
    }
}

/// `wait_with_output` with a time limit.
fn finish(child: Child) -> Output {
    let pid = child.id() as i32;
    let (done, waiting) = mpsc::channel::<()>();
    let watchdog = thread::spawn(move || {
        let timed_out = waiting.recv_timeout(TIMEOUT) == Err(mpsc::RecvTimeoutError::Timeout);
        if timed_out {
            // SAFETY: our own child, not reaped before `done` is dropped.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        timed_out
    });
    let output = child.wait_with_output().unwrap();
    drop(done);
    assert!(
        !watchdog.join().unwrap(),
        "timed out: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn eventually(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// An address of this machine that is not its loopback. Those of tunnels do not
/// count: whoever runs the tunnel may answer instead of the machine itself.
fn lan_address() -> Option<IpAddr> {
    let mut list = std::ptr::null_mut();
    // SAFETY: the list and all it points to are valid until `freeifaddrs`.
    unsafe {
        assert_eq!(libc::getifaddrs(&raw mut list), 0);
        let mut found = None;
        let mut next = list;
        while let Some(interface) = next.as_ref() {
            next = interface.ifa_next;
            let flags = interface.ifa_flags as i32;
            let suitable = flags & libc::IFF_UP != 0
                && flags & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) == 0;
            let Some(address) = interface.ifa_addr.as_ref() else {
                continue;
            };
            if suitable && i32::from(address.sa_family) == libc::AF_INET {
                let address = &*interface.ifa_addr.cast::<libc::sockaddr_in>();
                found = Some(u32::from_be(address.sin_addr.s_addr).into());
                break;
            }
        }
        libc::freeifaddrs(list);
        found.map(IpAddr::V4)
    }
}

/// A listener on `address` that nobody but the tests connects to.
fn reachable_listener(address: (IpAddr, u16)) -> TcpListener {
    let listener = TcpListener::bind(address).unwrap();
    listener.set_nonblocking(true).unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).expect("control connection");
    eventually("the control connection arrives", || {
        listener.accept().is_ok()
    });
    listener
}

#[test]
fn the_proxy_port_is_reachable() {
    for mode in modes() {
        Supervisor::new(mode).run_inside("proxy");
    }
}

#[test]
fn large_transfers_survive_the_bridge() {
    for mode in modes() {
        Supervisor::new(mode).run_inside("transfer");
    }
}

#[test]
fn everything_else_on_the_network_fails() {
    for mode in modes() {
        let mut supervisor = Supervisor::new(mode);
        let proxy_port = supervisor.plan.port;
        let mut blocked = vec![
            "1.1.1.1:443".to_string(),
            format!("1.1.1.1:{proxy_port}"),
            "[2606:4700:4700::1111]:443".to_string(),
        ];
        let mut listeners = Vec::new();
        match lan_address() {
            Some(address) => {
                // Landlock only sees that the second one has the right port. For
                // Seatbelt all addresses of this machine are the same.
                let ports = [0, proxy_port];
                let ports = &ports[..if cfg!(target_os = "macos") { 1 } else { 2 }];
                for &port in ports {
                    let listener = reachable_listener((address, port));
                    blocked.push(listener.local_addr().unwrap().to_string());
                    listeners.push(listener);
                }
            }
            None => eprintln!("SKIPPED: LAN addresses, this machine has none"),
        }
        // Another service on the host's loopback.
        let local = TcpListener::bind("127.0.0.1:0").unwrap();
        local.set_nonblocking(true).unwrap();
        blocked.push(local.local_addr().unwrap().to_string());
        listeners.push(local);

        supervisor.env(BLOCKED, blocked.join(","));
        supervisor.run_inside("blocked");
        for listener in listeners {
            let error = listener.accept().expect_err("the sandbox got through");
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        }
    }
}

#[test]
fn the_temp_dir_is_read_only_for_the_target() {
    let Some(mode) = platform::strictest() else {
        return;
    };
    let supervisor = Supervisor::new(mode);
    let config = supervisor.path("config.yaml");
    fs::write(&config, "original").unwrap();
    let script = r#"
        cat "$0/config.yaml"
        echo changed > "$0/config.yaml"
        echo changed > "/proc/self/root$0/config.yaml"
        rm -rf "$0"
        mkdir "$0/new"
        mv "$0" "$0.moved"
        umount "$0"
        mount -o remount,rw,bind "$0"
        unshare -rm sh -c 'umount "$0"; mount -o remount,rw,bind "$0"; echo changed > "$0/config.yaml"' "$0"
        cd "$0" && echo changed > config.yaml
        exit 0
    "#;
    let args = ["-c", script, supervisor.dir.0.to_str().unwrap()];
    let output = supervisor.run("/bin/sh", &args);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"original");
    assert_eq!(fs::read(&config).unwrap(), b"original");
    let names = fs::read_dir(&supervisor.dir.0).unwrap();
    let mut names: Vec<_> = names.map(|entry| entry.unwrap().file_name()).collect();
    names.sort();
    assert_eq!(names, platform::TEMP_DIR_WITH_CONFIG);
}

#[test]
fn a_denied_target_is_blocked_itself() {
    for mode in modes() {
        let mut supervisor = Supervisor::new(mode);
        let denied = supervisor.program("denied");
        let alias = supervisor.work_path("alias");
        symlink(&denied, &alias).unwrap();
        supervisor.plan.deny_executables = vec![denied.to_str().unwrap().into()];
        for program in [&denied, &alias] {
            let output = supervisor.run(program, &[]);
            let code = output.status.code();
            assert_eq!(code, Some(platform::BLOCKED_EXIT), "{mode:?}: {output:?}");
            assert_eq!(output.stdout, b"", "{mode:?}");
        }
        assert!(!supervisor.ran("denied"), "{mode:?}");
    }
}

#[test]
fn unix_sockets_work_except_for_resolvers() {
    for mode in modes() {
        Supervisor::new(mode).run_inside("unix");
    }
}

#[test]
fn terminals_work() {
    for mode in modes() {
        Supervisor::new(mode).run_inside("terminal");
    }
}

#[test]
fn the_target_has_no_unexpected_children() {
    for mode in modes() {
        Supervisor::new(mode).run_inside("children");
    }
}

#[test]
fn files_outside_the_temp_dir_are_not_isolated() {
    // On another filesystem than the temp dir on most machines.
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("px-{}", std::process::id()));
    for mode in modes() {
        fs::write(&file, "before\n").unwrap();
        let output = Supervisor::new(mode).run(
            "/bin/sh",
            &[
                "-c",
                r#"cat "$0" && echo after > "$0" && mv "$0" "$0.2" && mv "$0.2" "$0" && head -c1 /etc/passwd > /dev/null"#,
                file.to_str().unwrap(),
            ],
        );
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"before\n");
        assert_eq!(fs::read(&file).unwrap(), b"after\n");
    }
    let _ = fs::remove_file(file);
}

#[test]
fn exit_codes_and_arguments_pass_through() {
    for mode in modes() {
        let supervisor = Supervisor::new(mode);
        let args = ["-c", r#"printf '%s|' "$@"; exit 7"#, "sh", "--", "-n", ""];
        let output = supervisor.run("/bin/sh", &args);
        assert_eq!(output.stdout, b"--|-n||");
        assert_eq!(output.status.code(), Some(7));
        assert!(!supervisor.path("plan.json").exists());

        let output = supervisor.run("/px/no/such/program", &[]);
        assert_eq!(output.status.code(), Some(127));
        assert_eq!(output.stdout, b"");
    }
}

#[test]
fn denied_executables_are_blocked_by_absolute_path() {
    let Some(mode) = platform::strictest() else {
        return;
    };
    let mut supervisor = Supervisor::new(mode);
    let by_path = supervisor.program("by-path");
    let by_name = supervisor.program("by-name");
    let allowed = supervisor.program("allowed");
    let alias = supervisor.work_path("alias");
    symlink(&by_path, &alias).unwrap();
    let bin = supervisor.work_path("bin");
    supervisor.env("PATH", format!("/usr/bin:/bin:{}", bin.display()));
    supervisor.plan.deny_executables = vec![
        by_path.to_str().unwrap().into(),
        "by-name".into(),
        "px-no-such-command".into(),
    ];

    // Each is started by a grandchild of the sandboxed shell.
    let script = r#"for program; do sh -c 'sh -c "\"\$0\"; echo \$?" "$0"' "$program"; done"#;
    let programs = [&by_path, &alias, &by_name, &allowed].map(|path| path.to_str().unwrap());
    let args = [&["-c", script, "sh"][..], &programs, &["by-name"]].concat();
    let output = supervisor.run("/bin/sh", &args);
    let blocked = platform::BLOCKED_EXIT;
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{blocked}\n{blocked}\n{blocked}\n0\n{blocked}\n"),
        "{output:?}"
    );
    assert!(supervisor.ran("allowed"));
    assert!(!supervisor.ran("by-path") && !supervisor.ran("by-name"));
}

#[test]
fn a_bad_plan_is_fatal() {
    for mode in modes() {
        let supervisor = Supervisor::new(mode);
        let target = supervisor.program("target");
        let run = || finish(supervisor.command(&target, &[]).spawn().unwrap());
        let mut outputs = vec![run()];
        for plan in ["", "{}", r#"{"port":1}"#] {
            fs::write(supervisor.path("plan.json"), plan).unwrap();
            outputs.push(run());
        }
        // Complete, except for the port, then for the isolation mode.
        let mut no_port = platform::complete(&supervisor.plan);
        no_port.port = 0;
        supervisor.write_plan(&no_port);
        outputs.push(run());
        if cfg!(target_os = "linux") {
            supervisor.write_plan(&supervisor.plan);
            outputs.push(run());
        }
        for output in outputs {
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(output.stdout, b"");
        }
        assert!(!supervisor.ran("target"));

        // It cannot be deleted, so the target could read it.
        let supervisor = Supervisor::new(mode);
        let target = supervisor.program("target");
        supervisor.write_plan(&platform::complete(&supervisor.plan));
        fs::set_permissions(&supervisor.dir.0, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::write(supervisor.path("probe"), "").is_ok() {
            eprintln!("SKIPPED: permissions do not apply to root");
            continue;
        }
        let output = finish(supervisor.command(&target, &[]).spawn().unwrap());
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        fs::set_permissions(&supervisor.dir.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!supervisor.ran("target"));
    }
}

/// Not a test: the part of the tests above that runs as the target.
#[test]
#[ignore = "started by the other tests"]
fn inside() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let var = |name| std::env::var(name).unwrap();
    #[cfg(target_os = "linux")]
    if role == "supervisor" {
        return linux::act_as_supervisor(Path::new(&var(DIR)));
    }
    for (name, _) in std::env::vars() {
        assert!(!name.to_lowercase().ends_with("_proxy"), "{name} is set");
    }
    let port: u16 = var(PORT).parse().unwrap();
    match role.as_str() {
        "proxy" => {
            let mut stream = BufReader::new(TcpStream::connect(("127.0.0.1", port)).unwrap());
            let mut greeting = String::new();
            stream.read_line(&mut greeting).unwrap();
            assert_eq!(greeting, var(GREETING));
        }
        "transfer" => transfer(port, &var(GREETING)),
        "blocked" => {
            for address in var(BLOCKED).split(',') {
                assert_blocked(address.parse().unwrap());
            }
            TcpListener::bind("127.0.0.1:0").expect_err("a TCP server");
        }
        "unix" => unix_sockets(Path::new(&var(DIR))),
        "terminal" => terminal(),
        "children" => {
            // SAFETY: reaps children of this process; there should be none.
            while unsafe { libc::wait(std::ptr::null_mut()) } > 0 {}
            let error = io::Error::last_os_error();
            assert_eq!(error.raw_os_error(), Some(libc::ECHILD));
        }
        role => platform::inside(role, port),
    }
}

/// Both directions at once, and more than any buffer holds.
fn transfer(port: u16, greeting: &str) {
    let mut seed = 1u64;
    let data: Vec<u8> = std::iter::repeat_with(|| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 56) as u8
    })
    .take(TRANSFER)
    .collect();
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut received = Vec::new();
    thread::scope(|scope| {
        scope.spawn(|| {
            (&stream).write_all(&data).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
        });
        (&stream).read_to_end(&mut received).unwrap();
    });
    assert_eq!(&received[..greeting.len()], greeting.as_bytes());
    assert!(received[greeting.len()..] == data, "data was damaged");
}

/// Refused at once by the kernel, not merely unanswered.
fn assert_blocked(address: SocketAddr) {
    let refused = |error: io::Error| {
        let errno = error.raw_os_error();
        matches!(
            errno,
            Some(libc::EACCES | libc::EPERM | libc::ENETUNREACH | libc::EADDRNOTAVAIL)
        )
    };
    let error = TcpStream::connect_timeout(&address, Duration::from_secs(5))
        .expect_err(&format!("TCP to {address}"));
    assert!(refused(error), "TCP to {address}");
    let wildcard = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    if address.ip().is_loopback() {
        return; // A private loopback takes the datagram; nobody is there.
    }
    let error = UdpSocket::bind(wildcard)
        .and_then(|socket| socket.send_to(b"x", address))
        .expect_err(&format!("UDP to {address}"));
    assert!(refused(error), "UDP to {address}");
}

fn unix_sockets(dir: &Path) {
    let path = dir.join("own.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::env::set_current_dir(dir).unwrap();
    let check = |client: io::Result<UnixStream>, listener: &UnixListener| {
        client.unwrap().write_all(b"x").unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server.read_exact(&mut [0u8; 1]).unwrap();
    };
    check(UnixStream::connect(&path), &listener);
    check(UnixStream::connect("own.sock"), &listener);
    // Longer than a socket address may be once it is resolved.
    let deep = dir.join("d".repeat(100));
    fs::create_dir(&deep).unwrap();
    symlink(&path, deep.join("link")).unwrap();
    std::env::set_current_dir(&deep).unwrap();
    check(UnixStream::connect("link"), &listener);
    // A datagram socket, connected and by address.
    let inbox = UnixDatagram::bind(dir.join("inbox")).unwrap();
    let outbox = UnixDatagram::unbound().unwrap();
    outbox.send_to(b"1", dir.join("inbox")).unwrap();
    outbox.connect(dir.join("inbox")).unwrap();
    outbox.send(b"2").unwrap();
    for expected in [b"1", b"2"] {
        let mut received = [0u8; 1];
        inbox.recv(&mut received).unwrap();
        assert_eq!(&received, expected);
    }
    for socket in platform::RESOLVERS.map(Path::new) {
        if !socket.exists() {
            eprintln!("SKIPPED: no {}", socket.display());
            continue;
        }
        let error = UnixStream::connect(socket).expect_err("a resolver");
        assert!(
            matches!(
                error.raw_os_error(),
                Some(libc::EACCES | libc::EPERM | libc::ECONNREFUSED)
            ),
            "{error}"
        );
        let link = dir.join("link.sock");
        symlink(socket, &link).unwrap();
        UnixStream::connect(&link).expect_err("a resolver behind a link");
        fs::remove_file(link).unwrap();
        std::env::set_current_dir(socket.parent().unwrap()).unwrap();
        let relative = Path::new(socket.file_name().unwrap());
        UnixStream::connect(relative).expect_err("a resolver by relative path");
    }
}

fn terminal() {
    let (mut controller, mut slave) = (0, 0);
    let mut name = [0u8; 128];
    // SAFETY: the buffers are live and large enough for a pts name.
    unsafe {
        assert_eq!(
            libc::openpty(
                &raw mut controller,
                &raw mut slave,
                name.as_mut_ptr().cast(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ),
            0
        );
    }
    let name = std::ffi::CStr::from_bytes_until_nul(&name).unwrap();
    let terminal = fs::File::options()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    let size = libc::winsize {
        ws_row: 12,
        ws_col: 34,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: an open terminal and live structs of the right type.
    unsafe {
        let fd = terminal.as_raw_fd();
        assert_eq!(libc::ioctl(fd, libc::TIOCSWINSZ, &raw const size), 0);
        let mut settings = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(fd, &raw mut settings), 0);
        libc::cfmakeraw(&raw mut settings);
        assert_eq!(libc::tcsetattr(fd, libc::TCSANOW, &raw const settings), 0);
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::FromRawFd;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::thread::JoinHandleExt;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64};

    use px::sandbox::linux::{namespaces_available, serve_connect_broker};
    use px::types::{BRIDGE, LinuxPlan};

    use super::*;

    const PATHS: &str = "PX_TEST_PATHS";
    const ABANDONED: usize = 50;
    pub const RESOLVERS: [&str; 3] = [
        "/run/systemd/resolve/io.systemd.Resolve",
        "/run/avahi-daemon/socket",
        "/run/nscd/socket",
    ];
    /// Of a denied executable that a shell tries to run: that of `false`.
    pub const BLOCKED_EXIT: i32 = 1;
    /// What the target leaves in a temp dir with a `config.yaml`.
    pub const TEMP_DIR_WITH_CONFIG: [&str; 4] =
        ["bridge.sock", "config.yaml", "empty-dir", "empty-file"];

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum Mode {
        Namespaces,
        Host,
    }

    /// The modes this kernel can do; says so if one is left out. Without Landlock
    /// there is none, and px must refuse both.
    pub fn modes() -> Vec<Mode> {
        let mut modes = vec![Mode::Host];
        if namespaces_available() {
            modes.push(Mode::Namespaces);
        } else {
            eprintln!("SKIPPED for namespace mode: no unprivileged user namespaces");
        }
        if let Err(error) = nono::detect_abi() {
            eprintln!("SKIPPED except for the refusal, no Landlock: {error}");
            for mode in modes.drain(..) {
                assert_never_runs(&Supervisor::new(mode), "no Landlock");
            }
        }
        modes
    }

    fn has(mode: Mode) -> bool {
        modes().contains(&mode)
    }

    /// The mode that can cover files, so that their absolute path is no way out.
    pub fn strictest() -> Option<Mode> {
        has(Mode::Namespaces).then_some(Mode::Namespaces)
    }

    pub fn greeting(mode: Mode) -> &'static str {
        match mode {
            Mode::Namespaces => "bridge\n",
            Mode::Host => "tcp\n",
        }
    }

    /// `plan` as a supervisor that needs no further preparation would write it.
    pub fn complete(plan: &Plan) -> Plan {
        let supervisor = std::process::id() as i32;
        Plan {
            linux: Some(LinuxPlan::Namespaces { supervisor }),
            ..plan.clone()
        }
    }

    /// Write the plan, start px and wait for the target to end.
    pub fn run(supervisor: &Supervisor, mut command: Command) -> Output {
        let Mode::Host = supervisor.mode else {
            supervisor.write_plan(&complete(&supervisor.plan));
            return finish(command.spawn().unwrap());
        };
        let mut plan = supervisor.plan.clone();

        let (ours, theirs) = UnixStream::pair().unwrap();
        let fd = theirs.as_raw_fd();
        // Only in the child: tests start processes in parallel.
        // SAFETY: one async-signal-safe call on an open descriptor.
        unsafe {
            command.pre_exec(move || match libc::fcntl(fd, libc::F_SETFD, 0) {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            });
        }
        let control = if supervisor.control == Control::WrongFd {
            999
        } else {
            fd
        };
        plan.linux = Some(LinuxPlan::Host { control });
        supervisor.write_plan(&plan);
        let child = command.spawn().unwrap();
        drop(theirs);
        let (pid, port) = (child.id() as i32, plan.port);
        let control = supervisor.control;
        let broker = thread::spawn(move || match control {
            Control::Broker => serve_connect_broker(pid, ours, port),
            Control::NoAck => assert_eq!((&ours).read(&mut [0u8; 4]).unwrap(), 4),
            Control::Closed | Control::WrongFd => drop(ours),
        });
        let output = finish(child);
        eventually("the broker ends with the last sandboxed process", || {
            broker.is_finished()
        });
        broker.join().unwrap();
        output
    }

    pub fn fail_in(command: &mut Command, broken: Broken, errno: i32) {
        let filter = failing(broken, errno);
        // SAFETY: two system calls, on data prepared before the fork.
        unsafe { command.pre_exec(move || install(&filter)) };
    }

    impl Supervisor {
        fn shell(&self, script: &str) -> Output {
            self.run("/bin/sh", &["-c", script])
        }
    }

    /// px must fail, print nothing to stdout and not start the target.
    fn assert_never_runs(supervisor: &Supervisor, what: &str) {
        let target = supervisor.program("target");
        let output = supervisor.run(&target, &[]);
        assert!(!supervisor.ran("target"), "{what}: the target ran");
        assert_eq!(output.status.code(), Some(1), "{what}: {output:?}");
        assert_eq!(output.stdout, b"", "{what}");
        assert!(output.stderr.starts_with(b"px: "), "{what}: {output:?}");
    }

    /// Roles of `inside` that only exist here.
    pub fn inside(role: &str, port: u16) {
        let var = |name| std::env::var(name).unwrap();
        let dir = PathBuf::from(var(DIR));
        let lan = || match var(BLOCKED).parse().unwrap() {
            SocketAddr::V4(address) => address,
            SocketAddr::V6(address) => panic!("{address} is not an IPv4 address"),
        };
        match role {
            "fast-open" => var(BLOCKED).split(',').for_each(|address| {
                let trapped = var(GREETING) == greeting(Mode::Host);
                assert_fast_open_blocked(address.parse().unwrap(), trapped);
            }),
            "system-calls" => {
                let host = var(GREETING) == greeting(Mode::Host);
                for (what, errno) in refused_calls(host) {
                    assert_eq!(errno, libc::EPERM, "{what}");
                }
            }
            #[cfg(target_arch = "x86_64")]
            "i386" => assert_eq!(i386_getpid(), -libc::EPERM),
            "nonblocking" => nonblocking(port, &var(GREETING)),
            "stalled" => stalled(port, &dir),
            "race-addresses" | "race-families" | "race-descriptors" => {
                race(role, port, lan(), &dir)
            }
            "special-sockets" => special_sockets(&dir),
            "signals" => connect_under_signals(port, &dir),
            "interrupted" => interrupt_blocked_connects(&dir),
            "abandoned" => abandon_connects(&dir),
            "connect-many" => {
                let path = dir.join("full.sock");
                for _ in 0..ABANDONED {
                    let path = path.clone();
                    thread::spawn(move || UnixStream::connect(path).map(std::mem::forget));
                }
                thread::sleep(TIMEOUT);
            }
            "refused-sockets" => {
                for path in var(PATHS).split(':') {
                    let error = UnixStream::connect(path).expect_err(path);
                    let errno = error.raw_os_error();
                    assert!(
                        matches!(
                            errno,
                            Some(libc::EACCES | libc::ECONNREFUSED | libc::ENOENT)
                        ),
                        "{path}: {error}"
                    );
                }
            }
            "send-many" => {
                let errno = send_many(Path::new(&var(PATHS)));
                assert!(
                    [libc::EACCES, libc::ECONNREFUSED].contains(&errno),
                    "{errno}"
                );
            }
            "neighbours" => neighbours(Path::new(&var(PATHS))),
            _ => panic!("unknown role {role}"),
        }
    }

    /// How the supervisor's end of the Host mode handshake behaves.
    #[derive(Clone, Copy, PartialEq)]
    pub enum Control {
        Broker,
        Closed,
        NoAck,
        WrongFd,
    }

    /// A system call that fails; with flags, only if its second argument has one
    /// of them.
    pub type Broken = (libc::c_long, libc::c_ulong);

    fn failing((number, flags): Broken, errno: i32) -> [libc::sock_filter; 6] {
        const NUMBER: u32 = 0;
        const SECOND_ARGUMENT: u32 = 24;
        let insn = |code: u32, jt, jf, k| libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        };
        let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
        let any_or_always = if flags == 0 {
            libc::BPF_JGE
        } else {
            libc::BPF_JSET
        };
        [
            insn(load, 0, 0, NUMBER),
            insn(libc::BPF_JMP | libc::BPF_JEQ, 0, 3, number as u32),
            insn(load, 0, 0, SECOND_ARGUMENT),
            insn(libc::BPF_JMP | any_or_always, 0, 1, flags as u32),
            insn(libc::BPF_RET, 0, 0, libc::SECCOMP_RET_ERRNO | errno as u32),
            insn(libc::BPF_RET, 0, 0, libc::SECCOMP_RET_ALLOW),
        ]
    }

    fn install(filter: &[libc::sock_filter; 6]) -> io::Result<()> {
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr().cast_mut(),
        };
        // SAFETY: the program points to a live array of the stated length.
        let installed = unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                && libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &raw const program,
                ) == 0
        };
        if installed {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Pids of forwarders for the bridge in `dir`.
    fn forwarders(dir: &Path) -> Vec<String> {
        let socket = dir.join("bridge.sock");
        fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter(|process| {
                let command = fs::read(process.path().join("cmdline")).unwrap_or_default();
                let mut args = command.split(|byte| *byte == 0);
                args.any(|arg| arg == BRIDGE.as_bytes())
                    && args.any(|arg| arg == socket.to_str().unwrap().as_bytes())
            })
            .map(|process| process.file_name().into_string().unwrap())
            .collect()
    }

    #[test]
    fn swapping_the_address_does_not_get_past_the_broker() {
        if !has(Mode::Host) {
            return;
        }
        let Some(address) = lan_address() else {
            eprintln!("SKIPPED: this machine has no LAN address");
            return;
        };
        let mut supervisor = Supervisor::new(Mode::Host);
        // Landlock allows this port, so only the broker is in the way.
        let listener = reachable_listener((address, supervisor.plan.port));
        let target = listener.local_addr().unwrap();
        supervisor.env(BLOCKED, target.to_string());
        for role in ["race-addresses", "race-families", "race-descriptors"] {
            supervisor.run_inside(role);
            let error = listener.accept().expect_err("the sandbox got through");
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        }
    }

    #[test]
    fn nonblocking_connects_behave_as_usual() {
        for mode in modes() {
            Supervisor::new(mode).run_inside("nonblocking");
        }
    }

    #[test]
    fn a_stalled_connect_does_not_stall_others() {
        if !has(Mode::Host) {
            return;
        }
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        // SAFETY: shrinks the backlog of an open listener, so that it fills up.
        assert_eq!(unsafe { libc::listen(proxy.as_raw_fd(), 0) }, 0);
        let port = proxy.local_addr().unwrap().port();
        Supervisor::with_proxy(Mode::Host, port).run_inside("stalled");
    }

    #[test]
    fn identity_is_kept_and_privileges_are_not() {
        for mode in modes() {
            let supervisor = Supervisor::new(mode);
            let output = supervisor.shell(
            "id -u; id -g; cat /proc/sys/kernel/hostname; grep -E '^(Cap(Prm|Eff|Amb)|NoNewPrivs)' /proc/self/status",
        );
            // SAFETY: neither call can fail.
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            let hostname = match mode {
                Mode::Namespaces => "localhost\n".into(),
                Mode::Host => fs::read_to_string("/proc/sys/kernel/hostname").unwrap(),
            };
            if uid == 0 && mode == Mode::Host {
                eprintln!("SKIPPED: root keeps its capabilities without namespaces");
                continue;
            }
            let none = "0000000000000000";
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!(
                    "{uid}\n{gid}\n{hostname}CapPrm:\t{none}\nCapEff:\t{none}\nCapAmb:\t{none}\nNoNewPrivs:\t1\n"
                )
            );
            assert_eq!(output.stderr, b"");
        }
    }

    #[test]
    fn denied_executables_are_blocked_by_name_without_namespaces() {
        if !has(Mode::Host) {
            return;
        }
        let mut supervisor = Supervisor::new(Mode::Host);
        supervisor.program("denied");
        let bin = supervisor.work_path("bin");
        supervisor.env("PATH", format!("{}:/usr/bin:/bin", bin.display()));
        supervisor.plan.deny_executables = vec!["denied".into()];
        let output = supervisor.shell("sh -c 'sh -c \"denied; echo \\$?\"'");
        assert_eq!(output.stdout, b"1\n", "{output:?}");
        assert!(!supervisor.ran("denied"));
    }

    #[test]
    fn the_forwarder_and_the_target_end_with_the_supervisor() {
        if !has(Mode::Namespaces) {
            return;
        }
        let dir = TempDir::new();
        /// Also if an assertion fails.
        struct Killed(Child);
        impl Drop for Killed {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let supervisor = Command::new(std::env::current_exe().unwrap())
            .args(INSIDE)
            .env(ROLE, "supervisor")
            .env(DIR, &dir.0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut supervisor = Killed(supervisor);
        let mut output = BufReader::new(supervisor.0.stdout.take().unwrap()).lines();
        assert!(output.any(|line| line.unwrap().ends_with("target runs")));
        assert_eq!(forwarders(&dir.0).len(), 1);

        drop(supervisor);
        eventually("no forwarder", || forwarders(&dir.0).is_empty());
        // The pipe ends when the target, which would sleep on, is gone as well.
        let (ended, wait) = mpsc::channel();
        thread::spawn(move || ended.send(output.count()));
        wait.recv_timeout(Duration::from_secs(10)).unwrap();
    }

    #[test]
    fn any_failing_isolation_step_is_fatal() {
        const COMMON: [Broken; 6] = [
            (libc::SYS_landlock_create_ruleset, 0),
            (libc::SYS_landlock_add_rule, 0),
            (libc::SYS_landlock_restrict_self, 0),
            (libc::SYS_seccomp, 0),
            (libc::SYS_prctl, 0),
            // PR_SET_PDEATHSIG with SIGTERM, but not PR_SET_NO_NEW_PRIVS with 1.
            (libc::SYS_prctl, 0b1110),
        ];
        const NAMESPACES: [Broken; 8] = [
            (libc::SYS_unshare, 0),
            (libc::SYS_bind, 0),
            (libc::SYS_sethostname, 0),
            (libc::SYS_mount, 0),
            (libc::SYS_mount_setattr, 0),
            (libc::SYS_clone, 0),
            (libc::SYS_close_range, 0),
            (libc::SYS_capset, 0),
        ];
        // The static filters still load, the one that judges addresses does not.
        const HOST: [Broken; 1] = [(libc::SYS_seccomp, libc::SECCOMP_FILTER_FLAG_NEW_LISTENER)];
        for mode in modes() {
            let mut supervisor = Supervisor::new(mode);
            let denied = supervisor.program("denied");
            supervisor.plan.deny_executables = vec![denied.to_str().unwrap().into()];

            // The filter itself does no harm.
            supervisor.broken_syscall = Some((libc::SYS_swapon, 0));
            let output = supervisor.run(supervisor.program("harmless"), &[]);
            assert!(output.status.success(), "{output:?}");
            assert!(supervisor.ran("harmless"));

            let specific = match mode {
                Mode::Namespaces => &NAMESPACES[..],
                Mode::Host => &HOST,
            };
            for broken in COMMON.iter().chain(specific) {
                supervisor.broken_syscall = Some(*broken);
                assert_never_runs(&supervisor, &format!("{mode:?}, system call {broken:?}"));
            }
        }
    }

    #[test]
    fn a_wrong_supervisor_is_fatal() {
        if !has(Mode::Namespaces) {
            return;
        }
        let mut supervisor = Supervisor::new(Mode::Namespaces);
        let target = supervisor.program("target");
        supervisor.plan.linux = Some(LinuxPlan::Namespaces { supervisor: 1 });
        supervisor.write_plan(&supervisor.plan);
        let output = finish(supervisor.command(&target, &[]).spawn().unwrap());
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(!supervisor.ran("target"));
        eventually("no forwarder", || forwarders(&supervisor.dir.0).is_empty());
    }

    #[test]
    fn a_broken_control_channel_is_fatal() {
        if !has(Mode::Host) {
            return;
        }
        for control in [Control::Closed, Control::NoAck, Control::WrongFd] {
            let mut supervisor = Supervisor::new(Mode::Host);
            supervisor.control = control;
            assert_never_runs(&supervisor, "control channel");
        }
    }

    #[test]
    fn a_denied_path_that_cannot_be_covered_is_fatal() {
        if !has(Mode::Namespaces) {
            return;
        }
        // Linux 6.12 and later refuse mounts over these files.
        let path = format!("/proc/{}/fdinfo/0", std::process::id());
        let mut supervisor = Supervisor::new(Mode::Namespaces);
        supervisor.plan.deny_executables = vec![path];
        if supervisor.shell("exit 0").status.success() {
            eprintln!("SKIPPED: this kernel can mount over /proc/<pid>/fdinfo");
            return;
        }
        assert_never_runs(&supervisor, "unmountable");
    }

    #[test]
    fn covers_cannot_be_taken_off() {
        if !has(Mode::Namespaces) {
            return;
        }
        let mut supervisor = Supervisor::new(Mode::Namespaces);
        let by_path = supervisor.program("by-path");
        supervisor.plan.deny_executables = vec![by_path.to_str().unwrap().into()];

        let output = supervisor.run(
        "/bin/sh",
        &[
            "-c",
            r#"umount "$0"; rm -f "$0"; mv "$0" "$0.x"; echo : > "$0"; chmod 700 "$0"; unshare -rm umount "$0"; "$0"; echo $?"#,
            by_path.to_str().unwrap(),
        ],
    );
        assert_eq!(output.stdout, b"1\n", "{output:?}");
        let output = supervisor.run(
            "/usr/bin/awk",
            &[
                "-v",
                &format!("path={}", by_path.display()),
                "$5 == path { print substr($6, 1, 3) }",
                "/proc/self/mountinfo",
            ],
        );
        assert_eq!(output.stdout, b"ro,\n", "{output:?}");
        assert!(!supervisor.ran("by-path"));
        assert!(fs::read_to_string(by_path).unwrap().contains("by-path.ran"));
    }

    #[test]
    fn fast_open_is_no_way_out() {
        for mode in modes() {
            let mut supervisor = Supervisor::new(mode);
            let mut blocked = vec!["1.1.1.1:443".to_string()];
            if let Some(address @ IpAddr::V4(_)) = lan_address() {
                blocked.push(SocketAddr::new(address, supervisor.plan.port).to_string());
            }
            supervisor.env(BLOCKED, blocked.join(","));
            supervisor.run_inside("fast-open");
        }
    }

    /// Try what the static filters have to refuse: the errno of each attempt, 0
    /// if it worked. In namespace mode most of it is harmless.
    fn refused_calls(host: bool) -> Vec<(&'static str, i32)> {
        const IPPROTO_MPTCP: i32 = 262;
        let errno = |result: libc::c_long| match result {
            -1 => io::Error::last_os_error().raw_os_error().unwrap(),
            _ => 0,
        };
        let socket = |domain, kind, protocol| {
            // SAFETY: scalar arguments; the descriptor has no other owner.
            unsafe {
                let fd = libc::socket(domain, kind | libc::SOCK_CLOEXEC, protocol);
                let errno = errno(fd.into());
                if fd >= 0 {
                    libc::close(fd);
                }
                errno
            }
        };
        let (stream, datagram, raw) = (libc::SOCK_STREAM, libc::SOCK_DGRAM, libc::SOCK_RAW);
        // SAFETY: there is no such ring and no parameter block, so without a
        // filter these fail as well, but differently.
        let ring = |number| errno(unsafe { libc::syscall(number, -1, 0, 0, 0, 0, 0) });
        let mut calls = vec![
            ("a vsock socket", socket(libc::AF_VSOCK, stream, 0)),
            ("io_uring_setup", ring(libc::SYS_io_uring_setup)),
        ];
        if host {
            calls.extend([
                ("a UDP socket", socket(libc::AF_INET, datagram, 0)),
                ("a UDP socket for IPv6", socket(libc::AF_INET6, datagram, 0)),
                (
                    "a raw socket",
                    socket(libc::AF_INET, raw, libc::IPPROTO_ICMP),
                ),
                ("a packet socket", socket(libc::AF_PACKET, raw, 0)),
                ("a netlink socket", socket(libc::AF_NETLINK, raw, 0)),
                ("MPTCP", socket(libc::AF_INET, stream, IPPROTO_MPTCP)),
                ("io_uring_enter", ring(libc::SYS_io_uring_enter)),
                ("io_uring_register", ring(libc::SYS_io_uring_register)),
            ]);
        }
        calls
    }

    #[test]
    fn other_sockets_and_io_uring_are_refused() {
        for (what, errno) in refused_calls(true) {
            if errno == libc::EPERM {
                eprintln!("SKIPPED: {what} is not permitted outside the sandbox either");
            }
        }
        for mode in modes() {
            Supervisor::new(mode).run_inside("system-calls");
        }
    }

    /// `getpid` the way 32-bit programs call it. A filter that only knows the
    /// numbers of the 64-bit calls would let all of these through.
    #[cfg(target_arch = "x86_64")]
    fn i386_getpid() -> i32 {
        let mut result = 20;
        // SAFETY: a call without arguments or effects; older kernels clobber the
        // registers listed.
        unsafe {
            std::arch::asm!(
                "int 0x80", inout("eax") result,
                out("r8") _, out("r9") _, out("r10") _, out("r11") _,
            );
        }
        result
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn i386_calls_are_refused() {
        // In a process of its own: without support it ends with a signal. Where
        // it works, the assertion of this role fails, with the pid in it.
        let outside = Command::new(std::env::current_exe().unwrap())
            .args(INSIDE)
            .env_clear()
            .envs([(ROLE, "i386"), (PORT, "1")])
            .output()
            .unwrap();
        if outside.status.code() != Some(101) {
            eprintln!("SKIPPED: this kernel has no i386 calls: {}", outside.status);
            return;
        }
        for mode in modes() {
            Supervisor::new(mode).run_inside("i386");
        }
    }

    #[test]
    fn sendmmsg_does_not_reach_hidden_sockets() {
        for mode in modes() {
            let mut supervisor = Supervisor::new(mode);
            let path = supervisor.work_path("hidden.sock");
            let inbox = UnixDatagram::bind(&path).unwrap();
            inbox.set_nonblocking(true).unwrap();
            assert_eq!(send_many(&path), 0, "outside the sandbox");
            inbox.recv(&mut [0u8; 1]).unwrap();
            supervisor.plan.mask_paths = vec![path.clone()];
            supervisor.env(PATHS, path.to_str().unwrap());
            supervisor.run_inside("send-many");
            let error = inbox.recv(&mut [0u8; 1]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{mode:?}");
        }
    }

    /// Send a byte with `sendmmsg`: 0 or the errno.
    fn send_many(path: &Path) -> i32 {
        let socket = UnixDatagram::unbound().unwrap();
        let mut address = unix_sockaddr(path);
        let mut content = libc::iovec {
            iov_base: c"x".as_ptr().cast_mut().cast(),
            iov_len: 1,
        };
        // SAFETY: plain data, for which zero is valid; then pointers to live
        // locals with their lengths.
        unsafe {
            let mut message: libc::mmsghdr = std::mem::zeroed();
            message.msg_hdr.msg_name = address.as_mut_ptr().cast();
            message.msg_hdr.msg_namelen = address.len() as libc::socklen_t;
            message.msg_hdr.msg_iov = &raw mut content;
            message.msg_hdr.msg_iovlen = 1;
            match libc::sendmmsg(socket.as_raw_fd(), &raw mut message, 1, 0) {
                1 => 0,
                _ => io::Error::last_os_error().raw_os_error().unwrap(),
            }
        }
    }

    /// Linux before 5.19 answers EINVAL to a flag it does not know. px has to do
    /// without it then, and with everything else.
    #[test]
    fn an_older_kernel_gets_a_filter_without_the_new_flag() {
        if !has(Mode::Host) {
            return;
        }
        let mut supervisor = Supervisor::new(Mode::Host);
        let flag = libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
        supervisor.broken_syscall = Some((libc::SYS_seccomp, flag));
        supervisor.broken_errno = libc::EINVAL;
        supervisor.run_inside("proxy");
        supervisor.env(BLOCKED, "1.1.1.1:443");
        supervisor.run_inside("fast-open");
        supervisor.run_inside("blocked");
    }

    #[test]
    fn every_kind_of_unix_address_works() {
        for mode in modes() {
            Supervisor::new(mode).run_inside("special-sockets");
        }
    }

    /// `/run/user/<uid>`, if this machine has it.
    fn runtime_dir() -> Option<PathBuf> {
        // SAFETY: cannot fail.
        let dir = PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }));
        if !dir.is_dir() {
            eprintln!("SKIPPED: no {}", dir.display());
            return None;
        }
        Some(dir)
    }

    /// Run `command` without a sandbox.
    fn works_outside(command: &[&str]) -> bool {
        let works = Command::new(command[0])
            .args(&command[1..])
            .output()
            .is_ok_and(|output| output.status.success());
        if !works {
            eprintln!("SKIPPED: {command:?} does not work outside the sandbox either");
        }
        works
    }

    #[test]
    fn systemd_and_dbus_are_out_of_reach() {
        let commands = [
            &["systemd-run", "--user", "--wait", "--pipe", "true"][..],
            &["busctl", "--user", "list"],
            &["busctl", "list"],
        ];
        let commands: Vec<_> = commands.into_iter().filter(|c| works_outside(c)).collect();
        let mut sockets = Vec::new();
        for path in runtime_dir().iter().flat_map(|dir| {
            ["bus", "systemd/private", "systemd/io.systemd.Manager"].map(|name| dir.join(name))
        }) {
            sockets.push(format!("/proc/self/root{}", path.display()));
            sockets.push(path.display().to_string());
        }
        sockets.push("/run/dbus/system_bus_socket".into());
        sockets.push("/var/run/dbus/system_bus_socket".into());
        sockets.retain(|path| {
            let works = UnixStream::connect(path).is_ok();
            if !works {
                eprintln!("SKIPPED: {path} does not work outside the sandbox either");
            }
            works
        });
        for mode in modes() {
            for command in &commands {
                let script = format!("exec {}", command.join(" "));
                let output = Supervisor::new(mode).shell(&script);
                assert!(!output.status.success(), "{mode:?}: {command:?}");
                assert_eq!(output.stdout, b"", "{mode:?}: {command:?}");
            }
            if !sockets.is_empty() {
                let mut supervisor = Supervisor::new(mode);
                supervisor.env(PATHS, sockets.join(":"));
                supervisor.run_inside("refused-sockets");
            }
        }
    }

    /// A directory with one thing of each kind that a service may put there.
    struct Services {
        dir: PathBuf,
        _listeners: Vec<UnixListener>,
    }

    impl Services {
        fn new(dir: PathBuf) -> Self {
            fs::create_dir_all(dir.join("folder/nested")).unwrap();
            let mut listeners = Vec::new();
            for name in ["socket", "folder/socket", "folder/nested/socket"] {
                let path = dir.join(name);
                // `neighbours` waits for an answer.
                let listener = UnixListener::bind(&path).unwrap();
                let serving = listener.try_clone().unwrap();
                thread::spawn(move || {
                    for client in serving.incoming().flatten() {
                        echo(&client, &client, "neighbour\n");
                    }
                });
                listeners.push(listener);
            }
            fs::write(dir.join("file"), "content").unwrap();
            Self {
                dir,
                _listeners: listeners,
            }
        }
    }

    impl Drop for Services {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// Use what `Services` has put into `dir`, and add to it and to what is around.
    fn neighbours(dir: &Path) {
        for name in ["socket", "folder/socket", "folder/nested/socket"] {
            let stream = UnixStream::connect(dir.join(name)).unwrap();
            let mut answer = String::new();
            BufReader::new(stream).read_line(&mut answer).unwrap();
            assert_eq!(answer, "neighbour\n", "{name}");
        }
        assert_eq!(fs::read(dir.join("file")).unwrap(), b"content");
        fs::write(dir.join("file"), "changed").unwrap();
        let name = dir.file_name().unwrap().to_str().unwrap();
        for parent in [dir, dir.parent().unwrap()] {
            let new = parent.join(format!("{name}-new"));
            fs::create_dir(&new).unwrap();
            fs::write(new.join("file"), "").unwrap();
            let _listener = UnixListener::bind(new.join("socket")).unwrap();
            UnixStream::connect(new.join("socket")).unwrap();
            fs::remove_dir_all(new).unwrap();
        }
    }

    #[test]
    fn the_rest_of_the_runtime_dir_stays_usable() {
        let Some(runtime) = runtime_dir() else {
            return;
        };
        for mode in modes() {
            let name = format!("px-test-{}-{mode:?}", std::process::id());
            let services = Services::new(runtime.join(name));
            let mut supervisor = Supervisor::new(mode);
            supervisor.env(PATHS, services.dir.to_str().unwrap());
            supervisor.run_inside("neighbours");
            assert_eq!(fs::read(services.dir.join("file")).unwrap(), b"changed");
        }
    }

    #[test]
    fn mask_paths_hide_everything_that_is_there() {
        for mode in modes() {
            let mut supervisor = Supervisor::new(mode);
            let hidden = Services::new(supervisor.work_path("hidden"));
            let other = Services::new(supervisor.work_path("other"));
            let linked = Services::new(supervisor.work_path("linked"));
            symlink(linked.dir.join("folder"), supervisor.work_path("link")).unwrap();
            // The inner path and the link to it must not get in the way.
            supervisor.plan.mask_paths = [
                "hidden/folder/nested/socket",
                "hidden/folder",
                "hidden/socket",
                "hidden/file",
                "link",
                "missing/path",
            ]
            .map(|name| supervisor.work_path(name))
            .into();

            let refused = [
                "hidden/socket",
                "hidden/folder/socket",
                "hidden/folder/nested/socket",
                "link/socket",
                "linked/folder/socket",
            ];
            let refused = refused.map(|name| supervisor.work_path(name).display().to_string());
            for path in &refused {
                UnixStream::connect(path).expect("outside the sandbox");
            }
            supervisor.env(PATHS, refused.join(":"));
            supervisor.run_inside("refused-sockets");
            supervisor.env(PATHS, other.dir.to_str().unwrap());
            supervisor.run_inside("neighbours");
            supervisor.run_inside("proxy");

            if mode == Mode::Host {
                continue; // Files cannot be hidden here.
            }
            let script = r#"
            cd "$0" || exit
            ls -A folder; cat file; echo x > file; echo x > folder/new; rm -rf folder file socket
            umount folder; umount file; unshare -rm umount folder
            ls -A folder; cat file; test -S socket; echo $?
        "#;
            let output = supervisor.run("/bin/sh", &["-c", script, hidden.dir.to_str().unwrap()]);
            assert_eq!(output.stdout, b"1\n", "{output:?}");
            assert_eq!(fs::read(hidden.dir.join("file")).unwrap(), b"content");
            assert!(hidden.dir.join("folder/nested/socket").exists());
        }
    }

    #[test]
    fn the_temp_dir_cannot_be_hidden() {
        for mode in modes() {
            let mut supervisor = Supervisor::new(mode);
            for path in [supervisor.dir.0.clone(), std::env::temp_dir(), "/".into()] {
                supervisor.plan.mask_paths = vec![path];
                assert_never_runs(&supervisor, "hidden temp dir");
                let output = supervisor.shell(":");
                let error = String::from_utf8_lossy(&output.stderr).into_owned();
                assert!(error.contains("px's own temporary directory"), "{error}");
            }
        }
    }

    #[test]
    fn resolv_conf_is_readable() {
        let Ok(expected) = fs::read("/etc/resolv.conf") else {
            eprintln!("SKIPPED: no /etc/resolv.conf");
            return;
        };
        for mode in modes() {
            let output = Supervisor::new(mode).run("/bin/cat", &["/etc/resolv.conf"]);
            assert_eq!(output.stdout, expected, "{mode:?}: {output:?}");
        }
    }

    #[test]
    fn signals_do_not_disturb_connects() {
        if !has(Mode::Host) {
            return;
        }
        // Linux 5.19 has what it takes; ABI 4 came with 6.7.
        if !nono::detect_abi().unwrap().has_network() {
            eprintln!("SKIPPED: this kernel may be too old");
            return;
        }
        Supervisor::new(Mode::Host).run_inside("signals");
    }

    #[test]
    fn a_blocked_connect_can_be_interrupted() {
        for mode in modes() {
            Supervisor::new(mode).run_inside("interrupted");
        }
    }

    #[test]
    fn a_killed_caller_does_not_connect_any_more() {
        for mode in modes() {
            Supervisor::new(mode).run_inside("abandoned");
        }
    }

    static HANDLED: AtomicU32 = AtomicU32::new(0);

    /// Handle SIGUSR1 from now on.
    fn count_signals(flags: i32) {
        extern "C" fn handler(_: i32) {
            HANDLED.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: zero is a valid sigaction; the handler only counts.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handler as extern "C" fn(i32) as usize;
            action.sa_flags = flags;
            libc::sigaction(libc::SIGUSR1, &raw const action, std::ptr::null_mut());
        }
    }

    /// A complete `sockaddr_un`.
    fn unix_sockaddr(path: &Path) -> Vec<u8> {
        let mut raw = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
        raw.extend(path.to_str().unwrap().bytes());
        raw.push(0);
        raw
    }

    /// 0 or the errno. `UnixStream::connect` would hide EINTR.
    fn connect(socket: &impl AsRawFd, address: &[u8]) -> i32 {
        let length = address.len() as libc::socklen_t;
        // SAFETY: pointer and length describe a live buffer.
        match unsafe { libc::connect(socket.as_raw_fd(), address.as_ptr().cast(), length) } {
            0 => 0,
            _ => io::Error::last_os_error().raw_os_error().unwrap(),
        }
    }

    fn unix_socket() -> UnixStream {
        // SAFETY: scalar arguments; the result is checked and has no other owner.
        unsafe {
            let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0, "{}", io::Error::last_os_error());
            UnixStream::from_raw_fd(fd)
        }
    }

    fn connect_under_signals(port: u16, dir: &Path) {
        let path = dir.join("busy.sock");
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || listener.incoming().for_each(drop));
        let proxy = sockaddr(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let proxy = [proxy.to_ne_bytes(), [0; 8]].concat();
        let unix = unix_sockaddr(&path);
        // SAFETY: cannot fail. As an integer: musl's pointer could not be shared.
        let this = unsafe { libc::pthread_self() } as usize;
        let done = AtomicBool::new(false);
        // Before the first signal, which would otherwise end the process.
        count_signals(libc::SA_RESTART);
        thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    // SAFETY: the thread outlives this scope.
                    unsafe { libc::pthread_kill(this as libc::pthread_t, libc::SIGUSR1) };
                    thread::sleep(Duration::from_micros(300));
                }
            });
            for flags in [libc::SA_RESTART, 0] {
                count_signals(flags);
                for attempt in 0..2000 {
                    let again = |socket: &dyn Fn() -> i32| {
                        let mut result = socket();
                        // Before the broker has the call a signal still ends it,
                        // without any effect. That is what EINTR is for.
                        while flags == 0 && result == libc::EINTR {
                            result = socket();
                        }
                        result
                    };
                    let (tcp, stream) = (tcp_socket(0), unix_socket());
                    let connects: [&dyn Fn() -> i32; 2] =
                        [&|| connect(&tcp, &proxy), &|| connect(&stream, &unix)];
                    for (kind, connect) in connects.into_iter().enumerate() {
                        let first = again(connect);
                        assert_eq!(first, 0, "{kind}, {flags:#x}, attempt {attempt}");
                        assert_eq!(again(connect), libc::EISCONN, "{kind}: not the first");
                    }
                }
            }
            done.store(true, Ordering::Relaxed);
        });
        assert!(HANDLED.load(Ordering::Relaxed) > 100);
    }

    /// A listener whose queue is full, so that further connects block.
    fn full_listener(path: &Path) -> (UnixListener, UnixStream) {
        let listener = UnixListener::bind(path).unwrap();
        // SAFETY: shrinks the backlog of an open listener.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let first = UnixStream::connect(path).unwrap();
        (listener, first)
    }

    fn interrupt_blocked_connects(dir: &Path) {
        for flags in [0, libc::SA_RESTART] {
            let path = dir.join(format!("{flags:x}.sock"));
            let (listener, _first) = full_listener(&path);
            count_signals(flags);
            let before = HANDLED.load(Ordering::Relaxed);
            let address = unix_sockaddr(&path);
            let blocked = thread::spawn(move || connect(&unix_socket(), &address));
            thread::sleep(Duration::from_millis(300));
            assert!(!blocked.is_finished(), "the connect was supposed to block");
            // On musl std has an integer where libc has a pointer.
            let thread = blocked.as_pthread_t() as libc::pthread_t;
            // SAFETY: not joined yet.
            unsafe { libc::pthread_kill(thread, libc::SIGUSR1) };
            eventually("the signal is handled", || {
                HANDLED.load(Ordering::Relaxed) > before
            });
            if flags == 0 {
                assert_eq!(blocked.join().unwrap(), libc::EINTR);
            } else {
                thread::sleep(Duration::from_millis(300));
                assert!(!blocked.is_finished(), "the connect was to go on");
                for _ in 0..2 {
                    listener.accept().unwrap();
                }
                assert_eq!(blocked.join().unwrap(), 0);
            }
        }
    }

    fn abandon_connects(dir: &Path) {
        let (listener, _first) = full_listener(&dir.join("full.sock"));
        let mut caller = Command::new(std::env::current_exe().unwrap())
            .args(INSIDE)
            .env(ROLE, "connect-many")
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(700));
        caller.kill().unwrap();
        caller.wait().unwrap();
        thread::sleep(Duration::from_millis(700));
        listener.set_nonblocking(true).unwrap();
        // Accepting makes room for whoever still waits.
        let mut accepted = 0;
        for _ in 0..50 {
            while listener.accept().is_ok() {
                accepted += 1;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!((1..5).contains(&accepted), "{accepted} connections");
    }

    /// Addresses other than a short path, and the usual errors.
    fn special_sockets(dir: &Path) {
        let check = |client: io::Result<UnixStream>, listener: &UnixListener| {
            client.unwrap().write_all(b"x").unwrap();
            let (mut server, _) = listener.accept().unwrap();
            server.read_exact(&mut [0u8; 1]).unwrap();
        };
        let name = format!("px-test-{}", std::process::id());
        let name = std::os::unix::net::SocketAddr::from_abstract_name(name).unwrap();
        let listener = UnixListener::bind_addr(&name).unwrap();
        check(UnixStream::connect_addr(&name), &listener);

        let listener = UnixListener::bind(dir.join("special.sock")).unwrap();
        std::env::set_current_dir(dir).unwrap();
        let path = "/proc/self/cwd/special.sock";
        check(UnixStream::connect(path), &listener);

        fs::write(dir.join("file"), "").unwrap();
        for (path, errno) in [
            (dir.join("none"), libc::ENOENT),
            (dir.join("file"), libc::ECONNREFUSED),
        ] {
            let error = UnixStream::connect(&path).expect_err("no such server");
            assert_eq!(error.raw_os_error(), Some(errno), "{}", path.display());
        }
    }

    /// TCP Fast Open connects without `connect`. With `trapped`, it must be the
    /// broker that refuses, whatever else would.
    fn assert_fast_open_blocked(address: SocketAddrV4, trapped: bool) {
        let raw = [sockaddr(address), 0];
        // SAFETY: plain data, for which zero is a valid value.
        let mut message: libc::mmsghdr = unsafe { std::mem::zeroed() };
        message.msg_hdr.msg_name = raw.as_ptr().cast_mut().cast();
        message.msg_hdr.msg_namelen = 16;
        let flags = libc::MSG_FASTOPEN;
        for call in ["sendto", "sendmsg", "sendmmsg"] {
            let socket = tcp_socket(0);
            let fd = socket.as_raw_fd();
            // SAFETY: all pointers are to live locals of the stated lengths.
            let sent = unsafe {
                match call {
                    "sendto" => {
                        libc::sendto(fd, b"x".as_ptr().cast(), 1, flags, raw.as_ptr().cast(), 16)
                    }
                    "sendmsg" => libc::sendmsg(fd, &raw const message.msg_hdr, flags),
                    // The flags are unsigned on musl.
                    _ => libc::sendmmsg(fd, &raw mut message, 1, flags as _) as isize,
                }
            };
            let error = io::Error::last_os_error();
            let refused = match error.raw_os_error() {
                Some(libc::EOPNOTSUPP) => true,
                Some(libc::EACCES | libc::EPERM | libc::ENETUNREACH) => !trapped,
                _ => false,
            };
            assert!(sent == -1 && refused, "{call} to {address}: {error}");
        }
    }

    /// Family, port and address of a `sockaddr_in` in one machine word.
    fn sockaddr(address: SocketAddrV4) -> u64 {
        let mut raw = [0u8; 8];
        raw[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        raw[2..4].copy_from_slice(&address.port().to_be_bytes());
        raw[4..].copy_from_slice(&address.ip().octets());
        u64::from_ne_bytes(raw)
    }

    fn tcp_socket(flags: i32) -> TcpStream {
        // SAFETY: scalar arguments; the result is checked and has no other owner.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | flags, 0);
            assert!(fd >= 0, "{}", io::Error::last_os_error());
            TcpStream::from_raw_fd(fd)
        }
    }

    /// Show the broker an address it allows and the kernel `lan`, by changing the
    /// memory, and the descriptor, while the call is being judged.
    fn race(role: &str, port: u16, lan: SocketAddrV4, dir: &Path) {
        const ATTEMPTS: usize = 1500;
        let path = dir.join("race.sock");
        let _ = fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || listener.incoming().for_each(drop));

        let mut unix = [0u8; 112];
        unix[..2].copy_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
        let path = path.to_str().unwrap().as_bytes();
        unix[2..][..path.len()].copy_from_slice(path);
        let words = |bytes: &[u8; 112]| -> Vec<u64> {
            let words = bytes.chunks(8);
            words
                .map(|word| u64::from_ne_bytes(word.try_into().unwrap()))
                .collect()
        };
        // Only the first word differs between the two addresses.
        let memory: Vec<AtomicU64> = words(&unix).into_iter().map(AtomicU64::new).collect();
        let (harmless, length) = if role == "race-addresses" {
            let proxy = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
            (sockaddr(proxy), 16)
        } else {
            (memory[0].load(Ordering::Relaxed), 110)
        };

        // The descriptor under attack, and what it alternates between.
        let slot = tcp_socket(0);
        let sockets = [const { AtomicI32::new(-1) }; 2];
        let done = AtomicBool::new(false);
        thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    for (word, socket) in [harmless, sockaddr(lan)].into_iter().zip(&sockets) {
                        let socket = socket.load(Ordering::Relaxed);
                        if role == "race-descriptors" && socket >= 0 {
                            // SAFETY: replaces a descriptor only this test uses.
                            unsafe { libc::dup2(socket, slot.as_raw_fd()) };
                        }
                        memory[0].store(word, Ordering::Relaxed);
                        for _ in 0..50 {
                            std::hint::spin_loop();
                        }
                    }
                }
            });
            let mut reached = None;
            for attempt in 0..ATTEMPTS {
                let tcp = tcp_socket(0);
                let unix = UnixDatagram::unbound().unwrap();
                let fd = if role == "race-descriptors" {
                    sockets[0].store(unix.as_raw_fd(), Ordering::Relaxed);
                    sockets[1].store(tcp.as_raw_fd(), Ordering::Relaxed);
                    slot.as_raw_fd()
                } else {
                    tcp.as_raw_fd()
                };
                // SAFETY: the memory is live and longer than `length`.
                unsafe { libc::connect(fd, memory.as_ptr().cast(), length) };
                if tcp
                    .peer_addr()
                    .is_ok_and(|peer| peer == SocketAddr::V4(lan))
                {
                    reached = Some(attempt);
                    break;
                }
                // Not closed while the other thread may still copy them.
                for socket in &sockets {
                    socket.store(-1, Ordering::Relaxed);
                }
            }
            done.store(true, Ordering::Relaxed);
            assert_eq!(reached, None, "{role}: reached {lan} in this attempt");
        });
    }

    fn nonblocking(port: u16, greeting: &str) {
        let stream = tcp_socket(libc::SOCK_NONBLOCK);
        let raw = [sockaddr(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)), 0];
        // SAFETY: `raw` is a live sockaddr_in.
        let result = unsafe { libc::connect(stream.as_raw_fd(), raw.as_ptr().cast(), 16) };
        let error = io::Error::last_os_error();
        assert_eq!(
            (result, error.raw_os_error()),
            (-1, Some(libc::EINPROGRESS))
        );
        assert!(connected(&stream, Duration::from_secs(10)));
        stream.set_nonblocking(false).unwrap();

        let mapped = format!("[::ffff:127.0.0.1]:{port}").parse().unwrap();
        let mapped = TcpStream::connect_timeout(&mapped, Duration::from_secs(10)).unwrap();
        for mut stream in [stream, mapped] {
            let mut received = vec![0; greeting.len()];
            stream.read_exact(&mut received).unwrap();
            assert_eq!(received, greeting.as_bytes());
        }
    }

    /// Whether a connection in progress is established in time.
    fn connected(stream: &TcpStream, limit: Duration) -> bool {
        let mut poll = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: one live pollfd.
        let ready = unsafe { libc::poll(&raw mut poll, 1, limit.as_millis() as i32) };
        ready == 1 && stream.take_error().unwrap().is_none()
    }

    fn stalled(port: u16, dir: &Path) {
        let raw = [sockaddr(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)), 0];
        let mut waiting = Vec::new();
        loop {
            let stream = tcp_socket(libc::SOCK_NONBLOCK);
            // SAFETY: `raw` is a live sockaddr_in.
            unsafe { libc::connect(stream.as_raw_fd(), raw.as_ptr().cast(), 16) };
            let connected = connected(&stream, Duration::from_millis(300));
            waiting.push(stream);
            if !connected {
                break;
            }
            assert!(waiting.len() < 100, "the backlog does not fill up");
        }
        let (about_to_connect, started) = mpsc::channel();
        let stuck = thread::spawn(move || {
            about_to_connect.send(()).unwrap();
            TcpStream::connect(("127.0.0.1", port))
        });
        started.recv().unwrap();
        thread::sleep(Duration::from_millis(200));

        let start = Instant::now();
        let path = dir.join("other.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        UnixStream::connect(&path).unwrap();
        TcpStream::connect("127.0.0.1:1").expect_err("another port");
        assert!(start.elapsed() < Duration::from_millis(500));
        assert!(!stuck.is_finished(), "the connect was supposed to hang");
    }

    /// A supervisor of its own, to be killed.
    pub fn act_as_supervisor(dir: &Path) {
        let mut supervisor = Supervisor::new(Mode::Namespaces);
        supervisor.plan.linux = Some(LinuxPlan::Namespaces {
            supervisor: std::process::id() as i32,
        });
        fs::write(
            dir.join("plan.json"),
            serde_json::to_vec(&supervisor.plan).unwrap(),
        )
        .unwrap();
        // Its own temp dir would be left behind by the kill.
        let program = Path::new("/bin/sh");
        let mut command = Command::new(env!("CARGO_BIN_EXE_px"));
        command
            .arg0("px")
            .arg(ENTER_SANDBOX)
            .args([dir, program, program])
            .args(["-c", "echo target runs; exec sleep 600"]);
        drop(supervisor);
        command.status().unwrap();
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    pub const RESOLVERS: [&str; 1] = ["/var/run/mDNSResponder"];
    /// Of a denied executable that a shell tries to run: not executable.
    pub const BLOCKED_EXIT: i32 = 126;
    /// What the target leaves in a temp dir with a `config.yaml`.
    pub const TEMP_DIR_WITH_CONFIG: [&str; 1] = ["config.yaml"];
    const TARGET: &str = "PX_TEST_TARGET";

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub enum Mode {
        Seatbelt,
    }

    pub fn modes() -> [Mode; 1] {
        [Mode::Seatbelt]
    }

    pub fn strictest() -> Option<Mode> {
        Some(Mode::Seatbelt)
    }

    pub fn greeting(_: Mode) -> &'static str {
        "tcp\n"
    }

    pub fn complete(plan: &Plan) -> Plan {
        plan.clone()
    }

    pub fn run(supervisor: &Supervisor, mut command: Command) -> Output {
        supervisor.write_plan(&supervisor.plan);
        finish(command.spawn().unwrap())
    }

    unsafe extern "C" {
        /// The decision of the kernel for the profile of `pid`; 0 is "allowed".
        /// Not in any header, but exported for as long as there has been a sandbox.
        fn sandbox_check(pid: libc::pid_t, operation: *const libc::c_char, filter: i32, ...)
        -> i32;
    }

    /// The operations with which a program can have another one started for it.
    fn denied_operations() -> Vec<&'static str> {
        [c"job-creation", c"lsopen", c"appleevent-send"]
            .into_iter()
            // SAFETY: a live string; filter 0 takes no further argument.
            .filter(|operation| unsafe {
                sandbox_check(std::process::id() as i32, operation.as_ptr(), 0) != 0
            })
            .map(|operation| operation.to_str().unwrap())
            .collect()
    }

    pub fn inside(role: &str, _port: u16) {
        match role {
            "operations" => assert_eq!(
                denied_operations(),
                ["job-creation", "lsopen", "appleevent-send"]
            ),
            "resolve" => {
                let name = std::env::var(TARGET).unwrap();
                let found = std::net::ToSocketAddrs::to_socket_addrs(&(name.as_str(), 443));
                assert!(found.is_err(), "{name} was resolved");
            }
            _ => panic!("unknown role {role}"),
        }
    }

    #[test]
    fn nothing_can_be_started_through_the_system() {
        assert_eq!(denied_operations(), [""; 0], "outside the sandbox");
        Supervisor::new(Mode::Seatbelt).run_inside("operations");
    }

    #[test]
    fn names_are_not_resolved_locally() {
        let name = "example.com";
        if std::net::ToSocketAddrs::to_socket_addrs(&(name, 443)).is_err() {
            eprintln!("SKIPPED: {name} cannot be resolved outside the sandbox either");
            return;
        }
        let mut supervisor = Supervisor::new(Mode::Seatbelt);
        supervisor.env(TARGET, name);
        supervisor.run_inside("resolve");
    }

    /// Removed also if an assertion fails: launchd would restart it forever.
    struct Job(String);

    impl Job {
        fn new(kind: &str) -> Self {
            Self(format!("px-test-{}-{kind}", std::process::id()))
        }

        /// A job that creates `marker`.
        fn submission<'a>(&'a self, marker: &'a Path) -> [&'a str; 6] {
            let marker = marker.to_str().unwrap();
            ["submit", "-l", &self.0, "--", "/usr/bin/touch", marker]
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // Fails if there is none.
            let _ = Command::new("/bin/launchctl")
                .args(["remove", &self.0])
                .output();
        }
    }

    #[test]
    fn launchd_takes_no_jobs() {
        let supervisor = Supervisor::new(Mode::Seatbelt);
        let (job, marker) = (Job::new("inside"), supervisor.work_path("inside"));
        let output = supervisor.run("/bin/launchctl", &job.submission(&marker));
        assert!(!output.status.success(), "{output:?}");

        // The same from outside does work, so it was not for another reason. It is
        // also what to wait for before concluding that the first one did not start.
        let (job, control) = (Job::new("outside"), supervisor.work_path("outside"));
        let submitted = Command::new("/bin/launchctl")
            .args(job.submission(&control))
            .status();
        assert!(submitted.unwrap().success());
        eventually("the job from outside runs", || control.exists());
        assert!(!marker.exists());
    }

    #[test]
    fn the_keychain_can_still_be_asked() {
        for args in [
            &["list-keychains"][..],
            // Nothing has this name, and that is the answer.
            &["find-generic-password", "-s", "px-test-no-such-item"],
        ] {
            let outside = Command::new("/usr/bin/security")
                .args(args)
                .output()
                .unwrap();
            let inside = Supervisor::new(Mode::Seatbelt).run("/usr/bin/security", args);
            assert_eq!(
                (inside.status, &inside.stdout, &inside.stderr),
                (outside.status, &outside.stdout, &outside.stderr)
            );
        }
    }

    #[test]
    fn the_temp_dir_cannot_be_replaced_through_its_parent() {
        let mut supervisor = Supervisor::new(Mode::Seatbelt);
        let parent = supervisor.work_path("parent");
        let replacement = supervisor.work_path("replacement");
        fs::create_dir_all(replacement.join("px")).unwrap();
        fs::create_dir(&parent).unwrap();
        let dir = parent.join("px");
        fs::rename(&supervisor.dir.0, &dir).unwrap();
        let old = std::mem::replace(&mut supervisor.dir.0, dir);
        fs::write(supervisor.path("config.yaml"), "original").unwrap();
        let args = [&parent, &replacement].map(|path| path.to_str().unwrap());
        let script = r#"echo x > "$1/px/config.yaml"; mv "$0" "$0.old"; mv "$1" "$0"; exit 0"#;
        let output = supervisor.run("/bin/sh", &["-c", script, args[0], args[1]]);
        assert!(output.status.success(), "{output:?}");
        let config = fs::read(supervisor.path("config.yaml")).unwrap();
        assert_eq!(config, b"original");
        fs::rename(&supervisor.dir.0, &old).unwrap();
        supervisor.dir.0 = old;
    }

    #[test]
    fn a_profile_that_cannot_be_applied_is_fatal() {
        // A process has one profile. Under another one nono's is refused.
        let supervisor = Supervisor::new(Mode::Seatbelt);
        let target = supervisor.program("target");
        supervisor.write_plan(&supervisor.plan);
        let output = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", "(version 1)(allow default)"])
            .args([env!("CARGO_BIN_EXE_px"), ENTER_SANDBOX])
            .args([&supervisor.dir.0, &target, &target])
            .output()
            .unwrap();
        assert!(!supervisor.ran("target"));
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(output.stdout, b"");
        // The system may have printed a line of its own.
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.lines().any(|line| line.starts_with("px: ")),
            "{error}"
        );
    }
}
