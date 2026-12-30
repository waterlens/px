//! Drives `px __enter-sandbox` on the real kernel, playing the supervisor's
//! part. What has to be observed from inside the sandbox is done by this same
//! test binary: see `inside`.
//!
//! Tests for all platforms come first; then one module for each.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
    UdpSocket,
};
use std::os::fd::{AsRawFd, FromRawFd};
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
const ADDRESSES: &str = "PX_TEST_ADDRESSES";
const TARGET: &str = "PX_TEST_TARGET";
const MODE: &str = "PX_TEST_MODE";
const IPV6: &str = "PX_TEST_IPV6";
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
            ..Plan::default()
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
        let marker = self.work_path(&format!("{name}.ran"));
        self.script(name, &format!(": > '{}'", marker.display()))
    }

    /// Write a script in `bin/`. Scripts in `bin/` must have distinct contents
    /// so `px lock` does not treat them as shared version-manager shims.
    fn script(&self, name: &str, body: &str) -> PathBuf {
        fs::create_dir_all(self.work_path("bin")).unwrap();
        let path = self.work_path("bin").join(name);
        common::write_program(&path, &format!("#!/bin/sh\n{body}\n"), 0o755);
        path
    }

    /// Lock `program` via `px lock` (using isolated dirs in the workspace) and
    /// return `(orig, locked)` for `Plan::restore_mounts`.
    fn lock(&self, program: &Path) -> (PathBuf, PathBuf) {
        let name = program.file_name().unwrap().to_str().unwrap();
        let config = self.work_path("config.toml");
        let target = format!("[targets.{name}]\nbin = '{}'\n", program.display());
        fs::write(&config, target).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_px"))
            .args(["lock", name])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("PX_CONFIG", &config)
            .env("HOME", self.work_path("home"))
            .env("XDG_DATA_HOME", self.work_path("data"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let real = program.canonicalize().unwrap();
        px::lock::locked_pair(&real).unwrap_or_else(|| panic!("not locked: {output:?}"))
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
        let this = std::env::current_exe().unwrap();
        let command = [&[this.to_str().unwrap()][..], &INSIDE].concat();
        let output = self.run_role(role, &command);
        assert!(
            output.status.success(),
            "{role} in {:?} mode: {}\n{}{}",
            self.mode,
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Run `command` (entering `inside` in this binary or a copy) under
    /// `ROLE = role` with all proxy environment variables stripped.
    fn run_role(&mut self, role: &str, command: &[&str]) -> Output {
        self.env(ROLE, role);
        let dir = self.work.0.to_str().unwrap().to_string();
        self.env(DIR, dir);
        self.env(PORT, self.plan.port.to_string());
        self.env(GREETING, platform::greeting(self.mode));
        self.env(MODE, format!("{:?}", self.mode));
        self.env(IPV6, if has_ipv6() { "1" } else { "" });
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
        args.extend(command);
        self.run("/usr/bin/env", &args)
    }

    /// `run_inside`, while `outside` works with the work dir next to it.
    fn run_beside(&mut self, role: &str, outside: impl FnOnce(&Path) + Send) {
        /// Also if the target fails: then the outside stops waiting for it.
        struct Ended<'a>(&'a Path);
        impl Drop for Ended<'_> {
            fn drop(&mut self) {
                post(self.0, "ended", "");
            }
        }
        let work = self.work.0.clone();
        thread::scope(|scope| {
            let outside = scope.spawn(|| outside(&work));
            let ended = Ended(&work);
            self.run_inside(role);
            drop(ended);
            outside.join().unwrap();
        });
    }
}

/// Hand `content` to the other side of the sandbox, all at once.
fn post(dir: &Path, name: &str, content: &str) {
    let partial = dir.join(format!("{name}.partial"));
    fs::write(&partial, content).unwrap();
    fs::rename(partial, dir.join(name)).unwrap();
}

/// Wait for what the other side posts.
fn collect(dir: &Path, name: &str) -> String {
    let path = dir.join(name);
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Ok(content) = fs::read_to_string(&path) {
            return content;
        }
        let ended = dir.join("ended").exists();
        assert!(
            Instant::now() < deadline && !ended,
            "nothing posted as {name}"
        );
        thread::sleep(Duration::from_millis(10));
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

/// An address of this machine.
struct Own {
    ip: IpAddr,
    /// Of IPv4 addresses.
    netmask: Option<Ipv4Addr>,
    tunnel: bool,
}

/// The addresses of this machine other than loopback and IPv6 link-local.
fn addresses_of_this_machine() -> Vec<Own> {
    let mut list = std::ptr::null_mut();
    let mut found = Vec::new();
    // SAFETY: the list and all it points to are valid until `freeifaddrs`.
    unsafe {
        assert_eq!(libc::getifaddrs(&raw mut list), 0);
        let mut next = list;
        while let Some(interface) = next.as_ref() {
            next = interface.ifa_next;
            let flags = interface.ifa_flags as i32;
            let Some(address) = interface.ifa_addr.as_ref() else {
                continue;
            };
            let ip = match i32::from(address.sa_family) {
                libc::AF_INET => {
                    let address = &*interface.ifa_addr.cast::<libc::sockaddr_in>();
                    IpAddr::V4(u32::from_be(address.sin_addr.s_addr).into())
                }
                libc::AF_INET6 => {
                    let address = &*interface.ifa_addr.cast::<libc::sockaddr_in6>();
                    IpAddr::V6(address.sin6_addr.s6_addr.into())
                }
                _ => continue,
            };
            let link_local = matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local());
            if flags & libc::IFF_UP == 0 || ip.is_loopback() || link_local {
                continue;
            }
            let netmask = if ip.is_ipv4() && !interface.ifa_netmask.is_null() {
                let netmask = &*interface.ifa_netmask.cast::<libc::sockaddr_in>();
                Some(u32::from_be(netmask.sin_addr.s_addr).into())
            } else {
                None
            };
            let tunnel = flags & libc::IFF_POINTOPOINT != 0;
            found.push(Own {
                ip,
                netmask,
                tunnel,
            });
        }
        libc::freeifaddrs(list);
    }
    found
}

/// An IPv4 address of this machine that is not its loopback. Those of tunnels
/// do not count: whoever runs the tunnel may answer instead of the machine.
fn lan_address() -> Option<IpAddr> {
    let mut addresses = addresses_of_this_machine().into_iter();
    addresses
        .find(|own| own.ip.is_ipv4() && !own.tunnel)
        .map(|own| own.ip)
}

/// An address in the network of `lan_address` that is not this machine's.
fn neighbour() -> Option<IpAddr> {
    let own = addresses_of_this_machine();
    let lan = own.iter().find(|own| own.ip.is_ipv4() && !own.tunnel)?;
    let (IpAddr::V4(ip), Some(netmask)) = (lan.ip, lan.netmask) else {
        return None;
    };
    let (ip, netmask) = (u32::from(ip), u32::from(netmask));
    let hosts = (1..=2).map(|host| (ip & netmask) | host);
    let mut others = hosts.filter(|&host| host & !netmask != !netmask && host != ip);
    others.next().map(|host| Ipv4Addr::from(host).into())
}

/// Each address of this machine, as it is and, if IPv6 can take it, mapped.
fn other_addresses() -> Vec<IpAddr> {
    let ipv6 = has_ipv6();
    let mut list = Vec::new();
    for Own { ip, .. } in addresses_of_this_machine() {
        match ip {
            IpAddr::V4(v4) => {
                list.push(ip);
                list.extend(ipv6.then(|| IpAddr::from(v4.to_ipv6_mapped())));
            }
            IpAddr::V6(_) if ipv6 => list.push(ip),
            IpAddr::V6(_) => {}
        }
    }
    list
}

/// Whether this machine has `::1`.
fn has_ipv6() -> bool {
    let has = TcpListener::bind("[::1]:0").is_ok();
    if !has {
        eprintln!("SKIPPED for IPv6: this machine has no ::1");
    }
    has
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
            "[::ffff:1.1.1.1]:443".to_string(),
        ];
        match neighbour() {
            Some(ip) => blocked.extend([9, proxy_port].map(|p| SocketAddr::new(ip, p).to_string())),
            None => eprintln!("SKIPPED: other machines in the LAN, this one is in none"),
        }
        // Nothing listens there, so any answer but a refusal means it got through.
        let mut this_machine: Vec<_> = other_addresses().into_iter().map(|ip| (ip, 9)).collect();
        let mut listeners = Vec::new();
        if cfg!(target_os = "macos") {
            // Seatbelt cannot tell these from loopback, where TCP is open.
            this_machine.push((Ipv4Addr::LOCALHOST.into(), 9));
            if has_ipv6() {
                this_machine.push((Ipv6Addr::LOCALHOST.into(), 9));
            }
            let udp = this_machine
                .into_iter()
                .map(|a| SocketAddr::from(a).to_string());
            supervisor.env(ADDRESSES, udp.collect::<Vec<_>>().join(","));
        } else {
            blocked.extend(
                this_machine
                    .into_iter()
                    .map(|a| SocketAddr::from(a).to_string()),
            );
        }
        match lan_address().filter(|_| cfg!(target_os = "linux")) {
            Some(address) => {
                // Landlock only sees that the second one has the right port.
                for port in [0, proxy_port] {
                    let listener = reachable_listener((address, port));
                    blocked.push(listener.local_addr().unwrap().to_string());
                    listeners.push(listener);
                }
            }
            None => eprintln!("SKIPPED: LAN listeners, this machine has none or is a Mac"),
        }
        // Other services on the host's loopback, also by way of "this host".
        for service in loopback_services() {
            let address = service.local_addr().unwrap();
            let mut ips = match address {
                SocketAddr::V4(_) => vec!["127.0.0.1", "0.0.0.0"],
                SocketAddr::V6(_) => vec!["::1", "::"],
            };
            if address.is_ipv4() && has_ipv6() {
                ips.push("::ffff:127.0.0.1");
            }
            for ip in ips {
                let ip = ip.parse().unwrap();
                blocked.push(SocketAddr::new(ip, address.port()).to_string());
            }
            listeners.push(service);
        }

        supervisor.env(BLOCKED, blocked.join(","));
        supervisor.run_inside("blocked");
        assert_untouched(&listeners);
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

#[test]
fn loopback_tcp_works() {
    for mode in modes() {
        Supervisor::new(mode).run_inside("loopback");
    }
}

#[test]
fn loopback_tcp_works_between_processes() {
    for mode in modes() {
        Supervisor::new(mode).run_inside("family");
    }
}

#[test]
fn localhost_reaches_a_listener_on_either_loopback_address() {
    for mode in modes() {
        Supervisor::new(mode).run_inside("localhost");
    }
}

#[test]
fn loopback_tcp_works_in_many_threads() {
    for mode in modes() {
        Supervisor::new(mode).run_inside("threads");
    }
}

/// As in an empty network, so that clients go on to the next address.
#[test]
fn a_loopback_port_without_a_listener_of_the_sandbox_is_closed() {
    for mode in modes() {
        let mut supervisor = Supervisor::new(mode);
        let services = loopback_services();
        supervisor.env(BLOCKED, listed(&services));
        supervisor.run_inside("closed-ports");
        assert_untouched(&services);
    }
}

#[test]
fn the_network_cannot_reach_a_listener_of_the_sandbox() {
    let mut binds = vec!["0.0.0.0:0".to_string()];
    if has_ipv6() {
        binds.extend(["[::]:0".into(), "[::ffff:0.0.0.0]:0".into()]);
    }
    for ip in other_addresses() {
        binds.push(SocketAddr::new(ip, 0).to_string());
    }
    probe_from_the_network(&binds);
}

/// Linux gives such a socket a port on all addresses.
#[test]
fn the_network_cannot_reach_a_listener_that_was_not_bound() {
    let mut how = vec!["listen".to_string()];
    if has_ipv6() {
        how.push("listen6".into());
    }
    probe_from_the_network(&how);
}

/// Run `exposed` with `how`, and try to connect to what it opens by every
/// address of this machine that the network may use.
fn probe_from_the_network(how: &[String]) {
    if addresses_of_this_machine().is_empty() {
        eprintln!("SKIPPED: this machine has no address but loopback");
    }
    for mode in modes() {
        let mut supervisor = Supervisor::new(mode);
        supervisor.env(ADDRESSES, how.join(","));
        supervisor.run_beside("exposed", |dir| {
            let ports: Vec<u16> = serde_json::from_str(&collect(dir, "ports")).unwrap();
            // Seatbelt does not keep the network out: nothing to see there.
            let ports = ports.into_iter().filter(|_| cfg!(target_os = "linux"));
            thread::scope(|scope| {
                for port in ports {
                    for own in addresses_of_this_machine() {
                        let address = SocketAddr::new(own.ip, port);
                        // Whoever else answers, the sandbox must not.
                        let probe = move || TcpStream::connect_timeout(&address, TIMEOUT / 30);
                        scope.spawn(probe);
                    }
                }
            });
            // Time for the last connection to arrive.
            thread::sleep(Duration::from_millis(100));
            post(dir, "probed", "");
        });
    }
}

#[test]
fn the_resolvers_of_this_machine_stay_out_of_reach() {
    let name = "example.com";
    let resolves = (name, 443).to_socket_addrs().is_ok();
    if !resolves {
        eprintln!("SKIPPED: {name} cannot be resolved outside the sandbox either");
    }
    let mut ports = platform::DNS.map(String::from).to_vec();
    if has_ipv6() {
        ports.push("[::1]:53".into());
    }
    for mode in modes() {
        let mut supervisor = Supervisor::new(mode);
        supervisor.env(BLOCKED, ports.join(","));
        if resolves {
            supervisor.env(TARGET, name);
        }
        // glibc then asks by TCP, as a loopback connect could.
        supervisor.env("RES_OPTIONS", "use-vc");
        supervisor.run_inside("dns");
    }
}

/// A development server in a child process, asked by way of `localhost`.
const WEB_SERVER: &str = r#"
import re, subprocess, sys, urllib.request
server = subprocess.Popen(
    [sys.executable, "-u", "-m", "http.server", "0", "--bind", "127.0.0.1",
     "--directory", sys.argv[1]],
    stdout=subprocess.PIPE, text=True)
try:
    port = re.search(r" port (\d+) ", server.stdout.readline()).group(1)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    page = opener.open(f"http://localhost:{port}/page", timeout=10)
    print(page.read().decode(), end="")
finally:
    server.kill()
"#;

#[test]
fn a_development_server_in_python_works() {
    let python = Command::new("python3")
        .args(["-c", "import http.server"])
        .output();
    if !python.is_ok_and(|output| output.status.success()) {
        eprintln!("SKIPPED: no python3 with http.server");
        return;
    }
    for mode in modes() {
        let supervisor = Supervisor::new(mode);
        fs::write(supervisor.work_path("page"), "served\n").unwrap();
        let dir = supervisor.work.0.to_str().unwrap();
        let output = supervisor.run("/usr/bin/env", &["python3", "-c", WEB_SERVER, dir]);
        assert_eq!(output.stdout, b"served\n", "{mode:?}: {output:?}");
        assert!(output.status.success(), "{mode:?}: {output:?}");
    }
}

/// Arguments requiring exact shell quoting to survive stub forwarding unchanged.
const AWKWARD: [&str; 6] = ["a b", "it's", "", "--", "-n", "*"];

#[test]
fn a_locked_script_runs_by_its_locked_path() {
    for mode in modes() {
        let mut supervisor = Supervisor::new(mode);
        let body = r#"cat "${0%/*}/beside"; printf '%s|' locked-script "$0" "$@"; exit 7"#;
        let (orig, locked) = supervisor.lock(&supervisor.script("locked-script", body));
        fs::write(supervisor.work_path("bin/beside"), "found beside it\n").unwrap();
        supervisor.plan.restore_mounts = vec![(orig.clone(), locked.clone())];
        let output = supervisor.run(&locked, &AWKWARD);
        let seen = if platform::restores(mode) {
            &locked
        } else {
            &orig
        };
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!(
                "found beside it\nlocked-script|{}|a b|it's||--|-n|*|",
                seen.display()
            ),
            "{mode:?}: {output:?}"
        );
        assert_eq!(output.status.code(), Some(7), "{mode:?}: {output:?}");
    }
}

#[test]
fn a_locked_binary_runs_by_its_locked_path() {
    for mode in modes() {
        let mut supervisor = Supervisor::new(mode);
        let copy = supervisor.work_path("locked-binary");
        let copied = Command::new("cp")
            .arg(std::env::current_exe().unwrap())
            .arg(&copy)
            .status();
        assert!(copied.unwrap().success());
        let (orig, locked) = supervisor.lock(&copy);
        supervisor.plan.restore_mounts = vec![(orig.clone(), locked.clone())];
        let command = [&[locked.to_str().unwrap()][..], &INSIDE, &["--"], &AWKWARD].concat();
        let output = supervisor.run_role("locked", &command);
        assert_eq!(output.status.code(), Some(7), "{mode:?}: {output:?}");
        assert!(
            output.stdout.ends_with(b"\nthe program ran\n"),
            "{output:?}"
        );

        let seen = fs::read_to_string(supervisor.work_path("seen")).unwrap();
        let seen: serde_json::Value = serde_json::from_str(&seen).unwrap();
        assert_eq!(seen["args"], serde_json::json!(command[1..]), "{mode:?}");
        assert_eq!(seen["argv0"], locked.to_str().unwrap(), "{mode:?}");
        if cfg!(target_os = "linux") {
            let exe = if platform::restores(mode) {
                &locked
            } else {
                &orig
            };
            assert_eq!(seen["exe"], exe.to_str().unwrap(), "{mode:?}");
        }
    }
}

/// Stale or mismatched `restore_mounts` entries (from upgrades or deletions
/// between planning and sandbox entry) are skipped safely.
#[test]
fn restore_mounts_that_do_not_hold_any_more_are_left_out() {
    for mode in modes() {
        let mut supervisor = Supervisor::new(mode);
        let print = |what: &str| format!(r#"printf '%s|' {what} "$0""#);
        let upgraded = supervisor.lock(&supervisor.script("upgraded", &print("v1")));
        let damaged = supervisor.lock(&supervisor.script("damaged", &print("damaged")));
        let other = supervisor.lock(&supervisor.script("other", &print("other")));
        // Upgrade `upgraded` over its stub while leaving `.px-orig.upgraded` beside it.
        let new = supervisor.script("upgraded.new", &print("v2"));
        fs::rename(new, &upgraded.1).unwrap();
        fs::remove_file(&damaged.0).unwrap();
        let missing = supervisor.work_path("missing");
        supervisor.plan.restore_mounts = vec![
            upgraded.clone(),
            damaged,
            (missing.join(".px-orig.tool"), missing.join("tool")),
            // Mismatched pair: `upgraded`'s backup paired with `other`'s stub.
            (upgraded.0.clone(), other.1.clone()),
        ];
        let programs = [&upgraded.1, &other.1].map(|path| path.to_str().unwrap());
        let output = supervisor.run(
            "/bin/sh",
            &["-c", r#""$0" && "$1""#, programs[0], programs[1]],
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("v2|{}|other|{}|", upgraded.1.display(), other.0.display()),
            "{mode:?}: {output:?}"
        );
        assert!(output.status.success(), "{mode:?}: {output:?}");
    }
}

/// Even without a `restore_mounts` entry (e.g. a binary locked after planning
/// or invoked indirectly), the stub passes inside the kernel sandbox.
#[test]
fn a_locked_program_runs_through_its_stub_without_a_restore_mount() {
    for mode in modes() {
        let supervisor = Supervisor::new(mode);
        let body = r#"printf '%s|' unannounced "$0" "$@""#;
        let (orig, locked) = supervisor.lock(&supervisor.script("unannounced", body));
        let output = supervisor.run(&locked, &["x"]);
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("unannounced|{}|x|", orig.display()),
            "{mode:?}: {output:?}"
        );
        assert!(output.status.success(), "{mode:?}: {output:?}");
    }
}

/// A locked program used as a `#!` interpreter, with no `restore_mounts`
/// entry: Linux runs the stub as a nested interpreter, while macOS rejects
/// script interpreters (`execve` fails with `ENOEXEC`, and `execvp`, which px
/// uses, falls back to `/bin/sh`).
#[test]
fn a_script_whose_interpreter_is_locked_is_run_by_it_on_linux_only() {
    for mode in modes() {
        let supervisor = Supervisor::new(mode);
        fs::create_dir_all(supervisor.work_path("bin")).unwrap();
        let interpreter = supervisor.work_path("bin/printer");
        let copied = Command::new("cp")
            .arg("/bin/cat")
            .arg(&interpreter)
            .status();
        assert!(copied.unwrap().success());
        let (_, locked) = supervisor.lock(&interpreter);
        let script = supervisor.work_path("bin/printed");
        let text = format!("#!{}\necho run by sh\n", locked.display());
        common::write_program(&script, &text, 0o755);
        let output = supervisor.run(&script, &[]);
        let printed = match cfg!(target_os = "macos") {
            true => "run by sh\n",
            false => &text,
        };
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            printed,
            "{mode:?}: {output:?}"
        );
        assert!(output.status.success(), "{mode:?}: {output:?}");
    }
}

#[test]
fn a_denied_locked_program_is_blocked_by_both_its_paths() {
    let strictest = platform::strictest();
    for mode in modes() {
        let mut supervisor = Supervisor::new(mode);
        let denied = supervisor.program("denied");
        let (orig, locked) = supervisor.lock(&denied);
        // In namespace mode `restore_mounts` bind-mounts the binary first, and
        // `deny_executables` masks both paths on top.
        supervisor.plan.restore_mounts = vec![(orig.clone(), locked.clone())];
        supervisor.plan.deny_executables = vec![denied.to_str().unwrap().into()];
        let blocked = platform::BLOCKED_EXIT;
        for program in [&locked, &orig] {
            let output = supervisor.run(program, &[]);
            assert_eq!(output.status.code(), Some(blocked), "{mode:?}: {output:?}");
            assert_eq!(output.stdout, b"", "{mode:?}");
        }
        if Some(mode) == strictest {
            // Also check enforcement across grandchild processes.
            let script =
                r#"for program; do sh -c 'sh -c "\"\$0\"; echo \$?" "$0"' "$program"; done"#;
            let programs = [&locked, &orig].map(|path| path.to_str().unwrap());
            let output =
                supervisor.run("/bin/sh", &[&["-c", script, "sh"][..], &programs].concat());
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                format!("{blocked}\n{blocked}\n"),
                "{output:?}"
            );
        }
        assert!(!supervisor.ran("denied"), "{mode:?}");
    }
}

/// Invoking `px __locked` inside the sandbox remains subject to the sandbox's
/// network restrictions.
#[test]
fn the_command_behind_lock_stubs_is_no_way_out() {
    let px = env!("CARGO_BIN_EXE_px");
    let this = std::env::current_exe().unwrap();
    let command = [
        &[px, "__locked", "/no/such/stub", this.to_str().unwrap()][..],
        &INSIDE,
    ]
    .concat();
    for mode in modes() {
        let mut supervisor = Supervisor::new(mode);
        supervisor.env(BLOCKED, "1.1.1.1:443");
        let output = supervisor.run_role("blocked", &command);
        assert!(output.status.success(), "{mode:?}: {output:?}");
    }
}

/// Listeners of the host on its loopback, which the sandbox must not reach.
/// Seatbelt cannot tell them from the sandbox's own: none on macOS.
fn loopback_services() -> Vec<TcpListener> {
    if cfg!(target_os = "macos") {
        return Vec::new();
    }
    let mut ips = vec!["127.0.0.1"];
    if has_ipv6() {
        ips.push("::1");
    }
    let listen = |ip| TcpListener::bind((ip, 0)).unwrap();
    let listeners: Vec<_> = ips.into_iter().map(listen).collect();
    for listener in &listeners {
        listener.set_nonblocking(true).unwrap();
    }
    listeners
}

/// The addresses of `listeners`, as the variables list them.
fn listed(listeners: &[TcpListener]) -> String {
    let addresses = listeners
        .iter()
        .map(|l| l.local_addr().unwrap().to_string());
    addresses.collect::<Vec<_>>().join(",")
}

/// Nonblocking listeners that nobody may have connected to.
fn assert_untouched(listeners: &[TcpListener]) {
    for listener in listeners {
        let error = listener.accept().expect_err("the sandbox got through");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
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
            addresses(BLOCKED).into_iter().for_each(assert_blocked);
            addresses(ADDRESSES).into_iter().for_each(assert_no_udp);
        }
        "loopback" => loopback(),
        "family" => family(),
        "child" => child(),
        "localhost" => localhost(),
        "threads" => threads(),
        "closed-ports" => {
            let mut closed = addresses(BLOCKED);
            for ip in loopbacks().into_iter().chain(more_loopbacks()) {
                let listener = TcpListener::bind((ip, 0)).unwrap();
                closed.push(listener.local_addr().unwrap());
                stop_listening(listener);
            }
            for address in closed {
                let error = TcpStream::connect(address).expect_err("nobody listens");
                let errno = error.raw_os_error();
                assert_eq!(errno, Some(libc::ECONNREFUSED), "{address}: {error}");
            }
        }
        "exposed" => exposed(Path::new(&var(DIR))),
        "dns" => dns(),
        "unix" => unix_sockets(Path::new(&var(DIR))),
        "terminal" => terminal(),
        "children" => {
            // SAFETY: reaps children of this process; there should be none.
            while unsafe { libc::wait(std::ptr::null_mut()) } > 0 {}
            let error = io::Error::last_os_error();
            assert_eq!(error.raw_os_error(), Some(libc::ECHILD));
        }
        "locked" => locked(Path::new(&var(DIR))),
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

/// Refused at once by the kernel, not merely unanswered. On this machine's
/// loopback that may also look like a closed port.
fn assert_blocked(address: SocketAddr) {
    let ip = address.ip().to_canonical();
    let local = ip.is_loopback() || ip.is_unspecified();
    let error = TcpStream::connect_timeout(&address, Duration::from_secs(5))
        .expect_err(&format!("TCP to {address}"));
    let closed = local && error.raw_os_error() == Some(libc::ECONNREFUSED);
    assert!(closed || refused(&error), "TCP to {address}: {error}");
    // A private loopback takes the datagram; nobody is there.
    if !local {
        assert_no_udp(address);
    }
}

fn assert_no_udp(address: SocketAddr) {
    let wildcard = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let error = UdpSocket::bind(wildcard)
        .and_then(|socket| socket.send_to(b"x", address))
        .expect_err(&format!("UDP to {address}"));
    assert!(refused(&error), "UDP to {address}: {error}");
}

/// Whether the sandbox, the empty network or a kernel without IPv6 refused.
fn refused(error: &io::Error) -> bool {
    let errno = error.raw_os_error();
    match cfg!(target_os = "macos") {
        true => errno == Some(libc::EPERM),
        false => matches!(
            errno,
            Some(
                libc::EACCES
                    | libc::EPERM
                    | libc::ENETUNREACH
                    | libc::EADDRNOTAVAIL
                    | libc::EAFNOSUPPORT
            )
        ),
    }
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

fn ipv6() -> bool {
    std::env::var(IPV6).is_ok_and(|value| value == "1")
}

/// `127.0.0.1` and, where the machine has it, `::1`.
fn loopbacks() -> Vec<IpAddr> {
    let mut list = vec![Ipv4Addr::LOCALHOST.into()];
    if ipv6() {
        list.push(Ipv6Addr::LOCALHOST.into());
    }
    list
}

/// What Linux also counts as loopback: the rest of 127.0.0.0/8, and the
/// mapped form.
fn more_loopbacks() -> Vec<IpAddr> {
    let mut list = Vec::new();
    if cfg!(target_os = "linux") {
        list.push(Ipv4Addr::new(127, 0, 0, 2).into());
        if ipv6() {
            list.push(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into());
        }
    }
    list
}

/// The socket addresses listed in the variable `name`.
fn addresses(name: &str) -> Vec<SocketAddr> {
    let list = std::env::var(name).unwrap_or_default();
    let list = list.split(',').filter(|address| !address.is_empty());
    list.map(|address| address.parse().unwrap()).collect()
}

/// Not just closed: until a child that another test has just forked executes
/// its program, it holds every descriptor that its parent had then, also the
/// copy of Linux's broker, which runs in the test process. macOS has none, and
/// refuses this with ENOTCONN.
fn stop_listening(listener: TcpListener) {
    // SAFETY: scalar arguments on an open socket.
    unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
}

fn ask(mut stream: &TcpStream) {
    stream.write_all(b"ping\n").unwrap();
    expect(stream, b"pong\n");
}

fn answer(mut stream: &TcpStream) {
    expect(stream, b"ping\n");
    stream.write_all(b"pong\n").unwrap();
}

fn expect(mut stream: &TcpStream, expected: &[u8]) {
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut received = vec![0; expected.len()];
    stream.read_exact(&mut received).unwrap();
    assert_eq!(received, expected);
}

/// Bytes both ways between the two ends of one connection.
fn round_trip(client: &TcpStream, server: &TcpStream) {
    thread::scope(|scope| {
        scope.spawn(|| answer(server));
        ask(client);
    });
}

/// On each loopback address, to a port of its choice and to a given one;
/// connected with and without blocking.
fn loopback() {
    for ip in loopbacks().into_iter().chain(more_loopbacks()) {
        let bind = |port| TcpListener::bind((ip, port)).unwrap_or_else(|e| panic!("{ip}: {e}"));
        // Another process may take the port between the two binds.
        let given = (0..100).find_map(|_| {
            let port = bind(0).local_addr().unwrap().port();
            TcpListener::bind((ip, port)).ok()
        });
        let given = given.unwrap_or_else(|| panic!("{ip}: no port stays free"));
        for listener in [bind(0), given] {
            let address = listener.local_addr().unwrap();
            assert!(address.ip() == ip && address.port() != 0, "{address}");
            // The second connects without blocking and waits with poll.
            let connects: [fn(SocketAddr) -> io::Result<TcpStream>; 2] =
                [TcpStream::connect, |address| {
                    TcpStream::connect_timeout(&address, TIMEOUT)
                }];
            for connect in connects {
                let client = connect(address).unwrap_or_else(|e| panic!("{address}: {e}"));
                let (server, peer) = listener.accept().unwrap();
                assert_eq!(peer, client.local_addr().unwrap());
                round_trip(&client, &server);
            }
        }
    }
}

/// Parent and child each listen, and each connects to the other.
fn family() {
    let listen = |ip| TcpListener::bind((ip, 0)).unwrap();
    let listeners: Vec<_> = loopbacks().into_iter().map(listen).collect();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(INSIDE)
        .env(ROLE, "child")
        .env(ADDRESSES, listed(&listeners))
        .spawn()
        .unwrap();
    for listener in &listeners {
        let (stream, _) = listener.accept().unwrap();
        let mut address = String::new();
        BufReader::new(&stream).read_line(&mut address).unwrap();
        ask(&TcpStream::connect(address.trim()).unwrap());
        (&stream).write_all(b"done\n").unwrap();
    }
    assert!(child.wait().unwrap().success());
}

fn child() {
    for address in addresses(ADDRESSES) {
        let listener = TcpListener::bind((address.ip(), 0)).unwrap();
        let mut parent = TcpStream::connect(address).unwrap();
        writeln!(parent, "{}", listener.local_addr().unwrap()).unwrap();
        answer(&listener.accept().unwrap().0);
        expect(&parent, b"done\n");
    }
}

/// The loopback address without the listener refuses like a closed port, so
/// that clients go on to the other one.
fn localhost() {
    let names = ("localhost", 0).to_socket_addrs().unwrap();
    let names: Vec<_> = names.map(|address| address.ip()).collect();
    let loopback = names.iter().all(IpAddr::is_loopback);
    assert!(loopback && !names.is_empty(), "{names:?}");
    for ip in loopbacks() {
        let listener = TcpListener::bind((ip, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        for other in loopbacks().into_iter().filter(|other| *other != ip) {
            let error = TcpStream::connect((other, port)).expect_err("nobody listens");
            let errno = error.raw_os_error();
            assert_eq!(errno, Some(libc::ECONNREFUSED), "{other}, {port}: {error}");
        }
        if !names.contains(&ip) {
            eprintln!("SKIPPED: localhost is not {ip} on this machine");
            continue;
        }
        let client = TcpStream::connect(("localhost", port)).unwrap();
        let (server, _) = listener.accept().unwrap();
        round_trip(&client, &server);
    }
}

fn threads() {
    let ips = loopbacks();
    thread::scope(|scope| {
        for first in 0..8 {
            let ips = &ips;
            scope.spawn(move || {
                for round in 0..25 {
                    let ip = ips[(first + round) % ips.len()];
                    let listener = TcpListener::bind((ip, 0)).unwrap();
                    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                    round_trip(&client, &listener.accept().unwrap().0);
                }
            });
        }
    });
}

/// Listen as `ADDRESSES` says, and wait while the outside connects by the
/// network. In Linux host mode each must be refused, or, without `bind`, kept
/// on loopback. Seatbelt cannot keep the network out, so on macOS the target
/// may listen everywhere instead (see README).
fn exposed(dir: &Path) {
    let mode = std::env::var(MODE).unwrap();
    let (mut listeners, mut wrong) = (Vec::new(), Vec::new());
    for how in std::env::var(ADDRESSES).unwrap().split(',') {
        let listener = match how {
            "listen" => listen_unbound(libc::AF_INET),
            "listen6" => listen_unbound(libc::AF_INET6),
            address => TcpListener::bind(address.parse::<SocketAddr>().unwrap()),
        };
        let outcome = match &listener {
            Ok(listener) => format!("{how}: listens on {}", listener.local_addr().unwrap()),
            Err(error) => format!("{how}: {error}"),
        };
        let errno = listener.as_ref().err().and_then(io::Error::raw_os_error);
        let expected = match (mode.as_str(), &listener) {
            ("Host", Ok(listener)) => {
                let ip = listener.local_addr().unwrap().ip().to_canonical();
                how.starts_with("listen") && ip.is_loopback()
            }
            ("Host", Err(_)) => errno == Some(libc::EACCES),
            // macOS 27 refused the mapped ones; they lead nowhere else either.
            ("Seatbelt", _) => {
                let mapped = how
                    .parse::<SocketAddr>()
                    .is_ok_and(|a| a.ip() != a.ip().to_canonical());
                mapped || errno != Some(libc::EPERM)
            }
            _ => true,
        };
        if !expected {
            wrong.push(outcome);
        }
        listeners.extend(listener);
    }
    let ports: Vec<_> = listeners
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect();
    post(dir, "ports", &serde_json::to_string(&ports).unwrap());
    collect(dir, "probed");
    for listener in &listeners {
        listener.set_nonblocking(true).unwrap();
    }
    if mode != "Seatbelt" {
        assert_untouched(&listeners);
    }
    assert_eq!(wrong, [""; 0]);
}

/// A TCP socket that listens without having been bound.
fn listen_unbound(family: i32) -> io::Result<TcpListener> {
    // SAFETY: scalar arguments; the descriptor has no other owner.
    unsafe {
        let fd = libc::socket(family, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let listener = TcpListener::from_raw_fd(fd);
        match libc::listen(fd, 8) {
            0 => Ok(listener),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// A DNS query for the A record of example.com.
const QUERY: &[u8; 29] = b"\x12\x34\x01\x00\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";

/// Neither TCP nor UDP to a resolver's port, and no name resolved.
fn dns() {
    for address in addresses(BLOCKED) {
        let error = TcpStream::connect_timeout(&address, Duration::from_secs(5))
            .expect_err(&format!("TCP to {address}"));
        let errno = error.raw_os_error();
        // On macOS a closed port lets in whatever listens there later.
        let closed = errno == Some(libc::ECONNREFUSED) && cfg!(target_os = "linux");
        let denied = matches!(errno, Some(libc::EACCES | libc::EPERM));
        assert!(denied || closed, "TCP to {address}: {error}");
        let wildcard = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let answer = UdpSocket::bind(wildcard).and_then(|socket| {
            socket.set_read_timeout(Some(Duration::from_secs(1)))?;
            socket.connect(address)?;
            socket.send(QUERY)?;
            socket.recv(&mut [0; 512])
        });
        assert!(answer.is_err(), "UDP to {address}");
    }
    if let Ok(name) = std::env::var(TARGET) {
        let found = (name.as_str(), 443).to_socket_addrs();
        assert!(found.is_err(), "{name} was resolved: {found:?}");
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

/// Record `argv[0]`, `current_exe()`, and remaining args for a locked binary
/// copy, then exit 7.
fn locked(dir: &Path) {
    let mut args = std::env::args();
    let seen = serde_json::json!({
        "argv0": args.next(),
        "exe": std::env::current_exe().unwrap(),
        "args": args.collect::<Vec<_>>(),
    });
    post(dir, "seen", &seen.to_string());
    println!("\nthe program ran");
    std::process::exit(7);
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
    /// Where systemd-resolved listens, and where a resolver usually does; `[::1]:53`
    /// is added with IPv6.
    pub const DNS: [&str; 3] = ["127.0.0.53:53", "127.0.0.54:53", "127.0.0.1:53"];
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

    /// Whether `restore_mounts` bind-mounts the original binary over its stub.
    pub fn restores(mode: Mode) -> bool {
        mode == Mode::Namespaces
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
            "race-bind" => race_bind(),
            "race-loopback" => race_loopback(addresses(BLOCKED)[0]),
            "namespace" => {
                let mut ips = vec![
                    Ipv4Addr::UNSPECIFIED.into(),
                    Ipv4Addr::new(127, 0, 0, 2).into(),
                ];
                if ipv6() {
                    ips.push(IpAddr::from(Ipv6Addr::UNSPECIFIED));
                }
                for ip in ips {
                    let listener = TcpListener::bind((ip, 0)).unwrap();
                    let mut address = listener.local_addr().unwrap();
                    if ip.is_unspecified() {
                        address.set_ip(loopbacks()[usize::from(ip.is_ipv6())]);
                    }
                    let client = TcpStream::connect(address).unwrap();
                    round_trip(&client, &listener.accept().unwrap().0);
                }
            }
            "ownership" => ownership(&dir),
            "beside-the-proxy" => beside_the_proxy(port, &var(GREETING)),
            "special-sockets" => special_sockets(&dir),
            "signals" => connect_under_signals(port, &dir, false),
            "bind-signals" => connect_under_signals(port, &dir, true),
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
    fn swapping_a_loopback_address_does_not_get_past_the_broker() {
        if !has(Mode::Host) {
            return;
        }
        let mut supervisor = Supervisor::new(Mode::Host);
        let mut others = vec!["0.0.0.0:0".to_string()];
        if let Some(lan) = lan_address() {
            others.push(SocketAddr::new(lan, 0).to_string());
        }
        if has_ipv6() {
            others.push("[::]:0".into());
        }
        supervisor.env(ADDRESSES, others.join(","));
        supervisor.run_inside("race-bind");
        let services = loopback_services();
        supervisor.env(BLOCKED, services[0].local_addr().unwrap().to_string());
        supervisor.run_inside("race-loopback");
        assert_untouched(&services);
    }

    /// The network is empty: no port rules, and no host services.
    #[test]
    fn namespace_mode_allows_every_bind() {
        if !has(Mode::Namespaces) {
            return;
        }
        Supervisor::new(Mode::Namespaces).run_inside("namespace");
    }

    /// Only `127.0.0.1` is the proxy, not every loopback address on its port.
    #[test]
    fn the_proxys_port_number_elsewhere_on_loopback_is_the_sandboxs() {
        for mode in modes() {
            // That port number has to be free on those addresses.
            let mut supervisor = loop {
                let supervisor = Supervisor::new(mode);
                let port = supervisor.plan.port;
                let free = |ip| TcpListener::bind((ip, port)).is_ok();
                if free("127.0.0.2") && (!has_ipv6() || free("::1")) {
                    break supervisor;
                }
            };
            supervisor.run_inside("beside-the-proxy");
        }
    }

    #[test]
    fn only_listeners_of_the_sandbox_count_as_its_own() {
        for mode in modes() {
            let mut supervisor = Supervisor::new(mode);
            // On other loopback addresses, the port that the sandbox will use.
            let mut others = loop {
                let first = TcpListener::bind("127.0.0.2:0").unwrap();
                let port = first.local_addr().unwrap().port();
                if TcpListener::bind(("127.0.0.1", port)).is_err() {
                    continue;
                }
                if !has_ipv6() {
                    break vec![first];
                }
                if let Ok(second) = TcpListener::bind(("::1", port)) {
                    break vec![first, second];
                }
            };
            supervisor.env(BLOCKED, listed(&others));
            let group = reuse_port_listener("127.0.0.1:0".parse().unwrap()).unwrap();
            supervisor.env(ADDRESSES, group.local_addr().unwrap().to_string());
            others.push(group);
            for listener in &others {
                listener.set_nonblocking(true).unwrap();
            }
            supervisor.run_beside("ownership", |dir| {
                let taken = TcpListener::bind(collect(dir, "closed").as_str()).unwrap();
                taken.set_nonblocking(true).unwrap();
                post(dir, "taken", "");
                collect(dir, "tried");
                assert_untouched(&[taken]);
            });
            assert_untouched(&others);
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

    /// Both the locked path and `.px-orig.<name>` are mounted read-only inside
    /// the namespace sandbox and resist modification, rename, unlink, or unmount.
    #[test]
    fn the_program_of_a_lock_is_read_only_at_both_its_paths() {
        if !has(Mode::Namespaces) {
            return;
        }
        let mut supervisor = Supervisor::new(Mode::Namespaces);
        let program = supervisor.program("locked");
        let content = fs::read_to_string(&program).unwrap();
        let (orig, locked) = supervisor.lock(&program);
        let stub = fs::read(&locked).unwrap();
        supervisor.plan.restore_mounts = vec![(orig.clone(), locked.clone())];

        let script = r#"
            for path; do
                cat "$path"
                awk -v path="$path" '$5 == path { print substr($6, 1, 3) }' /proc/self/mountinfo
                echo changed >> "$path" || echo unchanged
                echo 'echo replaced' > "$path.new"; mv -f "$path.new" "$path"; rm -f "$path.new"
                rm -f "$path"; mv "$path" "$path.moved"; umount "$path"; unshare -rm umount "$path"
                cat "$path"
            done
        "#;
        let paths = [&locked, &orig].map(|path| path.to_str().unwrap());
        let output = supervisor.run("/bin/sh", &[&["-c", script, "sh"][..], &paths].concat());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("{content}ro,\nunchanged\n{content}").repeat(2),
            "{output:?}"
        );
        assert_eq!(fs::read(&locked).unwrap(), stub);
        assert_eq!(fs::read_to_string(&orig).unwrap(), content);
        let names = fs::read_dir(supervisor.work_path("bin")).unwrap();
        let mut names: Vec<_> = names.map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, [".px-orig.locked", "locked"]);
    }

    /// `mask_paths` covers both the locked path and `.px-orig.<name>` on top of
    /// `restore_mounts`.
    #[test]
    fn a_hidden_locked_program_is_hidden_by_both_its_paths() {
        if !has(Mode::Namespaces) {
            return;
        }
        let mut supervisor = Supervisor::new(Mode::Namespaces);
        let hidden = supervisor.program("hidden");
        let (orig, locked) = supervisor.lock(&hidden);
        supervisor.plan.restore_mounts = vec![(orig.clone(), locked.clone())];
        supervisor.plan.mask_paths = vec![hidden];
        let paths = [&locked, &orig].map(|path| path.to_str().unwrap());
        let output = supervisor.run(
            "/bin/sh",
            &["-c", r#"cat "$0" "$1" | wc -c"#, paths[0], paths[1]],
        );
        assert_eq!(output.stdout, b"0\n", "{output:?}");
    }

    #[test]
    fn fast_open_is_no_way_out() {
        for mode in modes() {
            let mut supervisor = Supervisor::new(mode);
            let mut blocked = vec!["1.1.1.1:443".to_string()];
            if let Some(address @ IpAddr::V4(_)) = lan_address() {
                blocked.push(SocketAddr::new(address, supervisor.plan.port).to_string());
            }
            let services = loopback_services();
            blocked.push(services[0].local_addr().unwrap().to_string());
            supervisor.env(BLOCKED, blocked.join(","));
            supervisor.run_inside("fast-open");
            assert_untouched(&services);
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
    fn an_older_kernel_lets_loopback_tcp_work() {
        if !has(Mode::Host) {
            return;
        }
        let mut supervisor = Supervisor::new(Mode::Host);
        let flag = libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
        supervisor.broken_syscall = Some((libc::SYS_seccomp, flag));
        supervisor.broken_errno = libc::EINVAL;
        supervisor.run_inside("loopback");
        supervisor.run_inside("family");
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
    fn signals_do_not_disturb_binds() {
        if !has(Mode::Host) {
            return;
        }
        if !nono::detect_abi().unwrap().has_network() {
            eprintln!("SKIPPED: this kernel may be too old");
            return;
        }
        Supervisor::new(Mode::Host).run_inside("bind-signals");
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

    /// 0 or the errno.
    fn bind(socket: &impl AsRawFd, address: &[u8]) -> i32 {
        let length = address.len() as libc::socklen_t;
        // SAFETY: pointer and length describe a live buffer.
        match unsafe { libc::bind(socket.as_raw_fd(), address.as_ptr().cast(), length) } {
            0 => 0,
            _ => io::Error::last_os_error().raw_os_error().unwrap(),
        }
    }

    /// A `sockaddr_in` or `sockaddr_in6`.
    fn sockaddr_bytes(address: SocketAddr) -> Vec<u8> {
        let mut raw = Vec::new();
        match address {
            SocketAddr::V4(address) => {
                raw.extend((libc::AF_INET as u16).to_ne_bytes());
                raw.extend(address.port().to_be_bytes());
                raw.extend(address.ip().octets());
                raw.extend([0; 8]);
            }
            SocketAddr::V6(address) => {
                raw.extend((libc::AF_INET6 as u16).to_ne_bytes());
                raw.extend(address.port().to_be_bytes());
                raw.extend(address.flowinfo().to_be_bytes());
                raw.extend(address.ip().octets());
                raw.extend(address.scope_id().to_ne_bytes());
            }
        }
        raw
    }

    fn tcp_socket_for(address: SocketAddr) -> TcpStream {
        let family = match address {
            SocketAddr::V4(_) => libc::AF_INET,
            SocketAddr::V6(_) => libc::AF_INET6,
        };
        // SAFETY: scalar arguments; the result is checked and has no other owner.
        unsafe {
            let fd = libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0, "{}", io::Error::last_os_error());
            TcpStream::from_raw_fd(fd)
        }
    }

    /// A listener that another one of the same user may join.
    fn reuse_port_listener(address: SocketAddr) -> io::Result<TcpListener> {
        let socket = tcp_socket_for(address);
        let (fd, raw, on) = (socket.as_raw_fd(), sockaddr_bytes(address), 1);
        let size = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: pointers and lengths describe live locals.
        let failed = unsafe {
            let option = (&raw const on).cast();
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, option, size) != 0
                || libc::bind(fd, raw.as_ptr().cast(), raw.len() as libc::socklen_t) != 0
                || libc::listen(fd, 128) != 0
        };
        match failed {
            true => Err(io::Error::last_os_error()),
            false => Ok(TcpListener::from(std::os::fd::OwnedFd::from(socket))),
        }
    }

    /// Call `call` again and again with an address that another thread keeps
    /// changing between the two. `call` says whether it worked, or what it
    /// reached that it must not. Returns how often it worked.
    fn swapping(
        addresses: [SocketAddr; 2],
        call: impl Fn(*const libc::sockaddr, libc::socklen_t) -> Result<bool, SocketAddr>,
    ) -> usize {
        const ATTEMPTS: usize = 1500;
        let length = sockaddr_bytes(addresses[0]).len() as libc::socklen_t;
        let [harmless, other] = addresses.map(|address| {
            let mut bytes = sockaddr_bytes(address);
            bytes.resize(32, 0);
            let words = bytes
                .chunks(8)
                .map(|word| u64::from_ne_bytes(word.try_into().unwrap()));
            <[u64; 4]>::try_from(words.collect::<Vec<_>>()).unwrap()
        });
        let memory = harmless.map(AtomicU64::new);
        let done = AtomicBool::new(false);
        let (worked, reached) = thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    for words in [harmless, other] {
                        for (word, value) in memory.iter().zip(words) {
                            word.store(value, Ordering::Relaxed);
                        }
                        for _ in 0..50 {
                            std::hint::spin_loop();
                        }
                    }
                }
            });
            let mut worked = 0;
            let mut reached = None;
            for _ in 0..ATTEMPTS {
                match call(memory.as_ptr().cast(), length) {
                    Ok(true) => worked += 1,
                    Ok(false) => {}
                    Err(address) => {
                        reached = Some(address);
                        break;
                    }
                }
            }
            done.store(true, Ordering::Relaxed);
            (worked, reached)
        });
        assert_eq!(reached, None, "instead of {}", addresses[0]);
        worked
    }

    /// Bind to loopback, while the address changes to each in `ADDRESSES`.
    fn race_bind() {
        for other in addresses(ADDRESSES) {
            let harmless = SocketAddr::new(loopbacks()[usize::from(other.is_ipv6())], 0);
            let worked = swapping([harmless, other], |address, length| {
                let socket = tcp_socket_for(harmless);
                // SAFETY: the address is live and as long as stated.
                unsafe { libc::bind(socket.as_raw_fd(), address, length) };
                let bound = socket.local_addr().unwrap();
                match bound.port() {
                    0 => Ok(false),
                    _ if bound.ip() == harmless.ip() => Ok(true),
                    _ => Err(bound),
                }
            });
            assert!(worked > 0, "never bound to {harmless}");
        }
    }

    /// Connect to a listener of the sandbox, while the address changes to that
    /// of `host`'s.
    fn race_loopback(host: SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let own = listener.local_addr().unwrap();
        thread::spawn(move || listener.incoming().for_each(drop));
        let worked = swapping([own, host], |address, length| {
            let socket = tcp_socket(0);
            // SAFETY: the address is live and as long as stated.
            unsafe { libc::connect(socket.as_raw_fd(), address, length) };
            match socket.peer_addr() {
                Ok(peer) if peer == own => Ok(true),
                Ok(peer) => Err(peer),
                Err(_) => Ok(false),
            }
        });
        assert!(worked > 0, "never connected to {own}");
    }

    /// On the proxy's port number, but not at its address: closed, until the
    /// sandbox listens there itself.
    fn beside_the_proxy(port: u16, greeting: &str) {
        let mut others = vec![SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), port))];
        if ipv6() {
            others.push(SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
        }
        for address in &others {
            let error = TcpStream::connect(address).expect_err(&address.to_string());
            let errno = error.raw_os_error();
            assert_eq!(errno, Some(libc::ECONNREFUSED), "{address}: {error}");
        }
        for address in others {
            let listener = TcpListener::bind(address).unwrap();
            let client = TcpStream::connect(address).unwrap();
            assert_eq!(client.peer_addr().unwrap(), address);
            let (server, peer) = listener.accept().unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            round_trip(&client, &server);
        }
        let mut proxies = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
        if ipv6() {
            proxies.push(SocketAddr::from((
                Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
                port,
            )));
        }
        for proxy in proxies {
            let mut answer = String::new();
            let mut stream = BufReader::new(TcpStream::connect(proxy).unwrap());
            stream.read_line(&mut answer).unwrap();
            assert_eq!(answer, greeting, "{proxy}");
        }
    }

    /// Only the sandbox's own listeners are its own, not others on their port,
    /// in their place later, or in their group.
    fn ownership(dir: &Path) {
        let refused = |address: SocketAddr| {
            let error = TcpStream::connect(address).expect_err(&address.to_string());
            assert_eq!(
                error.raw_os_error(),
                Some(libc::ECONNREFUSED),
                "{address}: {error}"
            );
        };
        let others = addresses(BLOCKED);
        let listener = TcpListener::bind(("127.0.0.1", others[0].port())).unwrap();
        let own = listener.local_addr().unwrap();
        let client = TcpStream::connect(own).unwrap();
        round_trip(&client, &listener.accept().unwrap().0);
        others.into_iter().for_each(refused);

        drop(client);
        stop_listening(listener);
        post(dir, "closed", &own.to_string());
        collect(dir, "taken");
        refused(own);
        post(dir, "tried", "");

        let group = addresses(ADDRESSES)[0];
        let joined = reuse_port_listener(group).unwrap();
        joined.set_nonblocking(true).unwrap();
        for _ in 0..20 {
            match TcpStream::connect(group) {
                Ok(_client) => {
                    eventually("the connection arrives here", || joined.accept().is_ok())
                }
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(libc::ECONNREFUSED), "{error}");
                }
            }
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

    /// With `own`, also bind, and connect to a listener of the sandbox.
    fn connect_under_signals(port: u16, dir: &Path, own: bool) {
        let path = dir.join("busy.sock");
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || listener.incoming().for_each(drop));
        let proxy = sockaddr(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let proxy = [proxy.to_ne_bytes(), [0; 8]].concat();
        let unix = unix_sockaddr(&path);
        let any_port = sockaddr_bytes("127.0.0.1:0".parse().unwrap());
        let mine = match own {
            true => {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let address = listener.local_addr().unwrap();
                thread::spawn(move || listener.incoming().for_each(drop));
                sockaddr_bytes(address)
            }
            false => proxy.clone(),
        };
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
                    let (bound, client) = (tcp_socket(0), tcp_socket(0));
                    let calls: [(&dyn Fn() -> i32, i32); 4] = [
                        (&|| connect(&tcp, &proxy), libc::EISCONN),
                        (&|| connect(&stream, &unix), libc::EISCONN),
                        (&|| bind(&bound, &any_port), libc::EINVAL),
                        (&|| connect(&client, &mine), libc::EISCONN),
                    ];
                    let calls = &calls[..if own { 4 } else { 2 }];
                    for (kind, (call, repeated)) in calls.iter().enumerate() {
                        let first = again(*call);
                        assert_eq!(first, 0, "{kind}, {flags:#x}, attempt {attempt}");
                        assert_eq!(again(*call), *repeated, "{kind}: not the first");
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
                Some(libc::ECONNREFUSED) => address.ip().is_loopback(),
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

        let mut streams = vec![stream];
        if ipv6() {
            let mapped = format!("[::ffff:127.0.0.1]:{port}").parse().unwrap();
            streams.push(TcpStream::connect_timeout(&mapped, Duration::from_secs(10)).unwrap());
        }
        for mut stream in streams {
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
    use std::os::unix::fs::MetadataExt;

    use super::*;

    pub const RESOLVERS: [&str; 1] = ["/var/run/mDNSResponder"];
    /// The port of resolvers on the loopback; `[::1]:53` is added with IPv6.
    pub const DNS: [&str; 1] = ["127.0.0.1:53"];
    /// Of a denied executable that a shell tries to run: not executable.
    pub const BLOCKED_EXIT: i32 = 126;
    /// What the target leaves in a temp dir with a `config.yaml`.
    pub const TEMP_DIR_WITH_CONFIG: [&str; 1] = ["config.yaml"];
    /// px's temp dir, for the role `temp-dir`.
    const PX_DIR: &str = "PX_TEST_PX_DIR";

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

    /// Seatbelt does not use bind mounts; locked binaries run via their stub.
    pub fn restores(_: Mode) -> bool {
        false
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

    pub fn inside(role: &str, port: u16) {
        match role {
            "operations" => assert_eq!(
                denied_operations(),
                ["job-creation", "lsopen", "appleevent-send"]
            ),
            "port-53" => {
                for address in addresses(BLOCKED) {
                    let error = TcpStream::connect(address).expect_err(&address.to_string());
                    assert_eq!(error.raw_os_error(), Some(libc::EPERM), "{address}");
                    assert_no_udp(address);
                }
                let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                for address in addresses(ADDRESSES).into_iter().chain([proxy]) {
                    if let Err(error) = TcpStream::connect(address) {
                        let errno = error.raw_os_error();
                        assert_eq!(errno, Some(libc::ECONNREFUSED), "{address}: {error}");
                    }
                }
            }
            // Try to write there, also as a child. What came of it is seen from
            // outside.
            "temp-dir" => {
                let dir = PathBuf::from(std::env::var(PX_DIR).unwrap());
                let _ = fs::write(dir.join("config.yaml"), "changed");
                let mut child = Command::new("/usr/bin/touch");
                child.arg(dir.join("by-child")).status().unwrap();
            }
            _ => panic!("unknown role {role}"),
        }
    }

    /// Of an allow and a deny that both name a host and port, which one wins
    /// depends on the ports and on what else is in the profile.
    #[test]
    fn port_53_is_closed_in_every_profile() {
        // Without root, a server can listen there on all addresses only.
        let server = TcpListener::bind("0.0.0.0:53");
        if let Err(error) = &server {
            eprintln!("SKIPPED for a listener on port 53: {error}");
        }
        let server: Vec<_> = server.into_iter().collect();
        for listener in &server {
            listener.set_nonblocking(true).unwrap();
        }
        let mut ips: Vec<IpAddr> = vec![Ipv4Addr::LOCALHOST.into()];
        ips.extend(lan_address());
        if has_ipv6() {
            let mapped = ips.iter().map(|ip| ip.to_canonical()).map(|ip| match ip {
                IpAddr::V4(ip) => IpAddr::from(ip.to_ipv6_mapped()),
                ip => ip,
            });
            ips = ips.iter().copied().chain(mapped).collect();
            ips.push(Ipv6Addr::LOCALHOST.into());
        }
        let denied: Vec<_> = ips.iter().map(|ip| SocketAddr::new(*ip, 53)).collect();
        let programs = ["/usr/bin/true", "/usr/bin/false", "/bin/ls", "/bin/cat"];
        for port in [1, 52, 54, 7890, 65535] {
            for count in [0, 1, programs.len()] {
                let mut supervisor = Supervisor::with_proxy(Mode::Seatbelt, port);
                supervisor.plan.deny_executables =
                    programs[..count].iter().map(|p| p.to_string()).collect();
                let denied = denied.iter().map(SocketAddr::to_string);
                supervisor.env(BLOCKED, denied.collect::<Vec<_>>().join(","));
                supervisor.env(ADDRESSES, "127.0.0.1:52,127.0.0.1:54");
                supervisor.run_inside("port-53");
            }
        }
        assert_untouched(&server);
    }

    #[test]
    fn nothing_can_be_started_through_the_system() {
        assert_eq!(denied_operations(), [""; 0], "outside the sandbox");
        Supervisor::new(Mode::Seatbelt).run_inside("operations");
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

    /// A setuid program, which Seatbelt does not start in a sandbox.
    const PS: &str = "/bin/ps";
    /// Run by `sh -c` with `PS` and a pid: what only a working `ps` prints,
    /// then how it ended.
    const PS_CHILD: &str = r#""$0" -o pid= -p "$1"; echo $?"#;

    /// `PS`, once it is known to be what these tests take it for.
    fn ps() -> &'static str {
        let meta = fs::metadata(PS).unwrap();
        let setuid_root = meta.is_file() && meta.uid() == 0 && meta.mode() & 0o4000 != 0;
        assert!(setuid_root, "{PS}: {meta:?}");
        PS
    }

    /// The current user, as px sees it.
    fn me() -> u32 {
        // SAFETY: cannot fail.
        unsafe { libc::geteuid() }
    }

    /// A name in `/tmp`, removed also if an assertion fails.
    struct InTmp(PathBuf);

    impl InTmp {
        fn new(name: &str) -> Self {
            let name = format!("px-test-{}-{name}", std::process::id());
            Self(Path::new("/tmp").join(name))
        }
    }

    impl Drop for InTmp {
        fn drop(&mut self) {
            // Fails if there is none.
            let _ = fs::remove_file(&self.0);
        }
    }

    /// Also said with `PX_VERBOSE=1`: it is not only the order of the rules
    /// that keeps a denied program in.
    #[test]
    fn deny_executables_win_over_unsandboxed_executables() {
        let pid = std::process::id().to_string();
        let left_out = format!(
            "px: [verbose] unsandboxed_executables: {PS} is left out, deny_executables denies it"
        );
        let mut supervisor = Supervisor::new(Mode::Seatbelt);
        supervisor.plan.unsandboxed_executables = vec![ps().into()];
        for denied in [false, true] {
            if denied {
                supervisor.plan.deny_executables = vec!["ps".into()];
            }
            let mut command = supervisor.command(Path::new(PS), &["-o", "pid=", "-p", &pid]);
            command.env("PX_VERBOSE", "1");
            let itself = run(&supervisor, command);
            let child = supervisor.run("/bin/sh", &["-c", PS_CHILD, PS, &pid]);
            let child_stdout = String::from_utf8_lossy(&child.stdout);
            let mut said = String::from_utf8_lossy(&itself.stderr).into_owned();
            let outcome = (
                itself.status.code(),
                String::from_utf8_lossy(&itself.stdout).trim().to_owned(),
                child_stdout.split_whitespace().collect::<Vec<_>>(),
                said.lines().any(|line| line == left_out),
            );
            let blocked = BLOCKED_EXIT.to_string();
            let expected = match denied {
                false => (Some(0), pid.clone(), vec![&*pid, "0"], false),
                true => (Some(BLOCKED_EXIT), String::new(), vec![&*blocked], true),
            };
            said.push_str(&String::from_utf8_lossy(&child.stderr));
            assert_eq!(outcome, expected, "denied: {denied}\n{said}");
        }
    }

    /// Whatever others could replace, or is not a program, ends the launch
    /// before the target starts, also behind an entry that is fine. In `/tmp`
    /// it is `/private/tmp` that others can write to; `/private/var/at` is
    /// `daemon`'s.
    #[test]
    fn an_unsandboxed_executable_that_is_not_safe_is_fatal() {
        let mut supervisor = Supervisor::new(Mode::Seatbelt);
        let target = supervisor.program("target");
        let link = InTmp::new("link-to-ps");
        symlink(PS, &link.0).unwrap();
        let missing = InTmp::new("missing");
        let tmp = Path::new("/private/tmp");
        let writable = "is writable by others";
        let foreign = Path::new("/private/var/at");
        let owner = fs::symlink_metadata(foreign).unwrap().uid();
        assert!(![0, me()].contains(&owner), "{owner}");
        let cases = [
            (link.0.clone(), Some(tmp), writable),
            (missing.0.clone(), Some(tmp), writable),
            (
                foreign.join("px-no-such-program"),
                Some(foreign),
                "is not owned by root or the current user",
            ),
            // A share link put here by mistake is not shown, nor any part of it.
            ("/tmp/px://user@host".into(), None, writable),
            ("/bin".into(), None, "is not a regular file"),
            // The entry itself is at fault, behind directories of root's.
            ("/dev/null".into(), None, writable),
            // px's stdout, a pipe of this process's.
            ("/dev/fd/1".into(), None, "is not a regular file"),
        ];
        for (entry, at, problem) in cases {
            supervisor.plan.unsandboxed_executables = vec![ps().into(), entry.clone()];
            let output = supervisor.run(&target, &[]);
            let entry = entry.to_str().unwrap();
            let shown = if entry.contains("://") {
                "<share link>"
            } else {
                entry
            };
            let expected = match at {
                Some(at) => format!(
                    "px: unsandboxed_executables: {shown}: {} {problem}\n",
                    at.display()
                ),
                None => format!("px: unsandboxed_executables: {shown} {problem}\n"),
            };
            assert_eq!(String::from_utf8_lossy(&output.stderr), expected);
            assert_eq!(output.status.code(), Some(1), "{entry}: {output:?}");
            assert_eq!(output.stdout, b"", "{entry}");
            assert!(!supervisor.ran("target"), "{entry}: the target ran");
        }
    }

    /// Nor may the launch go on when it cannot be told whether an entry exists:
    /// nobody but root may look into `/private/var/audit`.
    #[test]
    fn an_unsandboxed_executable_that_cannot_be_looked_at_is_fatal() {
        let closed = Path::new("/private/var/audit");
        let meta = fs::symlink_metadata(closed).unwrap();
        let of_root = meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o077 == 0;
        assert!(of_root, "{}: {meta:?}", closed.display());
        if me() == 0 {
            eprintln!("SKIPPED: root may look everywhere");
            return;
        }
        let entry = closed.join("px-no-such-program");
        let mut supervisor = Supervisor::new(Mode::Seatbelt);
        let target = supervisor.program("target");
        supervisor.plan.unsandboxed_executables = vec![entry.clone()];
        let output = supervisor.run(&target, &[]);
        let expected = format!(
            "px: unsandboxed_executables: cannot look at {}: Permission denied (os error 13)\n",
            entry.display()
        );
        assert_eq!(String::from_utf8_lossy(&output.stderr), expected);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(!supervisor.ran("target"), "the target ran");
    }

    #[test]
    fn an_unsandboxed_executable_that_is_not_there_is_left_out() {
        for (entry, shown) in [
            ("/usr/bin/px-no-such-program", "/usr/bin/px-no-such-program"),
            // Shown as a share link, which it may be by mistake.
            ("/usr/bin/px://user@host", "<share link>"),
        ] {
            assert!(fs::symlink_metadata(entry).is_err(), "{entry} exists");
            let left_out =
                format!("px: [verbose] unsandboxed_executables: {shown} does not exist, left out");
            let mut supervisor = Supervisor::new(Mode::Seatbelt);
            let target = supervisor.program("target");
            supervisor.plan.unsandboxed_executables = vec![entry.into()];
            for verbose in [false, true] {
                let _ = fs::remove_file(supervisor.work_path("target.ran"));
                let mut command = supervisor.command(&target, &[]);
                command.env_remove("PX_VERBOSE");
                if verbose {
                    command.env("PX_VERBOSE", "1");
                }
                let output = run(&supervisor, command);
                assert!(output.status.success(), "{output:?}");
                assert!(supervisor.ran("target"), "{output:?}");
                let error = String::from_utf8_lossy(&output.stderr);
                let said = error.lines().filter(|line| *line == left_out);
                assert_eq!(said.count(), usize::from(verbose), "{output:?}");
                assert!(!error.contains("user@host"), "{output:?}");
                if !verbose {
                    assert_eq!(error, "");
                }
            }
        }
    }

    /// Programs of root's that others may run but not read. Whether such a
    /// file is a lock stub need not be known: no shell could run a stub that
    /// it cannot read either.
    #[test]
    fn an_unsandboxed_executable_may_be_unreadable() {
        if me() == 0 {
            eprintln!("SKIPPED: root may read every program");
            return;
        }
        // Of these only `visudo -V` is run.
        let programs = [
            "/usr/sbin/visudo",
            "/usr/bin/sudo",
            "/usr/libexec/security_authtrampoline",
        ];
        for program in programs {
            let meta = fs::metadata(program).unwrap();
            assert!(meta.is_file() && meta.uid() == 0, "{program}: {meta:?}");
            let error = fs::File::open(program).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{program}");
        }
        let mut supervisor = Supervisor::new(Mode::Seatbelt);
        let marker = supervisor.work_path("target.ran");
        let body = format!(
            "/usr/sbin/visudo -V > /dev/null; echo $?; : > '{}'",
            marker.display()
        );
        let target = supervisor.script("target", &body);
        supervisor.plan.unsandboxed_executables = programs.map(PathBuf::from).to_vec();
        for verbose in [false, true] {
            let _ = fs::remove_file(&marker);
            let mut command = supervisor.command(&target, &[]);
            command.env_remove("PX_VERBOSE");
            if verbose {
                command.env("PX_VERBOSE", "1");
            }
            let output = run(&supervisor, command);
            let error = String::from_utf8_lossy(&output.stderr);
            let ran = supervisor.ran("target");
            let outcome = (output.status.code(), &*output.stdout, ran);
            assert_eq!(outcome, (Some(0), &b"0\n"[..], true), "{error}");
            match verbose {
                true => assert!(!error.contains("left out"), "{error}"),
                false => assert_eq!(error, ""),
            }
        }
    }

    /// The price of `unsandboxed_executables`: a program listed there, and
    /// what it starts, are not in the sandbox. Here a shell and its child write
    /// into px's temp dir, which is read-only for the target.
    #[test]
    fn a_listed_program_and_what_it_starts_are_not_in_the_sandbox() {
        let script = r#"echo changed > "$0/config.yaml"; /usr/bin/touch "$0/by-child""#;
        for listed in [false, true] {
            let mut supervisor = Supervisor::new(Mode::Seatbelt);
            if listed {
                supervisor.plan.unsandboxed_executables = vec!["/bin/sh".into()];
            }
            fs::write(supervisor.path("config.yaml"), "original").unwrap();
            let dir = supervisor.dir.0.to_str().unwrap().to_owned();
            let output = supervisor.run("/bin/sh", &["-c", script, &dir]);
            let config = fs::read_to_string(supervisor.path("config.yaml")).unwrap();
            let by_child = supervisor.path("by-child").exists();
            let expected = if listed { "changed\n" } else { "original" };
            let outcome = (output.status.success(), &*config, by_child);
            assert_eq!(outcome, (listed, expected, listed), "{output:?}");
        }
    }

    /// `/var/select/sh` leads to a shell through two links of root's. The rule
    /// is for the file at the end, whichever name starts it.
    #[test]
    fn an_unsandboxed_executable_may_be_a_link_of_roots() {
        let entry = Path::new("/var/select/sh");
        for link in [Path::new("/var"), entry] {
            let meta = fs::symlink_metadata(link).unwrap();
            let of_root = meta.file_type().is_symlink() && meta.uid() == 0;
            assert!(of_root, "{}: {meta:?}", link.display());
        }
        let real = entry.canonicalize().unwrap();
        let mut supervisor = Supervisor::new(Mode::Seatbelt);
        supervisor.plan.unsandboxed_executables = vec![entry.into()];
        let dir = supervisor.dir.0.to_str().unwrap().to_owned();
        for program in [entry, &*real] {
            fs::write(supervisor.path("config.yaml"), "original").unwrap();
            let script = r#"echo changed > "$0/config.yaml""#;
            let output = supervisor.run(program, &["-c", script, &dir]);
            assert!(output.status.success(), "{}: {output:?}", program.display());
            let config = fs::read_to_string(supervisor.path("config.yaml")).unwrap();
            assert_eq!(config, "changed\n", "{}", program.display());
        }
    }

    /// A program of the user's own, installed as Homebrew does it: a link in
    /// `bin` leads to it in `Cellar`, and the group may write to both. Listed by
    /// either name and started by either, it is not in the sandbox, nor is its
    /// child. The program is a copy of this test: a copy of `/bin/sh` or another
    /// program of the system's is killed at the start (seen on macOS 27).
    #[test]
    fn a_listed_program_of_the_users_own_is_not_in_the_sandbox() {
        let mut supervisor = Supervisor::new(Mode::Seatbelt);
        let [bin, cellar] = ["bin", "Cellar"].map(|name| supervisor.work_path(name));
        let keg = cellar.join("tool/1.0/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&keg).unwrap();
        for dir in [&bin, &cellar] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o775)).unwrap();
        }
        let (link, file) = (bin.join("tool"), keg.join("tool"));
        let copied = Command::new("cp")
            .arg(std::env::current_exe().unwrap())
            .arg(&file)
            .status();
        assert!(copied.unwrap().success());
        symlink("../Cellar/tool/1.0/bin/tool", &link).unwrap();
        let real = link.canonicalize().unwrap();
        assert_eq!(real, file.canonicalize().unwrap());

        let lstat = |path: &Path| fs::symlink_metadata(path).unwrap();
        for dir in [&bin, &cellar] {
            let meta = lstat(dir);
            assert_eq!((meta.uid(), meta.mode() & 0o7777), (me(), 0o775));
        }
        assert!(lstat(&link).is_symlink() && lstat(&link).uid() == me());
        assert!(lstat(&real).is_file() && lstat(&real).uid() == me());
        for dir in real.ancestors() {
            let meta = lstat(dir);
            assert!(
                [0, me()].contains(&meta.uid()) && meta.mode() & 0o002 == 0,
                "this test needs a TMPDIR that others cannot write to, unlike /tmp: {}: {meta:?}",
                dir.display()
            );
        }

        let dir = supervisor.dir.0.to_str().unwrap().to_owned();
        supervisor.env(PX_DIR, dir);
        for listed in [None, Some(&link), Some(&real)] {
            supervisor.plan.unsandboxed_executables = listed.into_iter().cloned().collect();
            for program in [&link, &real] {
                fs::write(supervisor.path("config.yaml"), "original").unwrap();
                let _ = fs::remove_file(supervisor.path("by-child"));
                let command = [&[program.to_str().unwrap()][..], &INSIDE].concat();
                let output = supervisor.run_role("temp-dir", &command);
                let what = format!("listed: {listed:?}, started: {program:?}: {output:?}");
                assert!(output.status.success(), "{what}");
                let config = fs::read_to_string(supervisor.path("config.yaml")).unwrap();
                let by_child = supervisor.path("by-child").exists();
                let expected = match listed {
                    Some(_) => ("changed", true),
                    None => ("original", false),
                };
                assert_eq!((&*config, by_child), expected, "{what}");
            }
        }
    }

    /// The rule names the file as realpath(3) spells it, so on a volume that
    /// ignores case any spelling of the entry does.
    #[test]
    fn an_unsandboxed_executable_may_be_spelt_in_another_case() {
        let entry = "/BIN/PS";
        if fs::metadata(entry).is_err() {
            eprintln!("SKIPPED: this volume tells {entry} from {PS}");
            return;
        }
        let pid = std::process::id().to_string();
        let mut supervisor = Supervisor::new(Mode::Seatbelt);
        supervisor.plan.unsandboxed_executables = vec![entry.into()];
        for program in [ps(), entry] {
            let output = supervisor.run(program, &["-o", "pid=", "-p", &pid]);
            let printed = String::from_utf8_lossy(&output.stdout);
            assert_eq!(printed.trim(), pid, "{program}: {output:?}");
            assert!(output.status.success(), "{program}: {output:?}");
        }
    }
}
