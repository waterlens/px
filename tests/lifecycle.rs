//! Runs the real `px` with a fake mihomo first in `PATH`: what mihomo is given,
//! when the target may start, how it ends, and that nothing is left behind.

mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const LINK: &str = "vless://secret-user@node.example.com:443?sni=front.example.com#tag";
/// Far above anything px waits for, so that a hang fails the test.
const PATIENCE: Duration = Duration::from_secs(40);

// ---------------------------------------------------------------- fixture

/// A directory with a config, a fake mihomo and a `TMPDIR` for one px.
struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new(namespaces: bool, behaviour: &str) -> Self {
        Self::with_config(
            behaviour,
            &format!(
                "default_node = \"test\"\nlinux_namespaces = {namespaces}\ndeny_executables = []\n\
                 [env]\nkeep = [\"PATH\", \"TMPDIR\"]\n"
            ),
        )
    }

    /// `config` may end in any table; the node `test` is added.
    fn with_config(behaviour: &str, config: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("lc{}-{next}", std::process::id());
        // px leaves a TMPDIR that is too long for the paths of its sockets.
        let dir = [env!("CARGO_TARGET_TMPDIR").into(), std::env::temp_dir()]
            .map(|base| base.join(&name))
            .into_iter()
            .find(|dir| dir.join("tmp/px-XXXXXX/bridge.sock").as_os_str().len() <= 103)
            .unwrap_or_else(|| Path::new("/tmp").join(&name));
        for name in ["bin", "tmp", "record"] {
            fs::create_dir_all(dir.join(name)).unwrap();
        }
        let config = format!("{config}\n[nodes]\ntest = \"{LINK}\"\n");
        fs::write(dir.join("config.toml"), config).unwrap();
        let fixture = Self { dir };
        fixture.helper("mihomo", behaviour);
        fixture.helper("fetch", "");
        fixture.helper("count-interrupts", "");
        fixture
    }

    /// A command that runs `helper` below in this test binary.
    fn helper(&self, name: &str, behaviour: &str) {
        let script = format!(
            "PX_TEST_ARGS=$(printf '%s\\n' \"$@\")\n\
             PX_TEST_ROLE='{name}' PX_TEST_BEHAVIOUR='{behaviour}' PX_TEST_RECORD='{}'\n\
             export PX_TEST_ARGS PX_TEST_ROLE PX_TEST_BEHAVIOUR PX_TEST_RECORD\n\
             exec '{}' --exact helper --ignored --nocapture\n",
            self.dir.join("record").display(),
            std::env::current_exe().unwrap().display(),
        );
        self.script(name, &script);
    }

    fn script(&self, name: &str, script: &str) -> PathBuf {
        let path = self.dir.join("bin").join(name);
        common::write_program(&path, &format!("#!/bin/sh\n{script}"), 0o755);
        path
    }

    fn command(&self, args: &[&str]) -> Command {
        self.command_as(Path::new(env!("CARGO_BIN_EXE_px")), args)
    }

    /// `px` is the binary or a link to it.
    fn command_as(&self, px: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(px);
        for name in ["PX_NODE", "PX_URL", "PX_SANDBOX_ACTIVE", "PX_VERBOSE"] {
            command.env_remove(name);
        }
        let path = std::env::var("PATH").unwrap();
        command
            .args(args)
            .env("PX_CONFIG", self.dir.join("config.toml"))
            .env("TMPDIR", self.dir.join("tmp"))
            .env("PATH", format!("{}/bin:{path}", self.dir.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // The tests themselves may run under nohup or in the background.
        // SAFETY: async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT] {
                    libc::signal(signal, libc::SIG_DFL);
                }
                Ok(())
            });
        }
        command
    }

    fn start(&self, args: &[&str]) -> Running {
        Running::new(&mut self.command(args))
    }

    fn run(&self, args: &[&str]) -> Finished {
        self.start(args).finish()
    }

    fn record(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.dir.join("record").join(name)).ok()
    }

    /// The directory that px gave to mihomo, also where it is not in `TMPDIR`.
    fn px_dir(&self) -> Option<PathBuf> {
        self.record("dir").map(Into::into)
    }

    /// Neither mihomo nor the directory of px is left, nor anything in `TMPDIR`.
    fn assert_clean(&self) {
        if let Some(pid) = self.record("pid") {
            assert!(!alive(pid.parse().unwrap()), "mihomo is still running");
        }
        let left: Vec<_> = fs::read_dir(self.dir.join("tmp")).unwrap().collect();
        assert!(left.is_empty(), "left behind: {left:?}");
        if let Some(dir) = self.px_dir() {
            assert!(!dir.exists(), "left behind: {}", dir.display());
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(pid) = self.record("pid").filter(|_| thread::panicking()) {
            // SAFETY: plain system call. A failed test may leave it running.
            unsafe { libc::kill(pid.parse().unwrap(), libc::SIGKILL) };
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// For `--port`. Below the ports that px and the system choose from, or one of
/// them could take it before px does.
fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let next = std::process::id() * 10 + NEXT.fetch_add(1, Ordering::Relaxed);
        let address = ("127.0.0.1", 10000 + (next % 10000) as u16);
        if TcpListener::bind(address).is_ok() && UdpSocket::bind(address).is_ok() {
            return address.1;
        }
    }
}

/// Run `test` with and without namespaces (the same thing on macOS).
fn both_modes(behaviour: &str, test: impl Fn(&Fixture)) {
    for namespaces in [true, false] {
        eprintln!("linux_namespaces = {namespaces}");
        let fixture = Fixture::new(namespaces, behaviour);
        test(&fixture);
        fixture.assert_clean();
    }
}

fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only checks for existence.
    unsafe { libc::kill(pid, 0) == 0 }
}

fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < PATIENCE, "timeout: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Collects a stream in the background.
#[derive(Clone)]
struct Stream(Arc<Mutex<(Vec<u8>, bool)>>);

impl Stream {
    fn new(mut from: impl Read + Send + 'static) -> Self {
        let stream = Self(Arc::default());
        let shared = stream.clone();
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            // A pty whose other end is closed reports an error instead of EOF.
            while let Ok(length @ 1..) = from.read(&mut buffer) {
                shared.0.lock().unwrap().0.extend(&buffer[..length]);
            }
            shared.0.lock().unwrap().1 = true;
        });
        stream
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap().0).into_owned()
    }

    /// Fails at once, with what `explain` says, if the stream ends without it.
    fn wait_for(&self, text: &str, explain: impl Fn() -> String) {
        eventually(text, || {
            // Unlocked before `explain`, which may read this stream as well.
            let (found, ended) = {
                let (bytes, ended) = &*self.0.lock().unwrap();
                (String::from_utf8_lossy(bytes).contains(text), *ended)
            };
            assert!(found || !ended, "no {text:?}: {}", explain());
            found
        });
    }

    fn wait_for_eof(&self) {
        eventually("end of output", || self.0.lock().unwrap().1);
    }
}

struct Running {
    px: Child,
    stdout: Stream,
    stderr: Stream,
}

#[derive(Debug)]
struct Finished {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

impl Running {
    fn new(command: &mut Command) -> Self {
        let mut px = command.spawn().unwrap();
        Self {
            stdout: Stream::new(px.stdout.take().unwrap()),
            stderr: Stream::new(px.stderr.take().unwrap()),
            px,
        }
    }

    fn pid(&self) -> i32 {
        self.px.id() as i32
    }

    fn wait_for(&self, text: &str) {
        self.stdout.wait_for(text, || self.stderr.text());
    }

    fn signal(&self, signal: i32) {
        // SAFETY: plain system call; px has not been reaped.
        unsafe { libc::kill(self.pid(), signal) };
    }

    fn finish(mut self) -> Finished {
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.px.try_wait().unwrap() {
                break status;
            }
            assert!(
                start.elapsed() < PATIENCE,
                "px hangs: {}",
                self.stderr.text()
            );
            thread::sleep(Duration::from_millis(5));
        };
        self.stdout.wait_for_eof();
        self.stderr.wait_for_eof();
        Finished {
            status,
            stdout: self.stdout.text(),
            stderr: self.stderr.text(),
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // For failed tests; both do nothing once px has been reaped.
        let _ = self.px.kill();
        let _ = self.px.wait();
    }
}

// ---------------------------------------------------------------- tests

#[test]
fn mihomo_gets_exactly_the_specified_arguments_and_files() {
    both_modes("", |fixture| {
        // The second argument of mihomo is the directory.
        let script = "ls \"$(sed -n 2p \"$1\")\"";
        let args = fixture.dir.join("record/run-args");
        let mut command =
            fixture.command(&["--", "sh", "-c", script, "sh", args.to_str().unwrap()]);
        command
            .env("https_proxy", "http://127.0.0.1:9")
            .env("CLASH_CONFIG_STRING", "e30=");
        let done = Running::new(&mut command).finish();
        assert!(done.status.success(), "{done:?}");

        let run = fixture.record("run-args").unwrap();
        let args: Vec<_> = run.lines().collect();
        let ["-d", dir, "-f", config] = args[..] else {
            panic!("{args:?}");
        };
        assert_eq!(config, format!("{dir}/config.yaml"));
        // On Linux independent of TMPDIR.
        let base = match cfg!(target_os = "linux") {
            true => "/tmp".into(),
            false => fixture.dir.join("tmp"),
        };
        assert_eq!(Path::new(dir).parent(), Some(&*base), "{dir}");
        assert_eq!(fixture.record("test-args").unwrap(), format!("-t\n{run}"));

        assert_eq!(fixture.record("node.txt").unwrap(), format!("{LINK}\n"));
        let config = fixture.record("config.yaml").unwrap();
        let port: u16 = mixed_port(&config);
        assert!((20000..=60999).contains(&port), "{port}");
        assert!(config.contains("bind-address: '127.0.0.1'"), "{config}");
        assert!(!config.contains("{{"), "{config}");
        assert_eq!(fixture.record("environment").unwrap(), "");
        assert_eq!(fixture.record("modes").unwrap(), "700 600 600 600");

        // What holds credentials or would let the target reconfigure mihomo is
        // gone, what mihomo may still open is not.
        for name in [
            "node.txt",
            "config.yaml",
            "ctl.sock",
            "mihomo.log",
            "plan.json",
        ] {
            assert!(!done.stdout.contains(name), "{}", done.stdout);
        }
        assert!(done.stdout.contains("geoip.metadb"), "{}", done.stdout);
    });
}

#[test]
fn the_target_reaches_the_proxy_once_it_is_loaded() {
    both_modes("loads-slowly", |fixture| {
        let done = fixture.run(&["--", "fetch"]);
        assert!(done.status.success(), "{done:?}");
        assert!(done.stdout.contains("reply: loaded"), "{done:?}");
    });
}

#[test]
fn the_exit_code_passes_through() {
    both_modes("", |fixture| {
        for code in [0, 7, 255] {
            let done = fixture.run(&["--", "sh", "-c", &format!("exit {code}")]);
            assert_eq!(done.status.code(), Some(code), "{done:?}");
        }
        let done = fixture.run(&["--", "/no/such/program"]);
        assert_eq!(done.status.code(), Some(127), "{done:?}");
        assert!(done.stderr.contains("/no/such/program"), "{done:?}");
    });
}

#[test]
fn death_by_a_signal_passes_through() {
    both_modes("", |fixture| {
        for signal in [libc::SIGTERM, libc::SIGKILL, libc::SIGHUP] {
            let done = fixture.run(&["--", "sh", "-c", &format!("kill -{signal} $$")]);
            assert_eq!(done.status.signal(), Some(signal), "{done:?}");
        }
    });
}

#[test]
fn signals_reach_the_target() {
    const HANDLER: &str = "trap 'echo caught; exit 7' $1; echo $$ ready; \
                           while :; do sleep 0.02; done";
    both_modes("", |fixture| {
        for signal in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGUSR1,
        ] {
            let number = signal.to_string();
            let running = fixture.start(&["--", "sh", "-c", HANDLER, "sh", &number]);
            running.wait_for("ready\n");
            running.signal(signal);
            let done = running.finish();
            assert_eq!(done.status.code(), Some(7), "{signal}: {done:?}");
            assert!(done.stdout.ends_with("caught\n"), "{signal}: {done:?}");
            let pid = done.stdout.split(' ').next().unwrap().parse().unwrap();
            assert!(!alive(pid), "the target is still running");
            fixture.assert_clean();
        }
        // Without a handler both die of it.
        let running = fixture.start(&["--", "sh", "-c", "echo ready; exec sleep 60"]);
        running.wait_for("ready\n");
        running.signal(libc::SIGTERM);
        assert_eq!(running.finish().status.signal(), Some(libc::SIGTERM));
    });
}

#[test]
fn an_ignored_signal_stays_ignored() {
    both_modes("", |fixture| {
        let mut command = fixture.command(&["--", "sh", "-c", "echo ready; sleep 0.3; echo done"]);
        // SAFETY: async-signal-safe. This is what nohup does.
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGHUP, libc::SIG_IGN);
                Ok(())
            });
        }
        let running = Running::new(&mut command);
        running.wait_for("ready\n");
        running.signal(libc::SIGHUP);
        let done = running.finish();
        assert!(done.status.success(), "{done:?}");
        assert_eq!(done.stdout, "ready\ndone\n");
    });
}

/// Run `count-interrupts` on a terminal of its own, have `interrupt` cause one
/// given the pid of px and the terminal, and check that it arrives once.
fn assert_one_interrupt(fixture: &Fixture, interrupt: impl FnOnce(u32, &mut fs::File)) {
    let (mut master, slave) = open_pty();
    let mut command = fixture.command(&["--", "count-interrupts"]);
    command
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave);
    // SAFETY: async-signal-safe. Makes the pty the controlling terminal.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            match libc::ioctl(0, libc::TIOCSCTTY as _, 0) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    let mut px = command.spawn().unwrap();
    // Closes the copies of the slave, or the output would never end.
    drop(command);
    let output = Stream::new(master.try_clone().unwrap());
    let explain = || output.text();
    output.wait_for("ready\r\n", explain);
    interrupt(px.id(), &mut master);
    // Only the target has noticed: its network still works.
    output.wait_for("reply: loaded", explain);
    eventually("px ends", || px.try_wait().unwrap().is_some());
    let output = output.text();
    assert!(output.contains("interrupts: 1\r\n"), "{output}");
    // Still the target's exit code, not death by SIGINT.
    assert!(px.wait().unwrap().success());
}

#[test]
fn ctrl_c_in_a_terminal_arrives_once_and_only_at_the_target() {
    both_modes("", |fixture| {
        assert_one_interrupt(fixture, |_, terminal| terminal.write_all(b"\x03").unwrap());
    });
}

/// Unlike Ctrl+C this reaches px alone, which has to tell the two apart whether
/// the sender is still there or not.
#[test]
fn kill_reaches_the_target_also_on_a_terminal() {
    both_modes("", |fixture| {
        for script in ["kill -INT $1; read line", "exec kill -INT $1"] {
            let mut sender = None;
            assert_one_interrupt(fixture, |px, _| {
                let mut command = Command::new("sh");
                command.args(["-c", script, "sh", &px.to_string()]);
                sender = Some(command.stdin(Stdio::piped()).spawn().unwrap());
            });
            // Ends the `read`.
            let mut sender = sender.unwrap();
            drop(sender.stdin.take());
            sender.wait().unwrap();
        }
    });
}

#[test]
fn px_stops_and_continues_with_the_target() {
    both_modes("", |fixture| {
        let running = fixture.start(&["--", "sh", "-c", "kill -STOP $$; echo continued"]);
        let mut status = 0;
        // SAFETY: `status` is valid; px is a child of this process.
        let pid = unsafe { libc::waitpid(running.pid(), &mut status, libc::WUNTRACED) };
        assert_eq!(pid, running.pid());
        let stderr = running.stderr.text();
        assert!(libc::WIFSTOPPED(status), "{status:#x} {stderr}");
        assert_eq!(running.stdout.text(), "");
        running.signal(libc::SIGCONT);
        let done = running.finish();
        assert!(done.status.success(), "{done:?}");
        assert_eq!(done.stdout, "continued\n");
    });
}

#[test]
fn stdout_belongs_to_the_target() {
    both_modes("", |fixture| {
        let args = ["--", "sh", "-c", "echo out; echo err >&2"];
        let mut command = fixture.command(&args);
        let done = Running::new(command.env("PX_VERBOSE", "1")).finish();
        assert_eq!(done.stdout, "out\n");
        assert!(done.stderr.contains("[verbose]"), "{done:?}");
        // And without it px is silent everywhere.
        let done = fixture.run(&args);
        assert_eq!((&*done.stdout, &*done.stderr), ("out\n", "err\n"));
    });
}

#[test]
fn px_does_not_hold_the_targets_stdout_open() {
    both_modes("", |fixture| {
        let script = "echo out; exec >/dev/null; exec sleep 60";
        let mut running = fixture.start(&["--", "sh", "-c", script]);
        running.stdout.wait_for_eof();
        let status = running.px.try_wait().unwrap();
        assert!(status.is_none(), "{status:?} {}", running.stderr.text());
        running.signal(libc::SIGTERM);
        assert_eq!(running.finish().stdout, "out\n");
    });
}

#[cfg(target_os = "linux")]
#[test]
fn orphans_do_not_stay_zombies() {
    both_modes("", |fixture| {
        let script = "for i in 1 2 3; do (true &); done; sleep 0.2; echo ready; exec sleep 60";
        let running = fixture.start(&["--", "sh", "-c", script]);
        running.wait_for("ready\n");
        let px = running.pid();
        let children = fs::read_to_string(format!("/proc/{px}/task/{px}/children")).unwrap();
        for child in children.split_whitespace() {
            // A child may be gone by now.
            let stat = fs::read_to_string(format!("/proc/{child}/stat")).unwrap_or_default();
            assert!(!stat.contains(") Z "), "{stat}");
        }
        running.signal(libc::SIGTERM);
        running.finish();
    });
}

#[test]
fn a_mihomo_that_ignores_sigterm_is_killed() {
    both_modes("ignores-sigterm", |fixture| {
        let start = Instant::now();
        let done = fixture.run(&["--", "true"]);
        assert!(done.status.success(), "{done:?}");
        assert!(start.elapsed() < Duration::from_secs(10));
    });
}

#[test]
fn the_target_outlives_mihomo() {
    both_modes("dies-after-a-request", |fixture| {
        let script = "fetch >/dev/null; echo fetched; read line; exit 7";
        let mut command = fixture.command(&["--", "sh", "-c", script]);
        let mut running = Running::new(command.stdin(Stdio::piped()));
        running
            .stderr
            .wait_for("mihomo ended unexpectedly", || running.stdout.text());
        running.wait_for("fetched\n");
        running.px.stdin.take().unwrap().write_all(b"\n").unwrap();
        let done = running.finish();
        assert_eq!(done.status.code(), Some(7), "{done:?}");
        assert_eq!(done.stderr.lines().count(), 1, "{done:?}");
    });
}

/// Everything in the config that px hands on, seen from the other end.
#[test]
fn the_whole_config_takes_effect() {
    for namespaces in [true, false] {
        let fixture = Fixture::with_config(
            "",
            &format!(
                r#"
                default_node = "test"
                mihomo_template = "custom.tmpl"
                scheme = "socks5"
                no_proxy = "only.example,100.64.0.0/10,.ts.net"
                linux_namespaces = {namespaces}
                allow_ssh = false
                deny_executables = ["forbidden"]
                [env]
                keep = ["PATH", "KEPT", "REMOVED_KEPT"]
                unset_prefixes = ["REMOVED_"]
                timezone = "Etc/UTC"
                set = {{ FROM_POLICY = "1" }}
                [targets.tool]
                bin = "env"
                env = {{ FROM_TARGET = "1" }}
                "#
            ),
        );
        let template = "# custom\nmixed-port: {{LISTEN_PORT}}\n";
        fs::write(fixture.dir.join("custom.tmpl"), template).unwrap();
        let tool = fixture.dir.join("bin/tool");
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_px"), &tool).unwrap();
        let forbidden = fixture.script("forbidden", "echo ran");

        let mut command = fixture.command_as(&tool, &[]);
        command
            .env("KEPT", "1")
            .env("DROPPED", "1")
            .env("REMOVED_KEPT", "1");
        let done = Running::new(&mut command).finish();
        assert!(done.status.success(), "{done:?}");
        let config = fixture.record("config.yaml").unwrap();
        let proxy = format!("socks5h://127.0.0.1:{}", mixed_port(&config));
        assert!(config.starts_with("# custom\n"), "{config}");
        let mut expected = vec![
            "FROM_POLICY=1".to_string(),
            "FROM_TARGET=1".into(),
            "KEPT=1".into(),
            "NO_PROXY=only.example".into(),
            format!("PX_CONFIG={}/config.toml", fixture.dir.display()),
            "PX_SANDBOX_ACTIVE=1".into(),
            "TZ=Etc/UTC".into(),
            "no_proxy=only.example".into(),
        ];
        for name in ["all_proxy", "http_proxy", "https_proxy"] {
            expected.push(format!("{name}={proxy}"));
            expected.push(format!("{}={proxy}", name.to_uppercase()));
        }
        expected.sort();
        let mut environment: Vec<_> = done.stdout.lines().collect();
        // Without namespaces it starts with a directory of px.
        environment.retain(|line| !line.starts_with("PATH="));
        environment.sort();
        assert_eq!(environment, expected);

        // The command line wins over the config, and `argv[0]` stays as typed.
        let port = free_port().to_string();
        let script = "echo $0 $http_proxy";
        let options = [
            "--scheme", "http", "--port", &port, "--", "sh", "-c", script,
        ];
        let done = fixture.run(&options);
        assert_eq!(done.stdout, format!("sh http://127.0.0.1:{port}\n"));

        let done = fixture.run(&["--", "sh", "-c", "forbidden; echo end"]);
        assert_eq!(done.stdout, "end\n", "{done:?}");
        // Only a link in PATH protects it without namespaces on Linux.
        if namespaces && namespaces_available() {
            let forbidden = forbidden.to_str().unwrap();
            let done = fixture.run(&["--", "sh", "-c", "\"$1\"; echo end", "sh", forbidden]);
            assert_eq!(done.stdout, "end\n", "{done:?}");
        }
        fixture.assert_clean();
    }
}

/// Only the plan is checked here, what it means is up to the sandbox.
#[test]
fn mask_paths_reach_the_plan() {
    let config = "default_node = \"test\"\nmask_paths = [\"/one\", \"/nonexistent/two\"]\n";
    // The fake mihomo may be too slow to see the file, hardly every time.
    let plan = (0..50).find_map(|_| {
        let fixture = Fixture::with_config("catches-the-plan", config);
        let done = fixture.run(&["--", "sleep", "0.1"]);
        assert!(done.status.success(), "{done:?}");
        fixture.record("plan")
    });
    let plan: serde_json::Value = serde_json::from_str(&plan.unwrap()).unwrap();
    let expected = serde_json::json!(["/one", "/nonexistent/two"]);
    assert_eq!(plan["mask_paths"], expected);
}

/// A target's `allow_tailscale` and `allow_ssh` win over the global ones,
/// which `px -- <command>` uses.
#[test]
fn the_switches_of_a_target_win() {
    for global in [false, true] {
        let config = format!(
            "default_node = \"test\"\nallow_tailscale = {global}\nallow_ssh = {global}\n\
             [targets.tool]\nbin = \"sleep\"\nprepend_args = [\"0.1\"]\n\
             allow_tailscale = {target}\nallow_ssh = {target}\n",
            target = !global
        );
        for (via_target, expected) in [(true, !global), (false, global)] {
            // As above, the plan is not caught every time.
            let (mihomo_config, plan) = (0..50)
                .find_map(|_| {
                    let fixture = Fixture::with_config("catches-the-plan", &config);
                    let done = if via_target {
                        let tool = fixture.dir.join("bin/tool");
                        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_px"), &tool).unwrap();
                        Running::new(&mut fixture.command_as(&tool, &[])).finish()
                    } else {
                        fixture.run(&["--", "sleep", "0.1"])
                    };
                    assert!(done.status.success(), "{done:?}");
                    Some((fixture.record("config.yaml")?, fixture.record("plan")?))
                })
                .unwrap();
            let plan: serde_json::Value = serde_json::from_str(&plan).unwrap();
            assert_eq!(plan["allow_tailscale"], expected, "{plan}");
            assert_eq!(plan["allow_ssh"], expected, "{plan}");
            for added in [
                "IP-CIDR,100.64.0.0/10,DIRECT",
                "'+.ts.net': 100.100.100.100",
            ] {
                assert_eq!(mihomo_config.contains(added), expected, "{mihomo_config}");
            }
        }
    }
}

/// The sandbox of macOS blocks paths without them.
#[cfg(target_os = "macos")]
fn namespaces_available() -> bool {
    true
}

#[cfg(target_os = "linux")]
use px::sandbox::linux::namespaces_available;

#[cfg(target_os = "linux")]
#[test]
fn namespaces_are_used_as_configured() {
    let host = fs::read_link("/proc/self/ns/net").unwrap();
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let done = fixture.run(&["--", "readlink", "/proc/self/ns/net"]);
        assert!(done.status.success(), "{done:?}");
        let isolated = Path::new(done.stdout.trim()) != host;
        assert_eq!(isolated, namespaces && namespaces_available(), "{done:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn mihomo_does_not_survive_sigkill_for_px() {
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let running = fixture.start(&["--", "sh", "-c", "echo ready; exec sleep 60"]);
        running.wait_for("ready\n");
        let mihomo = fixture.record("pid").unwrap().parse().unwrap();
        assert!(alive(mihomo));
        running.signal(libc::SIGKILL);
        running.finish();
        eventually("mihomo ends", || !alive(mihomo));
        // Nobody is left to delete the directory, but the node is not in it.
        let dir = fixture.px_dir().unwrap();
        assert!(!dir.join("node.txt").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}

/// px must fail, say why and never start the target.
fn assert_refused(fixture: &Fixture, options: &[&str], reason: &str) {
    let proof = fixture.dir.join("started");
    let mut args = options.to_vec();
    args.extend(["--", "touch", proof.to_str().unwrap()]);
    let done = fixture.run(&args);
    assert!(done.status.code().is_some_and(|code| code != 0), "{done:?}");
    assert!(done.stderr.contains(reason), "{done:?}");
    assert_eq!(done.stdout, "");
    for secret in ["secret-user", "node.example.com", "front.example.com"] {
        assert!(!done.stderr.contains(secret), "{done:?}");
    }
    assert!(!proof.exists(), "the target was started");
    fixture.assert_clean();
}

#[test]
fn a_mihomo_that_is_not_usable_is_fatal() {
    for (behaviour, reason) in [
        ("rejects-config", "this is a bad config"),
        ("exits-early", "this is why it ended"),
        ("has-no-node", "proxy group `PROXY` is empty"),
    ] {
        both_modes(behaviour, |fixture| assert_refused(fixture, &[], reason));
    }
}

/// Whoever answers on the port then, it is not mihomo, and its log may be silent.
#[test]
fn a_mihomo_that_never_listens_is_fatal() {
    for behaviour in ["stranger-has-the-port", "closes-its-port"] {
        both_modes(behaviour, |fixture| {
            assert_refused(fixture, &[], "does not listen on port");
        });
    }
}

#[test]
fn a_lost_port_is_replaced_unless_it_was_requested() {
    both_modes("loses-its-first-port", |fixture| {
        let done = fixture.run(&["--", "fetch"]);
        assert!(done.stdout.contains("reply: loaded"), "{done:?}");
        let port = mixed_port(&fixture.record("config.yaml").unwrap());
        assert_ne!(fixture.record("lost").unwrap(), port.to_string());
    });
    both_modes("loses-its-first-port", |fixture| {
        assert_refused(
            fixture,
            &["--port", &free_port().to_string()],
            "does not listen",
        );
    });
}

#[test]
fn a_mihomo_that_never_loads_is_fatal() {
    let fixture = Fixture::new(true, "never-loads");
    assert_refused(&fixture, &[], "not ready after 10 s");
}

/// It could be using no node at all, and nothing in its log has to say so.
#[test]
fn a_mihomo_without_a_control_socket_is_fatal() {
    let fixture = Fixture::new(true, "has-no-control-socket");
    assert_refused(&fixture, &[], "too old; please update mihomo");
}

#[test]
fn a_busy_port_is_fatal() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    both_modes("", |fixture| {
        assert_refused(fixture, &["--port", &port], &port);
        assert_eq!(fixture.record("test-args"), None, "mihomo was started");
    });
}

#[test]
fn a_signal_ends_every_startup_phase() {
    for (behaviour, phase) in [
        ("checks-slowly", "test-args"),
        ("never-loads", "run-args"),
        ("never-finishes-loading", "reload"),
    ] {
        both_modes(behaviour, |fixture| {
            let running = fixture.start(&["--", "echo", "started"]);
            eventually(phase, || fixture.record(phase).is_some());
            let start = Instant::now();
            running.signal(libc::SIGTERM);
            let done = running.finish();
            assert!(start.elapsed() < Duration::from_secs(5));
            assert_eq!(done.status.signal(), Some(libc::SIGTERM), "{done:?}");
            assert_eq!((&*done.stdout, &*done.stderr), ("", ""));
        });
    }
}

/// The real supervisor, not only the sandbox, lets the target serve itself.
#[test]
fn the_target_can_use_loopback_tcp() {
    let mut ips = vec!["127.0.0.1"];
    match TcpListener::bind("[::1]:0") {
        Ok(_) => ips.push("::1"),
        Err(_) => eprintln!("SKIPPED for IPv6: this machine has no ::1"),
    }
    both_modes("", |fixture| {
        fixture.helper("loopback", "");
        let args = [&["--", "loopback"][..], &ips].concat();
        let done = fixture.run(&args);
        assert!(done.status.success(), "{done:?}");
        assert!(done.stdout.contains("loopback works\n"), "{done:?}");
    });
}

/// A custom template may give mihomo a controller on TCP, which could switch
/// it to direct connections.
#[test]
fn the_tcp_controllers_of_mihomo_stay_out_of_reach() {
    for namespaces in [true, false] {
        let config = format!(
            "default_node = \"test\"\nmihomo_template = \"custom.tmpl\"\n\
             linux_namespaces = {namespaces}\nallow_tailscale = false\nallow_ssh = false\n\
             [env]\nkeep = [\"PATH\", \"TMPDIR\"]\n"
        );
        let fixture = Fixture::with_config("", &config);
        let controllers = [free_port(), free_port()].map(|port| format!("127.0.0.1:{port}"));
        let template = format!(
            "mixed-port: {{{{LISTEN_PORT}}}}\nexternal-controller: {}\n\
             external-controller-tls: '{}'\n",
            controllers[0], controllers[1]
        );
        fs::write(fixture.dir.join("custom.tmpl"), template).unwrap();
        fixture.helper("probe", "");
        let script = "fetch && probe \"$@\"";
        let args = [
            &["--", "sh", "-c", script, "sh"][..],
            &controllers.each_ref().map(String::as_str),
        ]
        .concat();
        let done = fixture.run(&args);
        assert!(done.status.success(), "{done:?}");
        assert!(done.stdout.contains("reply: loaded\n"), "{done:?}");
        assert_eq!(fixture.record("controller-reached"), None, "{done:?}");
        // On macOS mihomo runs in a sandbox of its own, which refuses them.
        let (opened, refused) = match cfg!(target_os = "macos") {
            true => (String::new(), controllers.join("\n")),
            false => (controllers.join("\n"), String::new()),
        };
        let record = |name| fixture.record(name).unwrap_or_default();
        assert_eq!(
            (record("controllers"), record("refused")),
            (opened, refused)
        );
        fixture.assert_clean();
    }
}

/// Neither mihomo nor the target could get a profile of its own there.
#[cfg(target_os = "macos")]
#[test]
fn px_refuses_to_run_in_a_sandbox() {
    let fixture = Fixture::new(false, "");
    let proof = fixture.dir.join("started");
    let profile = "(version 1)(allow default)";
    let px = env!("CARGO_BIN_EXE_px");
    let args = ["-p", profile, px, "--", "touch", proof.to_str().unwrap()];
    let sandbox = Path::new("/usr/bin/sandbox-exec");
    let done = Running::new(&mut fixture.command_as(sandbox, &args)).finish();
    assert_eq!(done.status.code(), Some(1), "{done:?}");
    assert_eq!(done.stdout, "");
    let lines: Vec<_> = done.stderr.lines().collect();
    assert!(lines.len() == 1 && lines[0].starts_with("px: "), "{done:?}");
    assert_eq!(fixture.record("pid"), None, "mihomo was started");
    assert!(!proof.exists(), "the target was started");
    fixture.assert_clean();
}

// ---------------------------------------------------------------- helpers

/// Not a test: the programs that `Fixture::helper` puts in `PATH`.
#[test]
#[ignore = "run by the other tests"]
fn helper() {
    let Ok(role) = std::env::var("PX_TEST_ROLE") else {
        return;
    };
    match role.as_str() {
        "mihomo" => fake_mihomo(),
        "fetch" => fetch(),
        "count-interrupts" => count_interrupts(),
        "loopback" => loopback(),
        "probe" => probe(),
        _ => panic!("{role}"),
    }
}

fn mixed_port(config: &str) -> u16 {
    let line = config.lines().find_map(|l| l.strip_prefix("mixed-port: "));
    line.unwrap().trim().parse().unwrap()
}

fn fake_mihomo() -> ! {
    let behaviour = std::env::var("PX_TEST_BEHAVIOUR").unwrap();
    let record = PathBuf::from(std::env::var("PX_TEST_RECORD").unwrap());
    let lost = record.join("lost").exists();
    // Appears complete or not at all.
    let write = move |name: &str, content: &str| {
        let partial = record.join(format!("{name}.partial"));
        fs::write(&partial, content).unwrap();
        fs::rename(partial, record.join(name)).unwrap();
    };
    let forever = || -> ! {
        loop {
            thread::sleep(Duration::from_secs(60));
        }
    };
    let args = std::env::var("PX_TEST_ARGS").unwrap();
    write("pid", &std::process::id().to_string());

    let dir = args.lines().skip_while(|arg| *arg != "-d").nth(1);
    let dir = PathBuf::from(dir.unwrap());
    write("dir", dir.to_str().unwrap());

    if args.starts_with("-t") {
        write("test-args", &args);
        match behaviour.as_str() {
            "rejects-config" => {
                println!("this is a bad config: {LINK}");
                std::process::exit(1)
            }
            "checks-slowly" => forever(),
            _ => std::process::exit(0),
        }
    }

    let config = fs::read_to_string(dir.join("config.yaml")).unwrap();
    let port = mixed_port(&config);
    write("config.yaml", &config);
    write(
        "node.txt",
        &fs::read_to_string(dir.join("node.txt")).unwrap(),
    );
    let mode = |path: PathBuf| path.metadata().unwrap().permissions().mode() & 0o777;
    write(
        "modes",
        &format!(
            "{:o} {:o} {:o} {:o}",
            mode(dir.clone()),
            mode(dir.join("mihomo.log")),
            mode(dir.join("node.txt")),
            mode(dir.join("config.yaml"))
        ),
    );
    let socket = std::env::var("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX").unwrap();
    let unwanted = |name: &str| {
        (name.starts_with("CLASH_") && name != "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX")
            || name.to_ascii_lowercase().ends_with("_proxy")
    };
    let names = std::env::vars().map(|(name, _)| name);
    write(
        "environment",
        &names.filter(|n| unwanted(n)).collect::<String>(),
    );
    // What the real one downloads for a custom template.
    fs::write(dir.join("geoip.metadb"), "").unwrap();
    write("run-args", &args);

    match behaviour.as_str() {
        "exits-early" => {
            println!("this is why it ended: {LINK}");
            std::process::exit(3)
        }
        // SAFETY: plain system call.
        "ignores-sigterm" => unsafe {
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
        },
        _ => {}
    }

    // From here on in the order of the real one: the control socket and a TCP
    // controller; a lock; the proxies; the port; the end of the load and of the
    // lock; a TCP controller with TLS, which mihomo 1.19 opened 6 to 74 ms after
    // the port.
    let setting = |key: &str| {
        let value = config
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'));
        let value = value?.trim().trim_matches(['\'', '"']);
        (!value.is_empty()).then(|| value.to_owned())
    };
    let variable = std::env::var("CLASH_OVERRIDE_EXTERNAL_CONTROLLER").ok();
    let controllers = [
        variable
            .filter(|value| !value.is_empty())
            .or_else(|| setting("external-controller")),
        setting("external-controller-tls"),
    ];
    // A controller that it cannot open it logs, and goes on.
    let (mut opened, mut refused) = (Vec::new(), Vec::new());
    let mut open = |address: &String| match TcpListener::bind(address) {
        Ok(listener) => {
            opened.push(address.clone());
            let (write, address) = (write.clone(), address.clone());
            thread::spawn(move || {
                for _ in listener.incoming() {
                    write("controller-reached", &address);
                }
            });
        }
        Err(error) => {
            println!("level=error msg=\"External controller listen error: {error}\"");
            refused.push(address.clone());
        }
    };
    let state = Arc::new(FakeState::default());
    if behaviour != "has-no-control-socket" {
        let control = UnixListener::bind(dir.join(socket)).unwrap();
        let (state, write) = (state.clone(), write.clone());
        let node = match behaviour.as_str() {
            "has-no-node" => "COMPATIBLE",
            _ => "tag",
        };
        thread::spawn(move || {
            for stream in control.incoming() {
                state.control(stream.unwrap(), node, &write);
            }
        });
    }
    if let Some(address) = &controllers[0] {
        open(address);
    }
    match behaviour.as_str() {
        "never-loads" => forever(),
        "loads-slowly" => thread::sleep(Duration::from_millis(100)),
        _ => {}
    }
    let load = state.load.lock().unwrap();
    state.has_proxies.store(true, Ordering::SeqCst);
    if behaviour == "has-no-node" {
        println!("level=warning msg=\"error: line:{LINK}\"");
    }
    let listener = match behaviour.as_str() {
        "closes-its-port" => None,
        "loses-its-first-port" if !lost => {
            write("lost", &port.to_string());
            None
        }
        _ => match TcpListener::bind(("127.0.0.1", port)) {
            Ok(listener) => Some(listener),
            Err(error) => {
                println!("level=error msg=\"Start Mixed(http+socks) server error: {error}\"");
                None
            }
        },
    };
    let reports = match behaviour.as_str() {
        "stranger-has-the-port" => false,
        "closes-its-port" => true,
        _ => listener.is_some(),
    };
    state
        .port
        .store(port * u16::from(reports), Ordering::SeqCst);
    if let Some(listener) = listener {
        let (state, dies) = (state.clone(), behaviour == "dies-after-a-request");
        thread::spawn(move || fake_proxy(listener, &state, dies));
    }
    match behaviour.as_str() {
        "never-finishes-loading" => forever(),
        "loads-slowly" => thread::sleep(Duration::from_millis(300)),
        _ => {}
    }
    state.loaded.store(true, Ordering::SeqCst);
    drop(load);
    if let Some(address) = &controllers[1] {
        thread::sleep(Duration::from_millis(50));
        open(address);
    }
    write("controllers", &opened.join("\n"));
    write("refused", &refused.join("\n"));
    if behaviour == "catches-the-plan" {
        // Open for a moment only, until the child of px has read it.
        let plan = loop {
            if let Ok(mut file) = fs::File::open(dir.join("plan.json")) {
                let mut plan = String::new();
                file.read_to_string(&mut plan).unwrap();
                if plan.ends_with('}') {
                    break plan;
                }
            }
        };
        write("plan", &plan);
    }

    forever()
}

fn fake_proxy(listener: TcpListener, state: &FakeState, dies: bool) {
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        // px only connects to see whether the port is open.
        if read_head(&mut stream).is_empty() {
            continue;
        }
        let reply = match state.loaded.load(Ordering::SeqCst) {
            true => "loaded",
            false => "loading",
        };
        let _ = write!(stream, "HTTP/1.1 200 OK\r\n\r\n{reply}");
        if dies {
            drop(stream);
            std::process::exit(1);
        }
    }
}

/// What the control socket of the fake mihomo tells.
#[derive(Default)]
struct FakeState {
    /// Held while a configuration is loaded.
    load: Mutex<()>,
    has_proxies: AtomicBool,
    /// 0 unless it listens.
    port: AtomicU16,
    loaded: AtomicBool,
}

impl FakeState {
    fn control(&self, mut stream: UnixStream, node: &str, write: &impl Fn(&str, &str)) {
        let request = read_head(&mut stream);
        let reply = match request.lines().next().unwrap_or_default() {
            "PUT /configs?force=false HTTP/1.1" => {
                // Closing with unread input would reset the connection.
                stream.read_exact(&mut [0; 2]).unwrap();
                write("reload", "");
                drop(self.load.lock().unwrap());
                "HTTP/1.1 204 No Content\r\n\r\n".into()
            }
            "GET /configs HTTP/1.1" => {
                let port = self.port.load(Ordering::SeqCst);
                let body = format!(r#"{{"port":0,"socks-port":0,"mixed-port":{port}}}"#);
                let length = body.len();
                format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}")
            }
            "GET /proxies HTTP/1.1" => {
                let proxies = match self.has_proxies.load(Ordering::SeqCst) {
                    true => format!(r#"{{"DIRECT":{{}},"PROXY":{{"all":["{node}"]}}}}"#),
                    false => "{}".into(),
                };
                // In two chunks, as the real one answers.
                let (head, tail) = (r#"{"proxies":"#, format!("{proxies}}}"));
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                     {:x}\r\n{head}\r\n{:x}\r\n{tail}\r\n0\r\n\r\n",
                    head.len(),
                    tail.len()
                )
            }
            _ => "HTTP/1.1 404 Not Found\r\n\r\n".into(),
        };
        let _ = stream.write_all(reply.as_bytes());
    }
}

/// Read until the empty line that ends a request, or EOF.
fn read_head(stream: &mut impl Read) -> String {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

fn fetch() {
    let proxy = std::env::var("http_proxy").unwrap();
    let mut stream = TcpStream::connect(proxy.strip_prefix("http://").unwrap()).unwrap();
    stream
        .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    println!("reply: {}", reply.split("\r\n\r\n").nth(1).unwrap());
}

fn count_interrupts() {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    extern "C" fn count(_: i32) {
        COUNT.fetch_add(1, Ordering::Relaxed);
    }
    // SAFETY: the handler only touches an atomic.
    unsafe { libc::signal(libc::SIGINT, count as *const () as libc::sighandler_t) };
    println!("ready");
    eventually("an interrupt", || COUNT.load(Ordering::Relaxed) > 0);
    // Time for a second copy.
    thread::sleep(Duration::from_millis(300));
    println!("interrupts: {}", COUNT.load(Ordering::Relaxed));
    fetch();
}

/// Bind, listen, accept and connect on the loopback addresses it is given.
fn loopback() {
    for ip in std::env::var("PX_TEST_ARGS").unwrap().lines() {
        let listener = TcpListener::bind((ip.parse::<IpAddr>().unwrap(), 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let mut received = [0; 4];
        client.write_all(b"ping").unwrap();
        server.read_exact(&mut received).unwrap();
        server.write_all(&received).unwrap();
        client.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"ping");
    }
    println!("loopback works");
}

/// Connect to the addresses it is given and to every controller of mihomo.
fn probe() {
    let record = PathBuf::from(std::env::var("PX_TEST_RECORD").unwrap());
    eventually("the controllers", || record.join("controllers").exists());
    let opened = fs::read_to_string(record.join("controllers")).unwrap();
    let given = std::env::var("PX_TEST_ARGS").unwrap();
    for address in given.lines().chain(opened.lines()) {
        if TcpStream::connect(address).is_ok() {
            println!("reached {address}");
            std::process::exit(1);
        }
    }
}

fn open_pty() -> (fs::File, OwnedFd) {
    let (mut master, mut slave) = (0, 0);
    // SAFETY: the out pointers are valid, the optional ones may be null; on
    // success both descriptors are new and owned here.
    unsafe {
        let result = libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        assert_eq!(result, 0, "openpty");
        let (master, slave) = (fs::File::from_raw_fd(master), OwnedFd::from_raw_fd(slave));
        // px must not inherit them beyond its stdio, or the output never ends.
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            assert_eq!(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        }
        (master, slave)
    }
}
