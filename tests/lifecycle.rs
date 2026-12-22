//! Runs the real `px` with a fake mihomo first in `PATH`: what mihomo is given,
//! when the target may start, how it ends, and that nothing is left behind.

mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use common::stamps::{
    OLD, TICK, assert_left_alone, copy_px, days_ahead, modified, set_mtime, stamp, times,
};
use px::lock::locked_pair;

const LINK: &str = "vless://secret-user@node.example.com:443?sni=front.example.com#tag";
/// Far above anything px waits for, so that a hang fails the test.
const PATIENCE: Duration = Duration::from_secs(40);

// ---------------------------------------------------------------- fixture

/// A directory with a config, a fake mihomo and a `TMPDIR` for one px, whose
/// `HOME` and `XDG_DATA_HOME` point in there too.
struct Fixture {
    dir: PathBuf,
    /// What `command` and `target` run: the px cargo built, or the test's own
    /// copy of it (`with_own_px`).
    px: PathBuf,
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
        let px = env!("CARGO_BIN_EXE_px").into();
        let fixture = Self { dir, px };
        fixture.helper("mihomo", behaviour);
        fixture.helper("fetch", "");
        fixture.helper("count-interrupts", "");
        fixture
    }

    /// Run a copy of px at `bin/px`, first in `PATH`, with the mtime `OLD`,
    /// so that the test may watch px's own file times.
    fn with_own_px(mut self) -> Self {
        let px = self.dir.join("bin/px");
        copy_px(&px);
        self.px = px;
        self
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

    /// Create `opt/<name>` printing `version|$0|<args>|` and exiting with 3;
    /// returns its canonical path.
    fn program(&self, name: &str, version: &str) -> PathBuf {
        let path = self.dir.join("opt").join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let script = format!("#!/bin/sh\nprintf '%s|' {version} \"$0\" \"$@\"\necho\nexit 3\n");
        common::write_program(&path, &script, 0o755);
        path.canonicalize().unwrap()
    }

    /// Create identical shims `shims/tool` and `shims/other` backed by `mgr/mgr`.
    /// `which <name>` runs `before` and prints `real`; `exec <name> ...` execs `real`.
    /// Logs each call to `record/asked` and returns `shims/tool`.
    fn shims(&self, real: &Path, before: &str) -> PathBuf {
        let manager = self.dir.join("mgr/mgr");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{asked}'\ncase $1 in\n\
             which) {before}; printf '%s\\n' '{real}' ;;\n\
             exec) shift 2; exec '{real}' \"$@\" ;;\n*) exit 9 ;;\nesac\n",
            asked = self.dir.join("record/asked").display(),
            real = real.display(),
        );
        fs::create_dir_all(manager.parent().unwrap()).unwrap();
        common::write_program(&manager, &script, 0o755);
        let shim = format!(
            "#!/bin/sh\nexec \"{}\" exec \"${{0##*/}}\" \"$@\"\n",
            manager.display()
        );
        fs::create_dir_all(self.dir.join("shims")).unwrap();
        for name in ["tool", "other"] {
            common::write_program(&self.dir.join("shims").join(name), &shim, 0o755);
        }
        self.dir.join("shims/tool")
    }

    /// Append `[targets.<name>]` with `table` to `config.toml`.
    fn add_target(&self, name: &str, table: &str) {
        let mut config = fs::OpenOptions::new()
            .append(true)
            .open(self.dir.join("config.toml"))
            .unwrap();
        writeln!(config, "[targets.{name}]\n{table}").unwrap();
    }

    /// Invoke target `name` via a `bin/<name>` symlink to `px`.
    fn target(&self, name: &str, args: &[&str]) -> Command {
        let link = self.dir.join("bin").join(name);
        if fs::symlink_metadata(&link).is_err() {
            std::os::unix::fs::symlink(&self.px, &link).unwrap();
        }
        self.command_as(&link, args)
    }

    fn run_target(&self, name: &str, args: &[&str]) -> Finished {
        Running::new(&mut self.target(name, args)).finish()
    }

    fn command(&self, args: &[&str]) -> Command {
        self.command_as(&self.px, args)
    }

    /// `px` is the binary or a symlink to it; `HOME` and `XDG_DATA_HOME` stay
    /// inside the fixture directory.
    fn command_as(&self, px: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(px);
        for name in [
            "PX_NODE",
            "PX_URL",
            "PX_TARGET",
            "PX_SANDBOX_ACTIVE",
            "PX_VERBOSE",
        ] {
            command.env_remove(name);
        }
        let path = std::env::var("PATH").unwrap();
        command
            .args(args)
            .env("PX_CONFIG", self.dir.join("config.toml"))
            .env("TMPDIR", self.dir.join("tmp"))
            .env("HOME", self.dir.join("home"))
            .env("XDG_DATA_HOME", self.dir.join("data"))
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

/// Path of `.px-orig.<name>` beside `real`.
fn orig_of(real: &Path) -> PathBuf {
    let name = real.file_name().unwrap().to_str().unwrap();
    real.with_file_name(format!(".px-orig.{name}"))
}

/// Expected stub script at `real` invoking `px`.
fn stub_text(px: &Path, real: &Path) -> String {
    format!(
        "#!/bin/sh\n# px-lock-v1\nexec '{}' __locked '{}' '{}' \"$@\"\n",
        px.display(),
        real.display(),
        orig_of(real).display()
    )
}

/// Expected `$0` for a locked script invoked via `entry`: `entry` when Linux
/// mount namespaces bind-mount the original over the stub, otherwise `.px-orig.<name>`.
fn locked_dollar_zero(namespaces: bool, entry: &Path) -> PathBuf {
    if cfg!(target_os = "linux") && namespaces {
        if namespaces_available() {
            return entry.to_owned();
        }
        eprintln!("SKIPPED for namespace mode: no unprivileged user namespaces, so no mounts");
    }
    orig_of(&entry.canonicalize().unwrap())
}

/// A target script that runs `px <args>` with `XDG_DATA_HOME = <data>` when
/// started as `run <data> <px> <args...>`, and otherwise prints
/// `version|$0|<args>|` and exits with 3.
fn runner(version: &str) -> String {
    format!(
        "#!/bin/sh\nif [ \"$1\" = run ]; then data=\"$2\"; shift 2; XDG_DATA_HOME=\"$data\" exec \"$@\"; fi\n\
         printf '%s|' {version} \"$0\" \"$@\"\necho\nexit 3\n"
    )
}

/// Inside the mount sandbox of `target`, whose program covers its stub:
/// doctor shows `row`, and `px lock` and `px unlock` refuse and change nothing.
fn assert_covered_inside(fixture: &Fixture, target: &str, row: &str) {
    let data = fixture.dir.join("data");
    let inside = |args: &[&str]| {
        let run = ["run", data.to_str().unwrap(), env!("CARGO_BIN_EXE_px")];
        fixture.run_target(target, &[&run[..], args].concat())
    };
    let doctor = inside(&["doctor"]);
    assert!(doctor.stdout.contains(row), "{doctor:?}");
    let state = |dirs: &[&str]| -> Vec<_> {
        let dirs = dirs.iter().map(|dir| tree(&fixture.dir.join(dir)));
        dirs.collect()
    };
    // `px lock` syncs the shadow directory first, so only `opt` stays as it was.
    let before = state(&["opt"]);
    let locked = inside(&["lock", target]);
    assert_eq!(locked.status.code(), Some(1), "{locked:?}");
    let refused = "px's sandbox shows the program at ";
    assert!(locked.stderr.contains(refused), "{locked:?}");
    assert!(state(&["opt"]) == before, "`px lock` changed files");
    let before = state(&["opt", "data"]);
    let unlocked = inside(&["unlock", target]);
    assert_eq!(unlocked.status.code(), Some(1), "{unlocked:?}");
    assert!(unlocked.stderr.contains(refused), "{unlocked:?}");
    assert!(
        state(&["opt", "data"]) == before,
        "`px unlock` changed files"
    );
}

/// Recursive snapshot of `(path, ino, mtime, content)` under `root`.
fn tree(root: &Path) -> Vec<(PathBuf, u64, SystemTime, Vec<u8>)> {
    let meta = fs::symlink_metadata(root).unwrap();
    let content = match meta.is_file() {
        true => fs::read(root).unwrap(),
        false => Vec::new(),
    };
    let mut found = vec![(
        root.to_owned(),
        meta.ino(),
        meta.modified().unwrap(),
        content,
    )];
    if meta.is_dir() {
        let entries = fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().path());
        let mut entries: Vec<_> = entries.collect();
        entries.sort();
        found.extend(entries.iter().flat_map(|entry| tree(entry)));
    }
    found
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

/// Every entry, at the top level and in a target, must be an absolute path
/// other than `/`, without `..`. Both platforms check that when the config is
/// loaded, before anything starts, and never show a share link.
#[test]
fn a_malformed_unsandboxed_executable_is_refused_with_the_config() {
    for (entry, problem) in [
        ("ps", r#""ps" is not an absolute path"#),
        ("/", r#""/" is the root directory"#),
        (
            "/usr/bin/../bin/ps",
            r#""/usr/bin/../bin/ps" contains `..`"#,
        ),
        (LINK, r#""<share link>" is not an absolute path"#),
    ] {
        let list = format!("unsandboxed_executables = [\"/usr/bin/true\", {entry:?}]");
        for (global, own, place) in [(&*list, "", ""), ("", &*list, r#" (target "tool")"#)] {
            let config = format!(
                "default_node = \"test\"\n{global}\n[targets.tool]\nbin = \"touch\"\n{own}\n"
            );
            let fixture = Fixture::with_config("", &config);
            let reason = format!("unsandboxed_executables: {problem}{place}\n");
            assert_refused(&fixture, &[], &reason);
            let proof = fixture.dir.join("started");
            let done = fixture.run_target("tool", &[proof.to_str().unwrap()]);
            assert_eq!(done.status.code(), Some(1), "{done:?}");
            assert_eq!(done.stdout, "", "{done:?}");
            let invalid = format!(
                "px: invalid config {}: ",
                fixture.dir.join("config.toml").display()
            );
            assert_eq!(done.stderr, format!("{invalid}{reason}"));
            assert!(!proof.exists(), "the target was started");
            assert_eq!(fixture.record("pid"), None, "mihomo was started");
        }
    }
}

/// Linux checks no more than the form of `unsandboxed_executables`: what macOS
/// refuses to start with changes nothing here, and px says nothing about it.
#[cfg(target_os = "linux")]
#[test]
fn unsandboxed_executables_are_ignored_on_linux() {
    let missing = format!("/tmp/px-no-such-program-{}", std::process::id());
    both_modes("", |fixture| {
        let writable = fixture.script("px-writable-program", "exit 0");
        let writable = writable.to_str().unwrap();
        let list = format!("[{writable:?}, {missing:?}, \"/bin\"]");
        // Before the first table.
        let path = fixture.dir.join("config.toml");
        let config = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("unsandboxed_executables = {list}\n{config}")).unwrap();
        let tool =
            format!("bin = \"echo\"\nprepend_args = [\"ran\"]\nunsandboxed_executables = {list}");
        fixture.add_target("tool", &tool);
        for verbose in [false, true] {
            for mut command in [
                fixture.command(&["--", "echo", "ran"]),
                fixture.target("tool", &[]),
            ] {
                if verbose {
                    command.env("PX_VERBOSE", "1");
                }
                let done = Running::new(&mut command).finish();
                let outcome = (done.status.code(), &*done.stdout);
                assert_eq!(outcome, (Some(0), "ran\n"), "{done:?}");
                for unwanted in ["unsandboxed", writable, &*missing] {
                    assert!(!done.stderr.contains(unwanted), "{done:?}");
                }
                if !verbose {
                    assert_eq!(done.stderr, "", "{done:?}");
                }
            }
        }
    });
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
        assert_eq!(
            (fixture.record("controllers"), fixture.record("refused")),
            (Some(opened), Some(refused))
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

/// A setuid program, which Seatbelt does not start in a sandbox.
#[cfg(target_os = "macos")]
const PS: &str = "/bin/ps";
/// Run by `sh -c` with a pid: what only a working `ps` prints, then how it ended.
#[cfg(target_os = "macos")]
const PS_CHILD: &str = r#"/bin/ps -o pid= -p "$1"; echo $?"#;

/// `PS`, once it is known to be what these tests take it for.
#[cfg(target_os = "macos")]
fn ps() -> &'static str {
    let meta = fs::metadata(PS).unwrap();
    let setuid_root = meta.is_file() && meta.uid() == 0 && meta.mode() & 0o4000 != 0;
    assert!(setuid_root, "{PS}: {meta:?}");
    PS
}

/// `done` is `ps` asked for this test's pid, by px itself or (`child`) by
/// `sh -c PS_CHILD`, started `via` px or a target. It `works`, or it fails as
/// Seatbelt makes it fail.
#[cfg(target_os = "macos")]
fn assert_ps(done: &Finished, via: &str, child: bool, works: bool) {
    let pid = std::process::id();
    let expected = match (child, works) {
        (false, true) => (Some(0), format!("{pid}\n")),
        (true, true) => (Some(0), format!("{pid}\n0\n")),
        (false, false) => (Some(126), String::new()),
        (true, false) => (Some(0), "126\n".into()),
    };
    // `ps` pads the pid.
    let outcome = (done.status.code(), done.stdout.replace(' ', ""));
    assert_eq!(outcome, expected, "{via}, child: {child}: {done:?}");
    let error = &done.stderr;
    let said = match (child, works) {
        (_, true) => error.is_empty(),
        (false, false) => {
            *error == format!("px: cannot execute {PS}: Operation not permitted (os error 1)\n")
        }
        // In the words of whichever shell `sh` is.
        (true, false) => error.contains(PS) && error.to_lowercase().contains("not permitted"),
    };
    assert!(said, "{via}, child: {child}: {done:?}");
}

/// `px -- ps ...` and `px -- sh -c PS_CHILD`.
#[cfg(target_os = "macos")]
fn assert_ps_after_dashes(fixture: &Fixture, works: bool) {
    let pid = std::process::id().to_string();
    let done = fixture.run(&["--", ps(), "-o", "pid=", "-p", &pid]);
    assert_ps(&done, "px --", false, works);
    let done = fixture.run(&["--", "/bin/sh", "-c", PS_CHILD, "sh", &pid]);
    assert_ps(&done, "px --", true, works);
}

/// What `unsandboxed_executables` is for.
#[cfg(target_os = "macos")]
#[test]
fn a_setuid_program_does_not_start_in_the_sandbox() {
    let fixture = Fixture::with_config("", "default_node = \"test\"\n");
    assert_ps_after_dashes(&fixture, false);
    fixture.assert_clean();
}

#[cfg(target_os = "macos")]
#[test]
fn an_unsandboxed_setuid_program_starts_as_the_target_and_as_a_child() {
    let config = format!("default_node = \"test\"\nunsandboxed_executables = [\"{PS}\"]\n");
    let fixture = Fixture::with_config("", &config);
    assert_ps_after_dashes(&fixture, true);
    fixture.assert_clean();
}

/// A target's list replaces the global one, even when empty; `px -- <command>`
/// uses the global one.
#[cfg(target_os = "macos")]
#[test]
fn the_unsandboxed_executables_of_a_target_replace_the_global_ones() {
    let pid = std::process::id().to_string();
    let listed = format!("[\"{}\"]", ps());
    for own in [true, false] {
        let (global, of_target) = match own {
            true => ("[]", &*listed),
            false => (&*listed, "[]"),
        };
        let config = format!(
            "default_node = \"test\"\nunsandboxed_executables = {global}\n\
             [targets.ps-itself]\nbin = '{PS}'\nprepend_args = ['-o', 'pid=', '-p']\n\
             unsandboxed_executables = {of_target}\n\
             [targets.ps-child]\nbin = '/bin/sh'\nprepend_args = ['-c', '{PS_CHILD}', 'sh']\n\
             unsandboxed_executables = {of_target}\n"
        );
        let fixture = Fixture::with_config("", &config);
        let done = fixture.run_target("ps-itself", &[&pid]);
        assert_ps(&done, "ps-itself", false, own);
        let done = fixture.run_target("ps-child", &[&pid]);
        assert_ps(&done, "ps-child", true, own);
        assert_ps_after_dashes(&fixture, !own);
        fixture.assert_clean();
    }
}

/// The sandbox refuses an entry that others could put a program at, even one
/// that is not there yet, and px ends as it does when anything fails to start.
#[cfg(target_os = "macos")]
#[test]
fn an_unsandboxed_executable_that_is_not_safe_stops_px() {
    let missing = format!("/tmp/px-no-such-program-{}", std::process::id());
    let config = format!("default_node = \"test\"\nunsandboxed_executables = [{missing:?}]\n");
    let fixture = Fixture::with_config("", &config);
    let reason = format!(
        "px: unsandboxed_executables: {missing}: /private/tmp is writable by its group or by others\n"
    );
    assert_refused(&fixture, &[], &reason);
}

/// With `lock = true`, the first run locks the binary and subsequent runs touch
/// nothing on disk.
#[test]
fn the_first_start_locks_a_target_and_the_next_changes_nothing() {
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let real = fixture.program("tool", "v1");
        fixture.add_target("tool", &format!("bin = '{}'\nlock = true", real.display()));
        let orig = orig_of(&real);
        let seen = locked_dollar_zero(namespaces, &real);
        let expected = format!("v1|{}|a|b c|\n", seen.display());
        let done = fixture.run_target("tool", &["a", "b c"]);
        let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
        assert_eq!(outcome, (Some(3), &*expected, ""), "{done:?}");
        assert_eq!(locked_pair(&real), Some((orig.clone(), real.clone())));
        let record = fixture.dir.join("data/px/locks/locks.json");
        let record: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(record).unwrap()).unwrap();
        let files = serde_json::json!({ real.to_str().unwrap(): "tool" });
        assert_eq!(record["files"], files);
        assert!(!fixture.dir.join("home").exists());

        let state = || ["opt", "data"].map(|dir| tree(&fixture.dir.join(dir)));
        let before = state();
        let done = fixture.run_target("tool", &["a", "b c"]);
        let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
        assert_eq!(outcome, (Some(3), &*expected, ""), "{done:?}");
        assert!(state() == before, "the second start changed files");
        fixture.assert_clean();

        // Direct execution outside `px` succeeds only if the process is already kernel-sandboxed.
        let confined = px::sandbox::in_kernel_sandbox();
        if confined {
            eprintln!("SKIPPED for the refusal: this process is in a sandbox, which lets it pass");
        }
        for active in [None, Some("1")] {
            let mut command = Command::new(&real);
            command.arg("a").env_remove("PX_SANDBOX_ACTIVE");
            command.envs(active.map(|value| ("PX_SANDBOX_ACTIVE", value)));
            let output = command.stdin(Stdio::null()).output().unwrap();
            if confined {
                let expected = format!("v1|{}|a|\n", orig.display());
                assert_eq!(output.stdout, expected.as_bytes(), "{output:?}");
                assert_eq!(output.status.code(), Some(3), "{output:?}");
            } else {
                let refusal = format!("px: refusing to run {} outside", real.display());
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(stderr.starts_with(&refusal), "{output:?}");
                assert_eq!(output.stdout, b"", "{output:?}");
                assert_eq!(output.status.code(), Some(126), "{output:?}");
            }
        }
    }
}

/// When an upgrade replaces the stub with a new binary, the next start locks
/// the new version.
#[test]
fn a_new_version_is_locked_at_the_next_start() {
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let real = fixture.program("tool", "v1");
        fixture.add_target("tool", &format!("bin = '{}'\nlock = true", real.display()));
        let done = fixture.run_target("tool", &[]);
        assert_eq!(done.status.code(), Some(3), "{done:?}");
        let orig = orig_of(&real);
        let v1 = fs::read(&orig).unwrap();

        let new = fixture.program("tool.new", "v2");
        let v2 = fs::read(&new).unwrap();
        fs::rename(new, &real).unwrap();
        assert_eq!(fs::read(&orig).unwrap(), v1);
        let done = fixture.run_target("tool", &["x"]);
        let seen = locked_dollar_zero(namespaces, &real);
        let expected = format!("v2|{}|x|\n", seen.display());
        let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
        assert_eq!(outcome, (Some(3), &*expected, ""), "{done:?}");
        assert_eq!(locked_pair(&real), Some((orig.clone(), real.clone())));
        assert_eq!(fs::read(&orig).unwrap(), v2);
        fixture.assert_clean();
    }
}

/// When an upgrade replaces the stub with a symlink to a new file, the next
/// start locks the new file, removes the stale `.px-orig`, and stays unlockable.
#[test]
fn a_symlink_in_place_of_the_stub_leads_to_the_version_that_is_locked() {
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let real = fixture.program("tool", "v1");
        fixture.add_target("tool", &format!("bin = '{}'\nlock = true", real.display()));
        let done = fixture.run_target("tool", &[]);
        assert_eq!(done.status.code(), Some(3), "{done:?}");
        let new = fixture.program("v2/tool", "v2");
        let program = fs::read(&new).unwrap();
        let link = fixture.dir.join("opt/tool.new");
        std::os::unix::fs::symlink("v2/tool", &link).unwrap();
        fs::rename(&link, &real).unwrap();

        let done = fixture.run_target("tool", &["x"]);
        let seen = locked_dollar_zero(namespaces, &real);
        let expected = format!("v2|{}|x|\n", seen.display());
        let removed = format!(
            "px: removed {}: {} has been updated since it was locked\n",
            orig_of(&real).display(),
            real.display()
        );
        let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
        assert_eq!(outcome, (Some(3), &*expected, &*removed), "{done:?}");
        assert_eq!(locked_pair(&new), Some((orig_of(&new), new.clone())));
        assert!(fs::symlink_metadata(orig_of(&real)).is_err());
        assert_eq!(fs::read_link(&real).unwrap(), Path::new("v2/tool"));

        let unlocked = fixture.run(&["unlock", "tool"]);
        assert!(unlocked.status.success(), "{unlocked:?}");
        assert_eq!(unlocked.stderr, format!("px: unlocked {}\n", new.display()));
        assert_eq!(fs::read(&new).unwrap(), program);
        let names = |dir: &str| {
            let entries = fs::read_dir(fixture.dir.join(dir)).unwrap();
            let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
            let mut names: Vec<_> = names.collect();
            names.sort();
            names
        };
        assert_eq!(names("opt"), ["tool", "v2"]);
        assert_eq!(names("opt/v2"), ["tool"]);
        fixture.assert_clean();
    }
}

#[test]
fn a_target_locked_by_hand_starts_without_lock_true() {
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let real = fixture.program("tool", "v1");
        fixture.add_target("tool", &format!("bin = '{}'", real.display()));
        let locked = fixture.run(&["lock", "tool"]);
        assert!(locked.status.success(), "{locked:?}");
        let pair = Some((orig_of(&real), real.clone()));
        assert_eq!(locked_pair(&real), pair, "{locked:?}");
        let done = fixture.run_target("tool", &["x"]);
        let seen = locked_dollar_zero(namespaces, &real);
        let expected = format!("v1|{}|x|\n", seen.display());
        assert_eq!(done.stdout, expected, "{done:?}");
        assert_eq!(done.status.code(), Some(3), "{done:?}");
        fixture.assert_clean();
    }
}

#[test]
fn a_start_without_a_lock_leaves_no_data_directory() {
    both_modes("", |fixture| {
        let real = fixture.program("tool", "v1");
        fixture.add_target("tool", &format!("bin = '{}'", real.display()));
        let done = fixture.run_target("tool", &[]);
        assert_eq!(done.stdout, format!("v1|{}|\n", real.display()), "{done:?}");
        assert_eq!(done.status.code(), Some(3), "{done:?}");
        for dir in ["data", "home"] {
            assert!(!fixture.dir.join(dir).exists(), "{dir}");
        }
    });
}

/// End-to-end `px init` layout: shadow directory first in `PATH`, resolving a
/// bare `bin` name further down `PATH`.
#[test]
fn a_link_in_the_shadow_directory_starts_the_target() {
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let real = fixture.program("tool", "v1");
        fixture.add_target("tool", "bin = 'tool'");
        let synced = fixture.run(&["sync"]);
        assert!(synced.status.success(), "{synced:?}");
        let shadow = fixture.dir.join("data/px/bin");
        let link = shadow.join("tool");
        let px = Path::new(env!("CARGO_BIN_EXE_px")).canonicalize().unwrap();
        assert_eq!(link.canonicalize().unwrap(), px);
        let dirs = [shadow, fixture.dir.join("bin"), fixture.dir.join("opt")];
        let rest = std::env::var_os("PATH").unwrap();
        let path = std::env::join_paths(dirs.into_iter().chain(std::env::split_paths(&rest)));
        let path = path.unwrap();
        let entry = fixture.dir.join("opt/tool");
        for locked in [false, true] {
            if locked {
                let mut lock = fixture.command(&["lock", "tool"]);
                let done = Running::new(lock.env("PATH", &path)).finish();
                assert!(done.status.success(), "{done:?}");
                let pair = Some((orig_of(&real), real.clone()));
                assert_eq!(locked_pair(&real), pair, "{done:?}");
            }
            let mut command = fixture.command_as(&link, &["x"]);
            let done = Running::new(command.env("PATH", &path)).finish();
            let seen = match locked {
                true => locked_dollar_zero(namespaces, &entry),
                false => entry.clone(),
            };
            let expected = format!("v1|{}|x|\n", seen.display());
            assert_eq!(done.stdout, expected, "locked: {locked}, {done:?}");
            assert_eq!(done.status.code(), Some(3), "locked: {locked}, {done:?}");
        }
        fixture.assert_clean();
    }
}

/// Targets skipped by file locking (e.g. hard-linked to another command beside
/// it) still run silently without errors.
#[test]
fn a_target_that_cannot_be_locked_starts_without_a_word() {
    both_modes("", |fixture| {
        let real = fixture.program("tool", "v1");
        fs::hard_link(&real, fixture.dir.join("opt/alias")).unwrap();
        fixture.add_target("tool", &format!("bin = '{}'\nlock = true", real.display()));
        let program = fs::read(&real).unwrap();
        let done = fixture.run_target("tool", &["x"]);
        let expected = format!("v1|{}|x|\n", real.display());
        let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
        assert_eq!(outcome, (Some(3), &*expected, ""), "{done:?}");
        assert_eq!(fs::read(&real).unwrap(), program);
        assert!(fs::symlink_metadata(orig_of(&real)).is_err());
        assert!(!fixture.dir.join("data").exists());

        let mut command = fixture.target("tool", &[]);
        let done = Running::new(command.env("PX_VERBOSE", "1")).finish();
        let reason = "`tool` is not locked: shared by several commands (`alias` is the same file)";
        assert!(done.stderr.contains(reason), "{done:?}");
        assert_eq!(done.status.code(), Some(3), "{done:?}");
    });
}

#[test]
fn a_store_hard_linked_target_is_locked_and_covered_in_the_sandbox() {
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let vendor = fixture.dir.join("opt/vendor/mytool-linux-x64/mytool");
        fs::create_dir_all(vendor.parent().unwrap()).unwrap();
        common::write_program(&vendor, &runner("v1"), 0o755);
        let vendor = vendor.canonicalize().unwrap();
        let vendor_bytes = fs::read(&vendor).unwrap();
        let vendor_ino = fs::metadata(&vendor).unwrap().ino();
        fs::create_dir_all(fixture.dir.join("opt/pkg/bin")).unwrap();
        let real = fixture.dir.join("opt/pkg/bin/mytool.exe");
        fs::hard_link(&vendor, &real).unwrap();
        let real = real.canonicalize().unwrap();
        fs::create_dir_all(fixture.dir.join("opt/bin")).unwrap();
        let entry = fixture.dir.join("opt/bin/mytool");
        std::os::unix::fs::symlink("../pkg/bin/mytool.exe", &entry).unwrap();
        fixture.add_target(
            "mytool",
            &format!("bin = '{}'\nlock = true", entry.display()),
        );

        let done = fixture.run_target("mytool", &["x"]);
        let seen = locked_dollar_zero(namespaces, &entry);
        assert_eq!(
            done.stdout,
            format!("v1|{}|x|\n", seen.display()),
            "{done:?}"
        );
        assert_eq!(done.status.code(), Some(3), "{done:?}");
        assert_eq!(locked_pair(&real), Some((orig_of(&real), real.clone())));
        assert_eq!(fs::read(&vendor).unwrap(), vendor_bytes);
        assert_eq!(fs::metadata(&vendor).unwrap().ino(), vendor_ino);

        // `.px-orig.mytool.exe` has `nlink == 2` where it covers the stub.
        if cfg!(target_os = "linux") && namespaces {
            match namespaces_available() {
                true => assert_covered_inside(
                    &fixture,
                    "mytool",
                    "  file_lock   OK    locked (stub -> .px-orig.mytool.exe; 1 other hard link \
                     is not locked)\n",
                ),
                false => eprintln!("SKIPPED for namespace mode: no unprivileged user namespaces"),
            }
        }

        let unlocked = fixture.run(&["unlock", "mytool"]);
        assert!(unlocked.status.success(), "{unlocked:?}");
        assert_eq!(fs::read(&real).unwrap(), vendor_bytes);
        assert_eq!(fs::metadata(&real).unwrap().ino(), vendor_ino);
        fixture.assert_clean();
    }
}

/// The store test above with `nlink == 1`, the usual case.
#[cfg(target_os = "linux")]
#[test]
fn inside_its_sandbox_a_locked_target_is_shown_locked_and_left_alone() {
    if !namespaces_available() {
        eprintln!("SKIPPED for namespace mode: no unprivileged user namespaces");
        return;
    }
    let fixture = Fixture::new(true, "");
    let real = fixture.dir.join("opt/tool");
    fs::create_dir_all(real.parent().unwrap()).unwrap();
    common::write_program(&real, &runner("v1"), 0o755);
    let real = real.canonicalize().unwrap();
    fixture.add_target("tool", &format!("bin = '{}'\nlock = true", real.display()));
    let done = fixture.run_target("tool", &["x"]);
    assert_eq!(
        done.stdout,
        format!("v1|{}|x|\n", real.display()),
        "{done:?}"
    );
    assert_eq!(fs::metadata(orig_of(&real)).unwrap().nlink(), 1);
    let row = "  file_lock   OK    locked (stub -> .px-orig.tool)\n";
    assert_covered_inside(&fixture, "tool", row);
    assert_eq!(locked_pair(&real), Some((orig_of(&real), real.clone())));
    fixture.assert_clean();
}

/// When `.px-orig.<name>` is missing behind a stub, `px` warns and fails at
/// exec with exit code 127.
#[test]
fn a_damaged_lock_is_reported_and_fails_the_start() {
    both_modes("", |fixture| {
        let real = fixture.program("tool", "v1");
        fixture.add_target("tool", &format!("bin = '{}'\nlock = true", real.display()));
        let locked = fixture.run(&["lock", "tool"]);
        assert!(locked.status.success(), "{locked:?}");
        let orig = orig_of(&real);
        fs::remove_file(&orig).unwrap();
        let done = fixture.run_target("tool", &[]);
        assert_eq!(done.status.code(), Some(127), "{done:?}");
        assert_eq!(done.stdout, "", "{done:?}");
        let lines: Vec<_> = done.stderr.lines().collect();
        let [warning, error] = lines[..] else {
            panic!("{done:?}");
        };
        let real = real.to_str().unwrap();
        assert!(
            warning.starts_with("px: warning: ") && warning.contains(real),
            "{warning}"
        );
        assert!(warning.contains("missing"), "{warning}");
        let failure = format!("px: cannot execute {}: ", orig.display());
        assert!(error.starts_with(&failure), "{error}");
    });
}

/// Starting a target renews a stub pointing to a different or deleted `px`,
/// while leaving a stub pointing to another symlink of this `px` untouched.
#[test]
fn a_start_renews_a_stub_that_does_not_run_this_px() {
    let px = Path::new(env!("CARGO_BIN_EXE_px")).canonicalize().unwrap();
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let real = fixture.program("tool", "v1");
        fixture.add_target("tool", &format!("bin = '{}'\nlock = true", real.display()));
        let seen = locked_dollar_zero(namespaces, &real);
        let expected = format!("v1|{}|\n", seen.display());
        let start = || {
            let done = fixture.run_target("tool", &[]);
            let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
            assert_eq!(outcome, (Some(3), &*expected, ""), "{done:?}");
        };
        let lock = |mut command: Command| {
            let done = Running::new(&mut command).finish();
            assert!(done.status.success(), "{done:?}");
            fs::read_to_string(&real).unwrap()
        };

        // Symlink in `PATH` pointing to this same `px` binary.
        let alias = fixture.dir.join("alias");
        fs::create_dir(&alias).unwrap();
        std::os::unix::fs::symlink(&px, alias.join("px")).unwrap();
        let mut command = fixture.command(&["lock", "tool"]);
        let path = std::env::var_os("PATH").unwrap();
        let dirs = [alias.clone(), fixture.dir.join("bin")];
        let path = std::env::join_paths(dirs.into_iter().chain(std::env::split_paths(&path)));
        command.env("PATH", path.unwrap());
        assert_eq!(lock(command), stub_text(&alias.join("px"), &real));
        let state = || ["opt", "data"].map(|dir| tree(&fixture.dir.join(dir)));
        let before = state();
        start();
        assert!(state() == before, "the start changed files");

        // Separate copy of `px`, first live and then deleted.
        let other = fixture.dir.join("other/px");
        fs::create_dir(other.parent().unwrap()).unwrap();
        let copied = Command::new("cp").arg(&px).arg(&other).status();
        assert!(copied.unwrap().success());
        for gone in [false, true] {
            let written = lock(fixture.command_as(&other, &["lock", "tool"]));
            assert!(written.contains("/other/px' __locked "), "{written}");
            if gone {
                fs::remove_file(&other).unwrap();
            }
            start();
            assert_eq!(fs::read_to_string(&real).unwrap(), stub_text(&px, &real));
        }
        fixture.assert_clean();
    }
}

/// `px` probes a version manager in a no-network sandbox and locks the
/// underlying binary without modifying the shims.
#[test]
fn a_start_locks_the_program_behind_the_shim_of_a_version_manager() {
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let real = fixture.program("tool", "v1");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        fixture.helper("connect", &listener.local_addr().unwrap().to_string());
        let connect = fixture.dir.join("bin/connect");
        let before = format!("'{}' which > /dev/null 2>&1", connect.display());
        let shim = fixture.shims(&real, &before);
        fixture.add_target("tool", &format!("bin = '{}'\nlock = true", shim.display()));
        let shims = tree(&fixture.dir.join("shims"));
        // Confirm the helper can connect when run unsandboxed.
        let outside = Command::new(&connect).arg("outside").output().unwrap();
        assert!(outside.status.success(), "{outside:?}");
        eventually("the connection from outside", || listener.accept().is_ok());

        let done = fixture.run_target("tool", &["x"]);
        let seen = locked_dollar_zero(namespaces, &real);
        let expected = format!("v1|{}|x|\n", seen.display());
        let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
        assert_eq!(outcome, (Some(3), &*expected, ""), "{done:?}");
        assert_eq!(locked_pair(&real), Some((orig_of(&real), real.clone())));
        assert!(
            tree(&fixture.dir.join("shims")) == shims,
            "the shims changed"
        );
        let asked = fixture.record("asked").unwrap();
        assert_eq!(asked, "which tool\nexec tool x\n");
        let tried = fixture.record("connect").unwrap();
        assert_eq!(tried, "outside: connected\nwhich: refused\n");
        let error = listener.accept().expect_err("the manager got through");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        fixture.assert_clean();
    }
}

/// If a version manager hangs, `px` kills its process group after the timeout,
/// warns on stderr, and still runs the target. A start asks the manager once,
/// with `lock = true` and with `lock = false` alike.
#[test]
fn a_start_goes_on_without_a_manager_that_does_not_answer() {
    // Host mode only, and both at once, because the timeout takes 5s.
    let fixtures = [true, false].map(|lock| {
        let fixture = Fixture::new(false, "");
        let real = fixture.program("tool", "v1");
        let late = fixture.dir.join("record/late");
        let hang = format!("(sleep 6; : > '{}') & exec sleep 60", late.display());
        let shim = fixture.shims(&real, &hang);
        let table = format!("bin = '{}'\nlock = {lock}", shim.display());
        fixture.add_target("tool", &table);
        (lock, fixture, real)
    });
    let start = Instant::now();
    let running = fixtures
        .each_ref()
        .map(|(_, fixture, _)| Running::new(&mut fixture.target("tool", &["x"])));
    for ((lock, fixture, real), running) in fixtures.iter().zip(running) {
        let done = running.finish();
        let took = start.elapsed();
        // A second 5 s budget would exceed this; fresh scripts start slowly on macOS.
        let limit = Duration::from_secs(5)..Duration::from_secs(9);
        assert!(limit.contains(&took), "lock = {lock}, {took:?}: {done:?}");
        let warning = format!(
            "px: warning: `{} which tool` did not answer within 5s and was stopped\n",
            fixture.dir.join("mgr/mgr").display()
        );
        let expected = format!("v1|{}|x|\n", real.display());
        let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
        let wanted = (Some(3), &*expected, &*warning);
        assert_eq!(outcome, wanted, "lock = {lock}: {done:?}");
        assert_eq!(locked_pair(real), None, "lock = {lock}");
        let asked = fixture.record("asked").unwrap();
        assert_eq!(asked, "which tool\nexec tool x\n", "lock = {lock}");
    }
    thread::sleep(Duration::from_secs(8).saturating_sub(start.elapsed()));
    for (lock, fixture, _) in &fixtures {
        let late = fixture.record("late");
        assert_eq!(late, None, "lock = {lock}: the manager's child lived on");
        fixture.assert_clean();
    }
}

/// If the stub at `real` was deleted (e.g. on package removal) while `.px-orig`
/// remains, starting fails with a `px unlock` recovery hint and modifies nothing.
#[test]
fn a_start_leaves_a_lock_whose_stub_is_gone_as_it_is() {
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let real = fixture.program("tool", "v1");
        let program = fs::read(&real).unwrap();
        fixture.add_target("tool", &format!("bin = '{}'\nlock = true", real.display()));
        let done = fixture.run_target("tool", &[]);
        assert_eq!(done.status.code(), Some(3), "{done:?}");
        let orig = orig_of(&real);
        fs::remove_file(&real).unwrap();

        let state = || ["opt", "data"].map(|dir| tree(&fixture.dir.join(dir)));
        let before = state();
        let done = fixture.run_target("tool", &[]);
        assert_eq!(done.status.code(), Some(127), "{done:?}");
        assert_eq!(done.stdout, "", "{done:?}");
        let failed = format!("px: cannot execute {}: ", real.display());
        let advice = format!(
            "; its program is at {}, `px unlock tool` puts it back\n",
            orig.display()
        );
        let lines = done.stderr.lines().count();
        let said = done.stderr.starts_with(&failed) && done.stderr.ends_with(&advice);
        assert!(lines == 1 && said, "{done:?}");
        assert!(state() == before, "the start changed files");

        let unlocked = fixture.run(&["unlock", "tool"]);
        assert!(unlocked.status.success(), "{unlocked:?}");
        let restored = format!("px: put {} back from {}\n", real.display(), orig.display());
        assert_eq!(unlocked.stderr, restored);
        assert_eq!(fs::read(&real).unwrap(), program);
        assert!(fs::symlink_metadata(&orig).is_err());
        // After `px unlock`, the next start locks the restored binary again.
        let done = fixture.run_target("tool", &[]);
        let seen = locked_dollar_zero(namespaces, &real);
        assert_eq!(done.stdout, format!("v1|{}|\n", seen.display()), "{done:?}");
        assert_eq!(locked_pair(&real), Some((orig, real.clone())));
        fixture.assert_clean();
    }
}

/// When a bare `bin` resolves to a fallback entry in `PATH` after the primary
/// stub disappears, locking the fallback cleans up the orphaned `.px-orig`.
#[test]
fn a_start_that_locks_another_copy_removes_what_the_first_left() {
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let first = fixture.program("first/tool", "first");
        let second = fixture.program("second/tool", "second");
        fixture.add_target("tool", "bin = 'tool'\nlock = true");
        let rest = std::env::var_os("PATH").unwrap();
        let dirs = ["bin", "opt/first", "opt/second"].map(|dir| fixture.dir.join(dir));
        let path = std::env::join_paths(dirs.into_iter().chain(std::env::split_paths(&rest)));
        let path = path.unwrap();
        let run = || {
            let mut command = fixture.target("tool", &[]);
            Running::new(command.env("PATH", &path)).finish()
        };
        let done = run();
        let seen = locked_dollar_zero(namespaces, &fixture.dir.join("opt/first/tool"));
        assert_eq!(
            done.stdout,
            format!("first|{}|\n", seen.display()),
            "{done:?}"
        );
        assert!(locked_pair(&first).is_some());
        fs::remove_file(&first).unwrap();

        let done = run();
        let seen = locked_dollar_zero(namespaces, &fixture.dir.join("opt/second/tool"));
        let expected = format!("second|{}|\n", seen.display());
        let removed = format!(
            "px: removed {}: {} is gone\n",
            orig_of(&first).display(),
            first.display()
        );
        let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
        assert_eq!(outcome, (Some(3), &*expected, &*removed), "{done:?}");
        assert_eq!(
            locked_pair(&second),
            Some((orig_of(&second), second.clone()))
        );
        let left = fs::read_dir(fixture.dir.join("opt/first")).unwrap();
        assert_eq!(left.count(), 0);
        fixture.assert_clean();
    }
}

/// Like the test above, when the first copy's leftover `.px-orig` cannot be
/// removed: startup warns and continues.
#[test]
fn a_start_warns_about_what_it_cannot_clean_up() {
    // SAFETY: plain system call.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("SKIPPED: permissions do not apply to root");
        return;
    }
    /// Restores directory write permission on drop.
    struct Writable<'a>(&'a Path);
    impl Drop for Writable<'_> {
        fn drop(&mut self) {
            let _ = fs::set_permissions(self.0, fs::Permissions::from_mode(0o755));
        }
    }
    for namespaces in [true, false] {
        let fixture = Fixture::new(namespaces, "");
        let first = fixture.program("first/tool", "first");
        let second = fixture.program("second/tool", "second");
        fixture.add_target("tool", "bin = 'tool'\nlock = true");
        let rest = std::env::var_os("PATH").unwrap();
        let dirs = ["bin", "opt/first", "opt/second"].map(|dir| fixture.dir.join(dir));
        let path = std::env::join_paths(dirs.into_iter().chain(std::env::split_paths(&rest)));
        let path = path.unwrap();
        let run = || {
            let mut command = fixture.target("tool", &[]);
            Running::new(command.env("PATH", &path)).finish()
        };
        let done = run();
        assert_eq!(done.status.code(), Some(3), "{done:?}");
        assert!(locked_pair(&first).is_some());
        fs::remove_file(&first).unwrap();
        let dir = first.parent().unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).unwrap();
        let writable = Writable(dir);

        let done = run();
        drop(writable);
        let seen = locked_dollar_zero(namespaces, &fixture.dir.join("opt/second/tool"));
        assert_eq!(
            done.stdout,
            format!("second|{}|\n", seen.display()),
            "{done:?}"
        );
        assert_eq!(done.status.code(), Some(3), "{done:?}");
        let warning = format!(
            "px: warning: cannot unlock {}: cannot remove {}",
            first.display(),
            orig_of(&first).display()
        );
        let said = done.stderr.starts_with(&warning) && done.stderr.contains("Permission denied");
        assert!(said && done.stderr.lines().count() == 1, "{done:?}");
        assert!(locked_pair(&second).is_some());
        assert!(fs::symlink_metadata(orig_of(&first)).is_ok());
        fixture.assert_clean();
    }
}

/// A Homebrew upgrade re-points `bin` and removes the old version's directory
/// (or leaves a file there): the next start locks the new version and quietly
/// drops the old path from `locks.json`; the start after changes nothing.
#[test]
fn a_start_after_an_upgrade_forgets_the_version_whose_directory_is_gone() {
    for namespaces in [true, false] {
        for file_in_place in [false, true] {
            let fixture = Fixture::new(namespaces, "");
            let old = fixture.program("Cellar/tool/1.0.0/bin/tool", "1.0.0");
            let link = fixture.dir.join("opt/bin/tool");
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink("../Cellar/tool/1.0.0/bin/tool", &link).unwrap();
            fixture.add_target("tool", &format!("bin = '{}'\nlock = true", link.display()));
            let done = fixture.run_target("tool", &[]);
            assert_eq!(done.status.code(), Some(3), "{done:?}");
            assert!(locked_pair(&old).is_some());

            let new = fixture.program("Cellar/tool/1.1.0/bin/tool", "1.1.0");
            fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink("../Cellar/tool/1.1.0/bin/tool", &link).unwrap();
            let version = fixture.dir.join("opt/Cellar/tool/1.0.0");
            fs::remove_dir_all(&version).unwrap();
            if file_in_place {
                fs::write(&version, "").unwrap();
            }

            let seen = locked_dollar_zero(namespaces, &link);
            let expected = format!("1.1.0|{}|x|\n", seen.display());
            let done = fixture.run_target("tool", &["x"]);
            let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
            assert_eq!(outcome, (Some(3), &*expected, ""), "{done:?}");
            assert_eq!(locked_pair(&new), Some((orig_of(&new), new.clone())));
            let record = fixture.dir.join("data/px/locks/locks.json");
            let record: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(record).unwrap()).unwrap();
            let files = serde_json::json!({ new.to_str().unwrap(): "tool" });
            assert_eq!(record["files"], files);

            let state = || ["opt", "data"].map(|dir| tree(&fixture.dir.join(dir)));
            let before = state();
            let done = fixture.run_target("tool", &["x"]);
            let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
            assert_eq!(outcome, (Some(3), &*expected, ""), "{done:?}");
            assert!(state() == before, "the third start changed files");
            fixture.assert_clean();
        }
    }
}

/// Two targets sharing one file: unlocking both logs it once, and either name
/// restores the program if the stub is deleted (even the name `locks.json`
/// no longer maps the file to).
#[test]
fn two_targets_of_one_file_are_unlocked_by_either_name() {
    let fixture = Fixture::new(false, "");
    let real = fixture.program("tool", "v1");
    let program = fs::read(&real).unwrap();
    for name in ["one", "two"] {
        fixture.add_target(name, &format!("bin = '{}'", real.display()));
    }
    let px = |args: &[&str]| {
        let done = fixture.run(args);
        assert!(done.status.success(), "{done:?}");
        done.stderr
    };
    px(&["lock", "one", "two"]);
    assert_eq!(
        px(&["unlock", "one", "two"]),
        format!("px: unlocked {}\n", real.display())
    );
    assert_eq!(fs::read(&real).unwrap(), program);

    px(&["lock", "one", "two"]);
    fs::remove_file(&real).unwrap();
    let orig = orig_of(&real);
    assert_eq!(
        px(&["unlock", "one"]),
        format!("px: put {} back from {}\n", real.display(), orig.display())
    );
    assert_eq!(fs::read(&real).unwrap(), program);
    assert!(fs::symlink_metadata(&orig).is_err());
    fixture.assert_clean();
}

// --------------------------------------------------------- px's own mtime

/// A start through the shadow link or with `PX_TARGET` moves px's mtime to
/// the time of the target's program, and mihomo already finds it there: the
/// program itself with `lock = false`; with `lock = true` `.px-orig.<name>`
/// once the start has locked it, with the ctime the lock has given it. With
/// px there or later, a start writes nothing.
#[test]
fn a_start_moves_px_to_the_time_of_its_program() {
    for lock in [false, true] {
        for via in ["the shadow link", "PX_TARGET"] {
            let fixture = Fixture::new(false, "").with_own_px();
            let px = &fixture.px;
            let real = fixture.program("tool", "v1");
            let table = format!("bin = '{}'\nlock = {lock}", real.display());
            fixture.add_target("tool", &table);
            let link = fixture.dir.join("data/px/bin/tool");
            if via == "the shadow link" {
                let synced = fixture.run(&["sync"]);
                assert!(synced.status.success(), "{synced:?}");
                set_mtime(px, OLD);
            }
            let seen = match lock {
                true => locked_dollar_zero(false, &real),
                false => real.clone(),
            };
            let expected = format!("v1|{}|x|\n", seen.display());
            let start = || {
                let mut command = match via {
                    "PX_TARGET" => fixture.command(&["x"]),
                    _ => fixture.command_as(&link, &["x"]),
                };
                if via == "PX_TARGET" {
                    command.env("PX_TARGET", "tool");
                }
                let done = Running::new(&mut command).finish();
                let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
                let wanted = (Some(3), &*expected, "");
                assert_eq!(outcome, wanted, "{via}, lock = {lock}: {done:?}");
            };

            let installed = stamp(&real);
            if lock {
                // The lock moves the ctime of the program past this one.
                thread::sleep(TICK);
            }
            start();
            let program = match lock {
                true => orig_of(&real),
                false => real.clone(),
            };
            let time = stamp(&program);
            if lock {
                assert!(installed < time, "{via}: {installed:?} {time:?}");
            }
            assert_eq!(modified(px), time, "{via}, lock = {lock}");
            let at_mihomo = fixture.record("px-mtime");
            assert_eq!(at_mihomo, Some(format!("{time:?}")), "{via}, lock = {lock}");
            assert_left_alone(px, time, start);
            fixture.assert_clean();
        }
    }
}

/// Behind the shim of a version manager a start moves px's mtime to the
/// program the manager names: the program itself, or once it is locked, by
/// the start or by hand with `lock = false`, its `.px-orig.<name>`; never to
/// the shim or the stub. The start asks the manager once, and with
/// `lock = false` it makes no data directory.
#[test]
fn a_start_follows_the_program_behind_a_shim() {
    for (lock, by_hand) in [(false, false), (true, false), (false, true)] {
        let case = format!("lock = {lock}, locked by hand: {by_hand}");
        let fixture = Fixture::new(false, "").with_own_px();
        let px = &fixture.px;
        let real = fixture.program("tool", "v1");
        let shim = fixture.shims(&real, ":");
        let table = format!("bin = '{}'\nlock = {lock}", shim.display());
        fixture.add_target("tool", &table);
        // Newer than the program, so that px would show it had it followed the shim.
        set_mtime(&shim, days_ahead(2, 222_222_222));
        let program = days_ahead(1, 111_111_111);
        set_mtime(&real, program);
        if by_hand {
            let done = fixture.run(&["lock", "tool"]);
            assert!(done.status.success(), "{done:?}");
            set_mtime(px, OLD);
            fs::remove_file(fixture.dir.join("record/asked")).unwrap();
        }
        let locked = lock || by_hand;
        let seen = match locked {
            true => locked_dollar_zero(false, &real),
            false => real.clone(),
        };
        let expected = format!("v1|{}|x|\n", seen.display());
        let start = || {
            let done = fixture.run_target("tool", &["x"]);
            let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
            assert_eq!(outcome, (Some(3), &*expected, ""), "{case}: {done:?}");
        };

        start();
        assert_eq!(modified(px), program, "{case}");
        assert_eq!(locked_pair(&real).is_some(), locked, "{case}");
        let asked = fixture.record("asked").unwrap();
        assert_eq!(asked, "which tool\nexec tool x\n", "{case}");
        if locked {
            // The stub newer than its program.
            set_mtime(&real, days_ahead(3, 333_333_333));
            set_mtime(px, OLD);
            start();
            assert_eq!(modified(px), program, "{case}");
        } else {
            for dir in ["data", "home"] {
                assert!(!fixture.dir.join(dir).exists(), "{dir}");
            }
        }
        fixture.assert_clean();
    }
}

/// `px -- <command>` runs what it is given and nothing more: it asks no
/// version manager and locks nothing, even for the shim of a target with
/// `lock = true`, and leaves px's times as they were.
#[test]
fn a_wrapped_command_asks_no_manager_and_leaves_px_alone() {
    let fixture = Fixture::new(false, "").with_own_px();
    let real = fixture.program("tool", "v1");
    let shim = fixture.shims(&real, ":");
    fixture.add_target("tool", &format!("bin = '{}'\nlock = true", shim.display()));
    set_mtime(&real, days_ahead(1, 111_111_111));
    // A write after this shows in the ctime.
    thread::sleep(TICK);
    let before = times(&fixture.px);
    let done = fixture.run(&["--", shim.to_str().unwrap(), "x"]);
    let expected = format!("v1|{}|x|\n", real.display());
    let outcome = (done.status.code(), &*done.stdout, &*done.stderr);
    assert_eq!(outcome, (Some(3), &*expected, ""), "{done:?}");
    assert_eq!(fixture.record("asked").unwrap(), "exec tool x\n");
    assert_eq!(locked_pair(&real), None);
    assert_eq!(times(&fixture.px), before);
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
        "connect" => connect(),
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
    // The px of `Fixture::with_own_px` as mihomo starts.
    let own_px = record.with_file_name("bin").join("px").metadata().ok();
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
    if let Some(px) = own_px {
        write("px-mtime", &format!("{:?}", (px.mtime(), px.mtime_nsec())));
    }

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
    // Wait for both files: px stops mihomo once this target exits, and the test reads both.
    let written = |name| record.join(name).exists();
    eventually("the controllers", || {
        written("controllers") && written("refused")
    });
    let opened = fs::read_to_string(record.join("controllers")).unwrap();
    let given = std::env::var("PX_TEST_ARGS").unwrap();
    for address in given.lines().chain(opened.lines()) {
        if TcpStream::connect(address).is_ok() {
            println!("reached {address}");
            std::process::exit(1);
        }
    }
}

/// Record whether connecting to `PX_TEST_BEHAVIOUR` succeeded under label `PX_TEST_ARGS`.
fn connect() {
    let record = PathBuf::from(std::env::var("PX_TEST_RECORD").unwrap());
    let reached = TcpStream::connect(std::env::var("PX_TEST_BEHAVIOUR").unwrap()).is_ok();
    let caller = std::env::var("PX_TEST_ARGS").unwrap();
    let outcome = if reached { "connected" } else { "refused" };
    let mut notes = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(record.join("connect"))
        .unwrap();
    writeln!(notes, "{caller}: {outcome}").unwrap();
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
