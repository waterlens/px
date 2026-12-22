//! Integration tests for `px sync`, `px init`, `px lock`, `px unlock`,
//! `px doctor`, and lock stubs against the real `px` binary (without mihomo
//! or full sandbox startup).
//!
//! Lock stubs run the underlying binary only when the kernel reports active
//! confinement (`in_kernel_sandbox()`), which environment variables cannot
//! spoof. When this test binary itself runs inside an outer sandbox, direct
//! stub invocations pass through; otherwise they exit with 126. `assert_gated`
//! checks whichever applies, and `Setup::confined` installs a permissive kernel
//! filter so the allowed path is tested everywhere.
//!
//! Each test uses an isolated `HOME`, `XDG_DATA_HOME`, and `PX_CONFIG`, and
//! locks only files inside its own temp directory.

mod common;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use common::stamps::{
    DAY, OLD, TICK, assert_left_alone, copy_px, days_ahead, modified, set_mtime, stamp, times,
};
use common::write_program;
use px::sandbox::in_kernel_sandbox;

const PX: &str = env!("CARGO_BIN_EXE_px");
/// Selects `helper` behavior: `argv` prints `argv` and executable path;
/// `connect` probes `PX_GUARD_TCP` and `PX_GUARD_UNIX`; `inherited` writes to
/// any inherited socket descriptor. The last two write results to `PX_GUARD_REPORT`.
const ROLE: &str = "PX_GUARD_ROLE";
/// libtest arguments that run the ignored `helper` test.
const HELPER: [&str; 4] = ["--exact", "helper", "--ignored", "--nocapture"];
/// Sentinel separating libtest's header from `helper`'s payload.
const MARK: &[u8] = b"<argv>\0";
/// Per-child timeout so an infinite exec loop cannot hang the suite.
const DEADLINE: Duration = Duration::from_secs(10);
/// Hostile arguments that a stub must forward verbatim.
const ARGS: [&str; 9] = [
    "a b", "it's", "\"q\"", "--", "", "$HOME", "*", "__locked", "-h",
];
/// Prints `$0` and arguments NUL-separated, followed by `beside.txt` from `$0`'s directory.
const SCRIPT: &str = "#!/bin/sh\nprintf '%s\\0' \"$0\" \"$@\"\ncat \"${0%/*}/beside.txt\"\n";
const BESIDE: &str = "found beside\n";

/// Per-test workspace with isolated `home/`, `data/` (shadow dir `data/px/bin`),
/// `config.toml`, and `tools/px`: a symlink to `PX`, or after
/// [`Setup::with_own_px`] a copy of it that only this test runs.
struct Setup {
    root: PathBuf,
    /// What [`Setup::px`] runs: `PX`, or the test's own copy at `tools/px`.
    px: PathBuf,
}

impl Setup {
    fn new(test: &str) -> Self {
        // Guard against fork bombs if a broken stub drops `HELPER` and
        // re-invokes the full test binary recursively.
        assert!(
            std::env::var_os(ROLE).is_none(),
            "a copy of this test binary was run without its arguments"
        );
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("guard-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Canonicalize because px stores canonical paths and `/tmp` is a symlink on macOS.
        let setup = Self {
            root: dir.canonicalize().unwrap(),
            px: PX.into(),
        };
        for name in ["home", "data", "tools"] {
            fs::create_dir(setup.at(name)).unwrap();
        }
        symlink(PX, setup.px_link()).unwrap();
        setup.config("");
        setup
    }

    /// Make `tools/px` a copy of px that only this test runs, with the mtime
    /// `OLD`, so that the test may watch px's own file times.
    fn with_own_px(mut self) -> Self {
        fs::remove_file(self.px_link()).unwrap();
        copy_px(&self.px_link());
        self.px = self.px_link();
        self
    }

    fn at(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn shadow(&self) -> PathBuf {
        self.at("data/px/bin")
    }

    /// `tools/px`, the px in `PATH` that shadow links and stubs name: a symlink
    /// to `PX`, or the test's own copy.
    fn px_link(&self) -> PathBuf {
        self.at("tools/px")
    }

    fn config(&self, text: &str) {
        let path = self.at("config.toml");
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// `PATH` with the shadow directory first (matching `px init`), then `tools/` and system dirs.
    fn path(&self) -> OsString {
        let dirs = [
            self.shadow(),
            self.at("tools"),
            "/usr/bin".into(),
            "/bin".into(),
        ];
        std::env::join_paths(dirs).unwrap()
    }

    /// Build a `Command` with a cleared environment and isolated `HOME`
    /// (`env_clear` alone lets px fall back to `getpwuid` and find the real home).
    fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", self.path())
            .env("HOME", self.at("home"))
            .env("XDG_DATA_HOME", self.at("data"))
            .env("PX_CONFIG", self.at("config.toml"))
            .current_dir(&self.root);
        command
    }

    fn px(&self, args: &[&str]) -> Command {
        let mut command = self.command(&self.px);
        command.args(args);
        command
    }

    /// What `px sync` says when it makes the link of target `name`.
    fn created(&self, name: &str) -> String {
        format!(
            "px: created {} -> {}\n",
            self.shadow().join(name).display(),
            self.px_link().display()
        )
    }

    /// Run `px <args>`, assert exit 0 and empty stdout, and return stderr.
    fn px_ok(&self, args: &[&str]) -> String {
        quiet(&run(&mut self.px(args)), 0)
    }

    /// Run `program` under an allow-all seccomp filter so `in_kernel_sandbox()`
    /// returns true even when the outer test runner is unsandboxed.
    #[cfg(target_os = "linux")]
    fn confined(&self, program: &Path) -> Command {
        let mut command = self.command(program);
        seccomp(&mut command, &ALLOW_ALL);
        command
    }

    /// `px <args>` where the kernel refuses px a new mtime, as it does when px
    /// belongs to root or sits on a read-only file system.
    #[cfg(target_os = "linux")]
    fn px_without_utimensat(&self, args: &[&str]) -> Option<Command> {
        let mut command = self.px(args);
        seccomp(&mut command, &NO_UTIMENSAT);
        Some(command)
    }

    /// The same with a Seatbelt profile that keeps px from writing to its own
    /// file; `None` inside a sandbox, which macOS does not nest.
    #[cfg(target_os = "macos")]
    fn px_without_utimensat(&self, args: &[&str]) -> Option<Command> {
        if in_kernel_sandbox() {
            return None;
        }
        let px = self.px.to_str().unwrap();
        let profile = format!("(version 1)(allow default)(deny file-write* (literal {px:?}))");
        let mut command = self.command("/usr/bin/sandbox-exec");
        command.args(["-p", &profile]).arg(&self.px).args(args);
        Some(command)
    }

    /// Run `program` under an allow-all Seatbelt profile so `in_kernel_sandbox()`
    /// returns true even when the outer test runner is unsandboxed.
    #[cfg(target_os = "macos")]
    fn confined(&self, program: &Path) -> Command {
        // macOS forbids nested Seatbelt profiles; run directly if already sandboxed.
        if in_kernel_sandbox() {
            return self.command(program);
        }
        let mut command = self.command("/usr/bin/sandbox-exec");
        command
            .args(["-p", "(version 1)(allow default)"])
            .arg(program);
        command
    }

    /// Write an executable script via a child process to avoid `ETXTBSY`.
    fn script(&self, name: &str, content: &str, mode: u32) -> PathBuf {
        let path = self.at(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        write_program(&path, content, mode);
        path
    }

    /// Copy this test binary as an executable fixture (copying system binaries
    /// on macOS can fail code-signing checks).
    fn binary(&self, name: &str, mode: u32) -> PathBuf {
        let path = self.at(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let status = Command::new("cp")
            .arg(std::env::current_exe().unwrap())
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    /// Symlink named after a target to the px that [`Setup::px`] runs (`PX`, or
    /// the test's own copy), testing symlink invocation mode.
    fn target_link(&self, name: &str) -> PathBuf {
        let link = self.at("links").join(name);
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(&self.px, &link).unwrap();
        link
    }

    /// Read `locks.json`, returning `{ "files": {} }` if absent.
    fn record(&self) -> serde_json::Value {
        match fs::read(self.at("data/px/locks/locks.json")) {
            Ok(json) => serde_json::from_slice(&json).unwrap(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                serde_json::json!({ "files": {} })
            }
            Err(error) => panic!("{error}"),
        }
    }

    /// Add `real` of `target` to `locks.json`, as an older px may have left it.
    fn remember(&self, real: &Path, target: &str) {
        let mut record = self.record();
        record["version"] = 1.into();
        record["files"][real.to_str().unwrap()] = target.into();
        fs::write(self.at("data/px/locks/locks.json"), record.to_string()).unwrap();
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// One instruction of a seccomp filter; `jt` and `jf` are the jumps of `BPF_JMP`.
#[cfg(target_os = "linux")]
const fn bpf(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    }
}

/// Allows every system call.
#[cfg(target_os = "linux")]
const ALLOW_ALL: [libc::sock_filter; 1] = [bpf(
    libc::BPF_RET | libc::BPF_K,
    libc::SECCOMP_RET_ALLOW,
    0,
    0,
)];

/// Fails `utimensat`, which px sets its own mtime with, with `EPERM`, and
/// allows every other system call.
#[cfg(target_os = "linux")]
const NO_UTIMENSAT: [libc::sock_filter; 4] = [
    bpf(
        libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
        std::mem::offset_of!(libc::seccomp_data, nr) as u32,
        0,
        0,
    ),
    bpf(
        libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
        libc::SYS_utimensat as u32,
        0,
        1,
    ),
    bpf(
        libc::BPF_RET | libc::BPF_K,
        libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        0,
        0,
    ),
    bpf(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW, 0, 0),
];

/// Have the process `command` starts run under the seccomp `filter`.
#[cfg(target_os = "linux")]
fn seccomp(command: &mut Command, filter: &'static [libc::sock_filter]) {
    // SAFETY: runs only async-signal-safe `prctl` calls on static BPF data.
    unsafe {
        command.pre_exec(move || {
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_ptr().cast_mut(),
            };
            let installed = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
                && libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &raw const program,
                ) == 0;
            match installed {
                true => Ok(()),
                false => Err(std::io::Error::last_os_error()),
            }
        });
    }
}

/// `[targets.<name>]` with this `bin` and `extra` lines.
fn target(name: &str, bin: &Path, extra: &str) -> String {
    let bin = bin.to_str().unwrap();
    format!("[targets.{}]\nbin = {}\n{extra}\n", toml(name), toml(bin))
}

fn toml(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', r"\\").replace('"', "\\\""))
}

struct Running {
    child: Reaped,
    stdout: JoinHandle<Vec<u8>>,
    stderr: JoinHandle<Vec<u8>>,
    writer: Option<JoinHandle<()>>,
    what: String,
}

fn start(command: &mut Command, input: &[u8]) -> Running {
    let stdin = match input.is_empty() {
        true => Stdio::null(),
        false => Stdio::piped(),
    };
    let what = format!("{command:?}");
    let mut child = command
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("cannot run {what}: {error}"));
    let writer = child.stdin.take().map(|mut stdin| {
        let input = input.to_vec();
        // Dropping `stdin` on thread exit sends EOF to the child.
        thread::spawn(move || {
            let _ = stdin.write_all(&input);
        })
    });
    Running {
        stdout: reader(child.stdout.take().unwrap()),
        stderr: reader(child.stderr.take().unwrap()),
        child: Reaped(child),
        writer,
        what,
    }
}

/// Kills the child if a test fails before `finish`, so no px goes on writing
/// in a tree that `Setup` is removing.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn reader(mut pipe: impl Read + Send + 'static) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut all = Vec::new();
        let _ = pipe.read_to_end(&mut all);
        all
    })
}

impl Running {
    /// Wait for exit, killing and panicking if `DEADLINE` expires.
    fn finish(mut self) -> Output {
        let deadline = Instant::now() + DEADLINE;
        let status = loop {
            if let Some(status) = self.child.0.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                panic!("{} did not finish within {DEADLINE:?}", self.what);
            }
            thread::sleep(Duration::from_millis(5));
        };
        if let Some(writer) = self.writer {
            writer.join().unwrap();
        }
        Output {
            status,
            stdout: self.stdout.join().unwrap(),
            stderr: self.stderr.join().unwrap(),
        }
    }
}

/// Wait for all children before returning so a failed assertion cannot leave
/// background processes mutating the temp directory.
fn finish_all(running: Vec<Running>) -> Vec<Output> {
    running.into_iter().map(Running::finish).collect()
}

fn run(command: &mut Command) -> Output {
    start(command, b"").finish()
}

/// Assert exit `code` and empty stdout; return stderr.
#[track_caller]
fn quiet(output: &Output, code: i32) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(code), "{stderr}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "",
        "stderr: {stderr}"
    );
    stderr
}

/// Assert exit 0, empty stderr, and exact `expected` stdout.
#[track_caller]
fn assert_prints(output: &Output, expected: &[u8]) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(expected),
        "stderr: {stderr}"
    );
    assert_eq!(output.stdout, expected);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stderr, "");
}

/// Assert that running `locked` exited with 126 and the sandbox refusal message
/// without starting the underlying binary.
#[track_caller]
fn assert_refused(output: &Output, locked: &Path) {
    let expected = format!(
        "px: refusing to run {} outside a px sandbox; run it through px, or use `px unlock` \
         to put the original file back\n",
        locked.display()
    );
    assert_eq!(quiet(output, 126), expected);
}

/// Check a direct stub invocation: expects `ran` if this test process is
/// already kernel-sandboxed, or exit 126 refusal otherwise.
#[track_caller]
fn assert_gated(output: &Output, locked: &Path, ran: impl FnOnce(&Output)) {
    match in_kernel_sandbox() {
        true => ran(output),
        false => assert_refused(output, locked),
    }
}

/// Expected stdout of `SCRIPT` when `$0` is `zero`.
fn script_output(zero: &Path, args: &[&str]) -> Vec<u8> {
    let mut expected = Vec::new();
    for arg in [zero.as_os_str()]
        .into_iter()
        .chain(args.iter().map(OsStr::new))
    {
        expected.extend(arg.as_bytes());
        expected.push(0);
    }
    expected.extend(BESIDE.as_bytes());
    expected
}

/// Parse `argv` and resolved executable path printed by `helper`.
#[track_caller]
fn helper_output(output: &Output) -> Vec<OsString> {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stderr, "");
    let stdout = &output.stdout;
    let Some(at) = stdout.windows(MARK.len()).position(|part| part == MARK) else {
        panic!("helper printed {:?}", String::from_utf8_lossy(stdout));
    };
    let printed = &stdout[at + MARK.len()..];
    let printed = printed.strip_suffix(b"\0").unwrap();
    printed
        .split(|byte| *byte == 0)
        .map(|arg| OsString::from_vec(arg.to_vec()))
        .collect()
}

/// Expected `helper_output` when `program` runs with `argv[0] == argv0`.
fn helper_expected(argv0: &Path, program: &Path) -> Vec<OsString> {
    let mut expected = vec![argv0.as_os_str().to_owned()];
    expected.extend(HELPER.map(OsString::from));
    expected.push(program.as_os_str().to_owned());
    expected
}

/// Entry point for copied binary fixtures and fake version-manager probes
/// (dispatched via `PX_GUARD_ROLE`).
#[test]
#[ignore = "run by the other tests"]
fn helper() {
    match std::env::var(ROLE).as_deref() {
        Ok("argv") => print_argv(),
        Ok("connect") => connect(),
        Ok("inherited") => write_inherited(),
        _ => {}
    }
}

/// Print `MARK` followed by NUL-separated `argv` and `current_exe()`.
fn print_argv() {
    let mut printed = MARK.to_vec();
    let path = std::env::current_exe().unwrap().into_os_string();
    for arg in std::env::args_os().chain([path]) {
        printed.extend(arg.as_bytes());
        printed.push(0);
    }
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&printed).unwrap();
    stdout.flush().unwrap();
    // Exit immediately before libtest prints its summary footer.
    std::process::exit(0);
}

/// Probe `PX_GUARD_TCP` and `PX_GUARD_UNIX`, writing each result to `PX_GUARD_REPORT`.
fn connect() {
    let var = |name| std::env::var(name).unwrap();
    let outcome = |result: io::Result<()>| match result {
        Ok(()) => "connected".to_string(),
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => "not permitted".into(),
        Err(error) => error.to_string(),
    };
    let tcp = outcome(TcpStream::connect(var("PX_GUARD_TCP")).map(drop));
    let unix = outcome(UnixStream::connect(var("PX_GUARD_UNIX")).map(drop));
    fs::write(
        var("PX_GUARD_REPORT"),
        format!("tcp: {tcp}\nunix: {unix}\n"),
    )
    .unwrap();
}

/// Try writing to any inherited socket fd in `3..1024` and write the count to `PX_GUARD_REPORT`.
fn write_inherited() {
    let line = b"from the probe\n";
    let mut written = 0;
    for fd in 3..1024 {
        // SAFETY: `stat` and `line` are valid buffers; unopen fds fail harmlessly with `EBADF`.
        let took = unsafe {
            let mut stat: libc::stat = std::mem::zeroed();
            libc::fstat(fd, &mut stat) == 0
                && stat.st_mode & libc::S_IFMT == libc::S_IFSOCK
                && libc::write(fd, line.as_ptr().cast(), line.len()) > 0
        };
        written += usize::from(took);
    }
    let report = std::env::var("PX_GUARD_REPORT").unwrap();
    fs::write(report, format!("written: {written}\n")).unwrap();
}

fn orig_of(real: &Path) -> PathBuf {
    let name = real.file_name().unwrap().to_str().unwrap();
    real.with_file_name(format!(".px-orig.{name}"))
}

fn sh_quote(path: &Path) -> String {
    format!("'{}'", path.to_str().unwrap().replace('\'', r"'\''"))
}

/// Expected stub script for `real` invoking `px`.
fn stub(px: &Path, real: &Path) -> String {
    format!(
        "#!/bin/sh\n# px-lock-v1\nexec {} __locked {} {} \"$@\"\n",
        sh_quote(px),
        sh_quote(real),
        sh_quote(&orig_of(real))
    )
}

fn ino(path: &Path) -> u64 {
    fs::symlink_metadata(path).unwrap().ino()
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[derive(Debug, PartialEq, Eq)]
enum Node {
    File {
        ino: u64,
        mode: u32,
        content: Vec<u8>,
    },
    Link(PathBuf),
    Dir(u32),
}

/// Snapshot directory tree (inodes, modes, contents, symlinks) under `dir`.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Node> {
    let mut found = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(next) = todo.pop() {
        for entry in fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            let node = if meta.is_symlink() {
                Node::Link(fs::read_link(&path).unwrap())
            } else if meta.is_dir() {
                todo.push(path.clone());
                Node::Dir(meta.mode() & 0o7777)
            } else {
                Node::File {
                    ino: meta.ino(),
                    mode: meta.mode() & 0o7777,
                    content: fs::read(&path).unwrap(),
                }
            };
            found.insert(path.strip_prefix(dir).unwrap().to_path_buf(), node);
        }
    }
    found
}

// ------------------------------------------------------------------ sync

#[test]
fn sync_links_each_shadowed_target_to_px() {
    let setup = Setup::new("sync-links");
    let bin = Path::new("/nonexistent/x");
    setup.config(&format!(
        "{}{}{}",
        target("alpha", bin, ""),
        target("hidden", bin, "shadow = false"),
        target("it's a tool", bin, "shadow = true")
    ));
    let (shadow, px) = (setup.shadow(), setup.px_link());
    let stderr = setup.px_ok(&["sync"]);
    let created = |name: &str| {
        let link = shadow.join(name);
        format!("px: created {} -> {}\n", link.display(), px.display())
    };
    assert_eq!(stderr, created("alpha") + &created("it's a tool"));
    assert_eq!(names(&shadow), ["alpha", "it's a tool"]);
    let px_itself = Path::new(PX).canonicalize().unwrap();
    for name in ["alpha", "it's a tool"] {
        let link = shadow.join(name);
        assert_eq!(fs::read_link(&link).unwrap(), px);
        assert_eq!(link.canonicalize().unwrap(), px_itself);
    }

    let again = setup.px_ok(&["sync"]);
    assert_eq!(again, format!("px: {} is up to date\n", shadow.display()));
}

#[test]
fn sync_removes_the_links_a_changed_config_no_longer_asks_for() {
    let setup = Setup::new("sync-stale");
    let bin = Path::new("/nonexistent/x");
    let shadow = setup.shadow();
    setup.config(&format!(
        "{}{}{}",
        target("a", bin, ""),
        target("b", bin, ""),
        target("c", bin, "")
    ));
    setup.px_ok(&["sync"]);
    // Foreign entries in `px/bin`: stale symlinks are removed, while regular files and directories stay.
    symlink("/nonexistent/px", shadow.join("old")).unwrap();
    fs::write(shadow.join("notes"), "mine").unwrap();
    fs::create_dir(shadow.join("sub")).unwrap();

    setup.config(&format!(
        "{}{}",
        target("a", bin, "shadow = false"),
        target("c", bin, "")
    ));
    let stderr = setup.px_ok(&["sync"]);
    let removed = |name: &str| format!("px: removed {}\n", shadow.join(name).display());
    assert_eq!(stderr, removed("a") + &removed("b") + &removed("old"));
    assert_eq!(names(&shadow), ["c", "notes", "sub"]);
    assert_eq!(fs::read_to_string(shadow.join("notes")).unwrap(), "mine");
    assert!(shadow.join("sub").is_dir());
}

#[test]
fn sync_points_a_stale_link_at_this_px() {
    let setup = Setup::new("sync-stale-link");
    setup.config(&target("tool", Path::new("/nonexistent/x"), ""));
    fs::create_dir_all(setup.shadow()).unwrap();
    let link = setup.shadow().join("tool");
    symlink("/nonexistent/old/px", &link).unwrap();
    let stderr = setup.px_ok(&["sync"]);
    assert_eq!(
        stderr,
        format!(
            "px: changed {} -> {} (was /nonexistent/old/px)\n",
            link.display(),
            setup.px_link().display()
        )
    );
    assert_eq!(fs::read_link(&link).unwrap(), setup.px_link());
    assert_eq!(names(&setup.shadow()), ["tool"]);
}

#[test]
fn sync_refuses_a_file_or_directory_in_the_way_and_makes_the_other_links() {
    let setup = Setup::new("sync-in-the-way");
    let bin = Path::new("/nonexistent/x");
    setup.config(&format!(
        "{}{}{}",
        target("dir", bin, ""),
        target("file", bin, ""),
        target("ok", bin, "")
    ));
    let shadow = setup.shadow();
    fs::create_dir_all(shadow.join("dir")).unwrap();
    fs::write(shadow.join("dir/inside"), "kept").unwrap();
    fs::write(shadow.join("file"), "mine").unwrap();
    let before = tree(&shadow);

    let stderr = quiet(&run(&mut setup.px(&["sync"])), 1);
    let refused = |name: &str| {
        format!(
            "px: cannot link `{name}`: {} is not a symlink, px leaves it alone; move it away \
             or set `shadow = false` for `{name}`\n",
            shadow.join(name).display()
        )
    };
    let created = format!(
        "px: created {} -> {}\n",
        shadow.join("ok").display(),
        setup.px_link().display()
    );
    let expected = refused("dir") + &refused("file") + &created;
    assert_eq!(stderr, expected + "px: cannot make 2 of the 3 links\n");
    let mut after = tree(&shadow);
    assert_eq!(
        after.remove(Path::new("ok")),
        Some(Node::Link(setup.px_link()))
    );
    assert_eq!(after, before);
}

#[test]
fn sync_rejects_a_target_name_that_cannot_be_a_link() {
    let setup = Setup::new("sync-names");
    let bin = Path::new("/nonexistent/x");
    for (name, why) in [
        ("a/b", "the name contains `/`"),
        ("..", "`..` is not a file name"),
        ("", "the name is empty"),
        ("tab\there", "the name contains a control character"),
        (
            "px",
            "px would take a link called `px` for itself, not for a target",
        ),
    ] {
        let config = target("good", bin, "") + &target(name, bin, "");
        setup.config(&config);
        let stderr = quiet(&run(&mut setup.px(&["sync"])), 1);
        let shown = name.escape_debug();
        assert_eq!(
            stderr,
            format!("px: cannot link target `{shown}` to px: {why}; set `shadow = false` for it\n")
        );
        assert!(!setup.shadow().exists(), "{name:?}");
        // `shadow = false` skips link name validation.
        setup.config(&(config + "shadow = false\n"));
        setup.px_ok(&["sync"]);
        assert_eq!(names(&setup.shadow()), ["good"]);
        fs::remove_dir_all(setup.at("data/px")).unwrap();
    }
}

// ------------------------------------------------------------------ init

/// Distinct installed binaries for shell `name`, checking system paths first.
fn installed(name: &str) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = ["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"]
        .map(PathBuf::from)
        .into();
    dirs.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    let mut seen = Vec::new();
    dirs.into_iter()
        .map(|dir| dir.join(name))
        .filter(|shell| fs::metadata(shell).is_ok_and(|meta| meta.mode() & 0o111 != 0))
        .filter(|shell| {
            let real = shell.canonicalize().unwrap();
            let new = !seen.contains(&real);
            seen.push(real);
            new
        })
        .collect()
}

/// `XDG_DATA_HOME` name containing spaces, quotes, and `$HOME` to test shell quoting.
const ODD_DATA: &str = "it's \"my\" data $HOME";

/// Run `input` in `shell` with `PATH=/start/a:/start/b` and `XDG_DATA_HOME` set
/// to [`ODD_DATA`]. Returns parsed `key=value` stdout lines and stderr lines.
fn session(
    setup: &Setup,
    shell: &Path,
    args: &[&str],
    input: &str,
) -> (BTreeMap<String, String>, Vec<String>) {
    let data = setup.at(ODD_DATA);
    let mut command = setup.command(shell);
    command
        .args(args)
        .env("PATH", "/start/a:/start/b")
        .env("XDG_DATA_HOME", &data)
        .env("XDG_CONFIG_HOME", setup.at("home/config"))
        .env("XDG_CACHE_HOME", setup.at("home/cache"))
        .env("PX", PX)
        .env("SHADOW", data.join("px/bin"))
        .env("PS1", "")
        .env("PS2", "")
        .env("BASH_SILENCE_DEPRECATION_WARNING", "1");
    let output = start(&mut command, input.as_bytes()).finish();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let values = stdout
        .lines()
        .map(|line| line.split_once('=').unwrap_or((line, "")))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
    let stderr = String::from_utf8_lossy(&output.stderr);
    (values, stderr.lines().map(String::from).collect())
}

/// Expected `key=value` pairs across shells (`D` expands to the shadow dir).
fn expected(setup: &Setup, extra: &[(&str, &str)]) -> BTreeMap<String, String> {
    let dir = setup.at(ODD_DATA).join("px/bin");
    let dir = dir.to_str().unwrap();
    [
        ("sourced", "D:/start/a:/start/b"),
        ("hooked", "D:/other:/start/a:/start/b"),
        ("seen", "1"),
        ("returned", "1"),
        ("moved", "1 D:/again:/other:/start/a:/start/b"),
        ("hooks", "1"),
    ]
    .iter()
    .chain(extra)
    .map(|(key, value)| (key.to_string(), value.replace('D', dir)))
    .collect()
}

#[test]
fn init_bash_keeps_the_shadow_directory_first_and_the_status() {
    let shells = installed("bash");
    if shells.is_empty() {
        eprintln!("SKIPPED: no bash");
        return;
    }
    let setup = Setup::new("init-bash");
    // Interactive bash runs `PROMPT_COMMAND` before each prompt. `_seen` simulates
    // an existing user hook capturing `$?` (string in bash <5.1, array in 5.1+).
    let input = r#"PROMPT_COMMAND='_seen=$?'
eval "$("$PX" init bash)"
eval "$("$PX" init bash)"
printf 'sourced=%s\n' "$PATH"
PATH=/other:$PATH:$SHADOW; false
printf 'hooked=%s\nseen=%s\n' "$PATH" "$_seen"
false; _px_hook; printf 'returned=%s\n' "$?"
PATH=/again:$PATH; false; _px_hook; printf 'moved=%s %s\n' "$?" "$PATH"
x=${PROMPT_COMMAND[*]}; y=${x//_px_hook/}; printf 'hooks=%s\n' $(( (${#x} - ${#y}) / 8 ))
"#;
    for bash in shells {
        let args = ["--norc", "--noprofile", "--noediting", "-i"];
        let (values, errors) = session(&setup, &bash, &args, input);
        assert_eq!(
            values,
            expected(&setup, &[]),
            "{}: {errors:?}",
            bash.display()
        );
        // Ignore interactive bash warnings about missing a controlling TTY.
        let noise = |line: &String| {
            line == "exit" || line.contains("job control") || line.contains("process group")
        };
        let errors: Vec<_> = errors.into_iter().filter(|line| !noise(line)).collect();
        assert_eq!(errors, Vec::<String>::new(), "{}", bash.display());
    }
}

#[test]
fn init_zsh_keeps_the_shadow_directory_first_and_the_status() {
    let Some(zsh) = installed("zsh").into_iter().next() else {
        eprintln!("SKIPPED: no zsh");
        return;
    };
    let setup = Setup::new("init-zsh");
    // The user's own precmd functions, one before px's and one after.
    let input = r#"_seen() { _seen=$? }
_after() { _after=$? }
precmd_functions=(_seen)
eval "$("$PX" init zsh)"
eval "$("$PX" init zsh)"
precmd_functions+=(_after)
printf 'sourced=%s\n' "$PATH"
PATH=/other:$PATH:$SHADOW; false
printf 'hooked=%s\nseen=%s\nafter=%s\n' "$PATH" "$_seen" "$_after"
false; _px_hook; printf 'returned=%s\n' "$?"
PATH=/again:$PATH; false; _px_hook; printf 'moved=%s %s\n' "$?" "$PATH"
n=0; for f in "${precmd_functions[@]}"; do [[ $f == _px_hook ]] && n=$((n + 1)); done
printf 'hooks=%s\n' $n
"#;
    let args = ["-f", "+o", "PROMPT_SP", "+o", "PROMPT_CR", "-i"];
    let (values, errors) = session(&setup, &zsh, &args, input);
    assert_eq!(
        values,
        expected(&setup, &[("after", "1")]),
        "{}: {errors:?}",
        zsh.display()
    );
    assert_eq!(errors, Vec::<String>::new());
}

#[test]
fn init_fish_keeps_the_shadow_directory_first_and_the_status() {
    let Some(fish) = installed("fish").into_iter().next() else {
        eprintln!("SKIPPED: no fish");
        return;
    };
    let setup = Setup::new("init-fish");
    // Without a TTY fish renders no prompt automatically; `emit fish_prompt` triggers the hook.
    let input = r#"function _seen --on-event fish_prompt; set -g _seen $status; end
$PX init fish | source
$PX init fish | source
function _after --on-event fish_prompt; set -g _after $status; end
printf 'sourced=%s\n' "$PATH"
set -gx PATH /other $PATH $SHADOW; false; emit fish_prompt; printf 'hooked=%s\nseen=%s\nafter=%s\n' "$PATH" "$_seen" "$_after"
false; _px_hook; printf 'returned=%s\n' $status
set -gx PATH /again $PATH; false; _px_hook; printf 'moved=%s %s\n' $status "$PATH"
printf 'hooks=%s\n' (functions --handlers-type generic | string match -- '*_px_hook' | count)
"#;
    let (values, errors) = session(&setup, &fish, &["--no-config"], input);
    assert_eq!(
        values,
        expected(&setup, &[("after", "1")]),
        "{}: {errors:?}",
        fish.display()
    );
    assert_eq!(errors, Vec::<String>::new());
}

#[test]
fn init_refuses_a_data_directory_that_cannot_be_in_path() {
    let setup = Setup::new("init-colon");
    let data = setup.at("a:b");
    for shell in ["bash", "zsh", "fish"] {
        let mut init = setup.px(&["init", shell]);
        let stderr = quiet(&run(init.env("XDG_DATA_HOME", &data)), 1);
        assert_eq!(
            stderr,
            format!(
                "px: cannot write `px init` for {}: the path contains `:`, which separates the \
                 entries of PATH; set XDG_DATA_HOME to another directory\n",
                data.join("px/bin").display()
            )
        );
    }
    assert!(!data.exists());
}

// ------------------------------------------------------------- lock, unlock

/// A script target `mytool` at `opt/mytool` with `beside.txt` next to it.
fn script_target(setup: &Setup, extra: &str) -> PathBuf {
    let real = setup.script("opt/mytool", SCRIPT, 0o750);
    fs::write(setup.at("opt/beside.txt"), BESIDE).unwrap();
    setup.config(&target("mytool", &real, extra));
    real
}

#[test]
fn a_locked_script_is_a_stub_with_its_program_beside_it() {
    let setup = Setup::new("lock-script");
    let real = script_target(&setup, "");
    let program = (ino(&real), fs::read(&real).unwrap());
    let stderr = setup.px_ok(&["lock", "mytool"]);
    let shadow = setup.shadow();
    let created = format!(
        "px: created {} -> {}\n",
        shadow.join("mytool").display(),
        setup.px_link().display()
    );
    let locked = format!("px: locked `mytool`: {}\n", real.display());
    assert_eq!(stderr, created + &locked);

    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );
    assert_eq!(mode(&real), 0o751);
    let orig = orig_of(&real);
    assert_eq!((ino(&orig), fs::read(&orig).unwrap()), program);
    assert_eq!(mode(&orig), 0o750);
    assert_eq!(
        names(&setup.at("opt")),
        [".px-orig.mytool", "beside.txt", "mytool"]
    );
    let record = setup.record();
    assert_eq!(record["files"][real.to_str().unwrap()], "mytool");
    assert_eq!(record["files"].as_object().unwrap().len(), 1);
}

#[test]
fn a_locked_script_runs_directly_only_inside_a_sandbox() {
    let setup = Setup::new("script-direct");
    let real = script_target(&setup, "");
    setup.px_ok(&["lock", "mytool"]);
    let expected = script_output(&orig_of(&real), &["x"]);
    let prints = |output: &Output| assert_prints(output, &expected);

    assert_gated(&run(setup.command(&real).arg("x")), &real, prints);
    // Setting `PX_SANDBOX_ACTIVE=1` does not fool `px __locked`.
    let mut forged = setup.command(&real);
    forged.arg("x").env("PX_SANDBOX_ACTIVE", "1");
    assert_gated(&run(&mut forged), &real, prints);
    // With `PX_SANDBOX_ACTIVE=1`, px execs the target in place, hitting the stub unsandboxed.
    let mut in_place = setup.command(setup.target_link("mytool"));
    in_place.arg("x").env("PX_SANDBOX_ACTIVE", "1");
    assert_gated(&run(&mut in_place), &real, prints);
    // Invoking `px __locked` directly checks kernel confinement the same way.
    let orig = orig_of(&real);
    let mut hidden = setup.command(PX);
    hidden.arg("__locked").args([&real, &orig]).arg("x");
    assert_gated(&run(&mut hidden), &real, prints);
}

#[test]
fn a_locked_script_gets_its_arguments_and_finds_the_files_beside_it() {
    let setup = Setup::new("script-args");
    let real = script_target(&setup, "");
    setup.px_ok(&["lock", "mytool"]);
    // POSIX `sh` passes the script file path (`.px-orig.mytool`) as `$0`.
    let expected = script_output(&orig_of(&real), &ARGS);
    let mut confined = setup.confined(&real);
    assert_prints(&run(confined.args(ARGS).current_dir("/")), &expected);
    let mut confined = setup.confined(&real);
    assert_prints(&run(&mut confined), &script_output(&orig_of(&real), &[]));
}

#[test]
fn a_locked_binary_runs_directly_only_inside_a_sandbox() {
    let setup = Setup::new("binary-direct");
    let real = setup.binary("opt/mytool", 0o700);
    setup.config(&target("mytool", &real, ""));
    let program = ino(&real);
    setup.px_ok(&["lock", "mytool"]);
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );
    assert_eq!((mode(&real), mode(&orig_of(&real))), (0o711, 0o700));
    assert_eq!(ino(&orig_of(&real)), program);

    let expected = helper_expected(&real, &orig_of(&real));
    let prints = |output: &Output| assert_eq!(helper_output(output), expected);
    let direct = |command: &mut Command| {
        command.args(HELPER).env(ROLE, "argv");
        run(command)
    };
    assert_gated(&direct(&mut setup.command(&real)), &real, prints);
    let mut forged = setup.command(&real);
    assert_gated(&direct(forged.env("PX_SANDBOX_ACTIVE", "1")), &real, prints);
    let mut in_place = setup.command(setup.target_link("mytool"));
    assert_gated(
        &direct(in_place.env("PX_SANDBOX_ACTIVE", "1")),
        &real,
        prints,
    );
}

#[test]
fn a_locked_binary_gets_the_locked_path_as_argv0() {
    let setup = Setup::new("binary-argv0");
    let real = setup.binary("opt/mytool", 0o755);
    setup.config(&target("mytool", &real, ""));
    setup.px_ok(&["lock", "mytool"]);
    let mut confined = setup.confined(&real);
    let output = run(confined.args(HELPER).env(ROLE, "argv"));
    // `argv[0]` is `opt/mytool`, while `current_exe()` resolves to `.px-orig.mytool`.
    assert_eq!(
        helper_output(&output),
        helper_expected(&real, &orig_of(&real))
    );
}

#[test]
fn locking_twice_changes_nothing() {
    let setup = Setup::new("lock-twice");
    let real = script_target(&setup, "");
    setup.px_ok(&["lock", "mytool"]);
    let before = tree(&setup.root);
    let stderr = setup.px_ok(&["lock", "mytool"]);
    assert_eq!(
        stderr,
        format!(
            "px: {} is up to date\npx: `mytool` is already locked: {}\n",
            setup.shadow().display(),
            real.display()
        )
    );
    assert_eq!(tree(&setup.root), before);
}

#[test]
fn unlocking_restores_the_inode_mode_and_content() {
    let setup = Setup::new("unlock");
    let real = script_target(&setup, "");
    let program = (ino(&real), mode(&real), fs::read(&real).unwrap());
    setup.px_ok(&["lock", "mytool"]);
    let stderr = setup.px_ok(&["unlock", "mytool"]);
    assert_eq!(stderr, format!("px: unlocked {}\n", real.display()));
    assert_eq!((ino(&real), mode(&real), fs::read(&real).unwrap()), program);
    assert_eq!(names(&setup.at("opt")), ["beside.txt", "mytool"]);
    assert_eq!(setup.record()["files"], serde_json::json!({}));
    let output = run(&mut setup.command(&real));
    assert_prints(&output, &script_output(&real, &[]));

    let again = setup.px_ok(&["unlock", "mytool"]);
    assert_eq!(again, "px: `mytool` is not locked\n");
}

#[test]
fn unlocking_what_was_never_locked_changes_nothing() {
    let setup = Setup::new("unlock-nothing");
    script_target(&setup, "lock = true");
    let before = tree(&setup.root);
    assert_eq!(setup.px_ok(&["unlock"]), "px: nothing is locked\n");
    assert_eq!(tree(&setup.root), before);
    assert_eq!(
        setup.px_ok(&["unlock", "mytool"]),
        "px: `mytool` is not locked\n"
    );
    assert_eq!(tree(&setup.root), before);
}

#[test]
fn unlock_puts_the_program_back_when_its_stub_was_removed() {
    for unlock in [&["unlock", "mytool"][..], &["unlock"]] {
        let setup = Setup::new("stub-removed");
        let real = script_target(&setup, "lock = true");
        let program = (ino(&real), fs::read(&real).unwrap());
        setup.px_ok(&["lock", "mytool"]);
        fs::remove_file(&real).unwrap();
        // With the stub missing, `px lock` fails without deleting `.px-orig.mytool`
        // and reports the backup path and `px unlock` command.
        let before = tree(&setup.root);
        let stderr = quiet(&run(&mut setup.px(&["lock", "mytool"])), 1);
        let missing = format!(
            "\npx: cannot lock `mytool`: cannot execute {}: No such file or directory",
            real.display()
        );
        let line = stderr.lines().last().unwrap_or_default();
        assert!(stderr.contains(&missing), "{stderr}");
        let orig = orig_of(&real).display().to_string();
        assert!(
            line.contains(&orig) && line.contains("`px unlock mytool`"),
            "{line}"
        );
        assert_eq!(tree(&setup.root), before);

        let stderr = setup.px_ok(unlock);
        assert_eq!(
            stderr,
            format!(
                "px: put {} back from {}\n",
                real.display(),
                orig_of(&real).display()
            )
        );
        assert_eq!((ino(&real), fs::read(&real).unwrap()), program);
        assert_eq!(names(&setup.at("opt")), ["beside.txt", "mytool"]);
        assert_eq!(setup.record()["files"], serde_json::json!({}));
    }
}

/// Lock `bin/mytool -> ../v1/mytool`, then delete `v1/mytool` and repoint
/// `bin/mytool -> ../v2/mytool` (simulating versioned install directories).
/// Hard-links `v2/mytool` when `shared` is true.
fn moved_on(setup: &Setup, shared: bool) -> (PathBuf, PathBuf) {
    let v1 = setup.script("v1/mytool", "#!/bin/sh\necho v1\n", 0o755);
    let v2 = setup.script("v2/mytool", "#!/bin/sh\necho v2\n", 0o755);
    fs::create_dir(setup.at("bin")).unwrap();
    let entry = setup.at("bin/mytool");
    symlink("../v1/mytool", &entry).unwrap();
    setup.config(&target("mytool", &entry, "lock = true"));
    setup.px_ok(&["lock", "mytool"]);
    fs::remove_file(&v1).unwrap();
    fs::remove_file(&entry).unwrap();
    symlink("../v2/mytool", &entry).unwrap();
    if shared {
        fs::hard_link(&v2, setup.at("v2/alias")).unwrap();
    }
    (v1, v2)
}

#[test]
fn locking_another_file_of_the_target_removes_what_is_left_of_a_gone_one() {
    let setup = Setup::new("moved-on");
    let (v1, v2) = moved_on(&setup, false);
    let stderr = setup.px_ok(&["lock", "mytool"]);
    let lines = [
        format!("px: locked `mytool`: {}\n", v2.display()),
        format!(
            "px: removed {}: {} is gone\n",
            orig_of(&v1).display(),
            v1.display()
        ),
    ];
    assert!(stderr.ends_with(&lines.concat()), "{stderr}");
    assert_eq!(names(&setup.at("v1")), Vec::<String>::new());
    assert_eq!(names(&setup.at("v2")), [".px-orig.mytool", "mytool"]);
    let record = setup.record();
    let files = record["files"].as_object().unwrap();
    assert_eq!(files.keys().collect::<Vec<_>>(), [v2.to_str().unwrap()]);
}

#[test]
fn what_is_left_of_a_gone_file_stays_when_the_target_is_not_locked() {
    let setup = Setup::new("moved-on-shared");
    let (v1, _) = moved_on(&setup, true);
    setup.px_ok(&["sync"]);
    let before = tree(&setup.root);
    let stderr = setup.px_ok(&["lock", "mytool"]);
    assert!(
        stderr.contains("warning: `mytool` is not locked: shared"),
        "{stderr}"
    );
    assert_eq!(tree(&setup.root), before);
    assert_eq!(names(&setup.at("v1")), [".px-orig.mytool"]);
    // Because v2 was skipped, v1's backup remains intact for `px unlock` to restore.
    setup.px_ok(&["unlock"]);
    assert_eq!(fs::read_to_string(&v1).unwrap(), "#!/bin/sh\necho v1\n");
}

#[test]
fn a_link_put_at_the_locked_path_is_its_new_version() {
    for command in [&["unlock", "mytool"][..], &["unlock"], &["lock", "mytool"]] {
        let setup = Setup::new("replaced-by-link");
        let real = script_target(&setup, "lock = true");
        let v2 = setup.script("v2/mytool", &version(2), 0o755);
        setup.px_ok(&["lock", "mytool"]);
        // Atomically replace the stub with a symlink, as a package manager might.
        symlink("../v2/mytool", setup.at("opt/mytool.new")).unwrap();
        fs::rename(setup.at("opt/mytool.new"), &real).unwrap();

        let stderr = setup.px_ok(command);
        let removed = format!(
            "px: removed {}: {} has been updated since it was locked\n",
            orig_of(&real).display(),
            real.display()
        );
        assert!(stderr.ends_with(&removed), "{command:?}: {stderr}");
        assert_eq!(names(&setup.at("opt")), ["beside.txt", "mytool"]);
        let link = fs::read_link(&real).unwrap();
        assert_eq!(link, Path::new("../v2/mytool"), "{command:?}");
        let files = setup.record()["files"].clone();
        match command[0] {
            "unlock" => {
                assert_eq!(fs::read_to_string(&v2).unwrap(), version(2));
                assert_eq!(files, serde_json::json!({}));
            }
            _ => {
                // `px lock` follows the symlink and locks `v2/mytool`.
                let locked = format!("px: locked `mytool`: {}\n", v2.display());
                assert!(stderr.contains(&locked), "{stderr}");
                assert_eq!(
                    fs::read_to_string(&v2).unwrap(),
                    stub(&setup.px_link(), &v2)
                );
                assert_eq!(fs::read_to_string(orig_of(&v2)).unwrap(), version(2));
                let expected = serde_json::json!({ v2.to_str().unwrap(): "mytool" });
                assert_eq!(files, expected);
            }
        }
    }
}

/// Create `alpha` (`lock = true`), `beta` (defaults), and `gamma`
/// (`lock = true`, `shadow = false`), each in its own directory.
fn three_targets(setup: &Setup) -> [PathBuf; 3] {
    let mut config = String::new();
    let mut programs = Vec::new();
    for (name, extra) in [
        ("alpha", "lock = true"),
        ("beta", ""),
        ("gamma", "lock = true\nshadow = false"),
    ] {
        let real = setup.script(
            &format!("{name}/{name}"),
            &format!("#!/bin/sh\necho {name}\n"),
            0o755,
        );
        config += &target(name, &real, extra);
        programs.push(real);
    }
    setup.config(&config);
    programs.try_into().unwrap()
}

#[test]
fn lock_without_names_syncs_and_locks_the_targets_with_lock_true() {
    let setup = Setup::new("lock-all");
    let [alpha, beta, gamma] = three_targets(&setup);
    let beta_before = tree(&setup.at("beta"));
    let stderr = setup.px_ok(&["lock"]);
    let shadow = setup.shadow();
    let px = setup.px_link();
    let created = |name: &str| {
        format!(
            "px: created {} -> {}\n",
            shadow.join(name).display(),
            px.display()
        )
    };
    let locked = |name: &str, real: &Path| format!("px: locked `{name}`: {}\n", real.display());
    assert_eq!(
        stderr,
        [
            created("alpha"),
            created("beta"),
            locked("alpha", &alpha),
            locked("gamma", &gamma),
        ]
        .concat()
    );
    assert_eq!(names(&shadow), ["alpha", "beta"]);
    for real in [&alpha, &gamma] {
        assert_eq!(fs::read_to_string(real).unwrap(), stub(&px, real));
    }
    assert_eq!(tree(&setup.at("beta")), beta_before);

    // Naming a target explicitly locks it even when `lock = false` in config.
    let stderr = setup.px_ok(&["lock", "beta"]);
    assert!(stderr.ends_with(&locked("beta", &beta)), "{stderr}");
    assert_eq!(fs::read_to_string(&beta).unwrap(), stub(&px, &beta));
}

#[test]
fn lock_without_targets_to_lock_only_syncs() {
    let setup = Setup::new("lock-none");
    setup.config(&target("mytool", Path::new("/nonexistent/x"), ""));
    let stderr = setup.px_ok(&["lock"]);
    assert_eq!(
        stderr,
        format!(
            "px: created {} -> {}\npx: no target has `lock = true`, nothing to lock\n",
            setup.shadow().join("mytool").display(),
            setup.px_link().display()
        )
    );
}

#[test]
fn unlock_without_names_also_unlocks_what_the_record_knows() {
    let setup = Setup::new("unlock-all");
    let programs = three_targets(&setup);
    let before: Vec<_> = programs
        .iter()
        .map(|real| fs::read(real).unwrap())
        .collect();
    setup.px_ok(&["lock", "alpha", "beta", "gamma"]);
    // Drop `gamma` from `config.toml` while it is still locked.
    let [alpha, beta, gamma] = &programs;
    setup.config(&(target("alpha", alpha, "lock = true") + &target("beta", beta, "")));
    let stderr = setup.px_ok(&["unlock"]);
    let unlocked = |real: &Path| format!("px: unlocked {}\n", real.display());
    assert_eq!(stderr, unlocked(alpha) + &unlocked(beta) + &unlocked(gamma));
    let after: Vec<_> = programs
        .iter()
        .map(|real| fs::read(real).unwrap())
        .collect();
    assert_eq!(after, before);
    for real in &programs {
        assert_eq!(names(real.parent().unwrap()).len(), 1, "{}", real.display());
    }
    assert_eq!(setup.record()["files"], serde_json::json!({}));
    assert_eq!(setup.px_ok(&["unlock"]), "px: nothing is locked\n");
}

#[test]
fn a_symlink_in_bin_stays_and_the_stub_takes_the_place_of_its_file() {
    let setup = Setup::new("entry-link");
    let real = setup.script("lib/mytool-1.0/mytool", SCRIPT, 0o755);
    fs::write(setup.at("lib/mytool-1.0/beside.txt"), BESIDE).unwrap();
    fs::create_dir(setup.at("bin")).unwrap();
    let entry = setup.at("bin/mytool");
    symlink("../lib/mytool-1.0/mytool", &entry).unwrap();
    setup.config(&target("mytool", &entry, ""));

    let stderr = setup.px_ok(&["lock", "mytool"]);
    assert!(
        stderr.ends_with(&format!("px: locked `mytool`: {}\n", real.display())),
        "{stderr}"
    );
    assert_eq!(
        fs::read_link(&entry).unwrap(),
        Path::new("../lib/mytool-1.0/mytool")
    );
    assert_eq!(names(&setup.at("bin")), ["mytool"]);
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );
    assert_eq!(
        names(&setup.at("lib/mytool-1.0")),
        [".px-orig.mytool", "beside.txt", "mytool"]
    );
    let expected = script_output(&orig_of(&real), &["x"]);
    let output = run(setup.command(&entry).arg("x"));
    assert_gated(&output, &real, |output| assert_prints(output, &expected));

    setup.px_ok(&["unlock", "mytool"]);
    assert_eq!(fs::read_to_string(&real).unwrap(), SCRIPT);
    assert!(fs::symlink_metadata(&entry).unwrap().is_symlink());
}

// ------------------------------------------------------ what px leaves alone

/// Assert `px lock mytool` exits 0 with a warning containing `why` and leaves
/// the filesystem unchanged.
#[track_caller]
fn assert_not_locked(setup: &Setup, why: &str) {
    setup.px_ok(&["sync"]);
    // Exclude the probe log written by fake version managers.
    let files = || {
        let mut files = tree(&setup.root);
        files.remove(Path::new("asked"));
        files
    };
    let before = files();
    let stderr = setup.px_ok(&["lock", "mytool"]);
    assert_eq!(
        stderr,
        format!(
            "px: {} is up to date\npx: warning: `mytool` is not locked: {why}\n",
            setup.shadow().display()
        )
    );
    assert_eq!(files(), before);
}

#[test]
fn a_program_with_sibling_hard_links_is_not_locked() {
    let setup = Setup::new("shared-hard-link");
    let real = setup.script("opt/mytool", "#!/bin/sh\necho mine\n", 0o755);
    fs::hard_link(&real, setup.at("opt/alias")).unwrap();
    setup.config(&target("mytool", &real, "lock = true"));
    let why = "shared by several commands (`alias` is the same file) and no single program was found behind it";
    assert_not_locked(&setup, why);

    // Multi-command toolchain hard links (`cargo` + `rustc`) in the same directory.
    let cargo = setup.script("cargo/bin/cargo", "#!/bin/sh\necho cargo\n", 0o755);
    fs::hard_link(&cargo, setup.at("cargo/bin/rustc")).unwrap();
    setup.config(&target("mytool", &cargo, "lock = true"));
    let why = "shared by several commands (`rustc` is the same file) and no single program was found behind it";
    assert_not_locked(&setup, why);
}

#[test]
fn a_store_hard_linked_binary_with_an_extension_is_locked_without_probing_itself() {
    let setup = Setup::new("store-hard-link");
    let probed = setup.at("probed");
    // Exceed `SCRIPT_MAX` (64 KiB) so `stub::script` treats it as a binary (`None`),
    // exercising `managers()` binary heuristics (`mytool` -> `mytool.exe`).
    let padding = "#".repeat(70 * 1024);
    let body = format!(
        "#!/bin/sh\nif [ \"$1\" = which ]; then : > {}; sleep 30; fi\nprintf 'ran:%s\\n' \"$1\"\n{padding}\n",
        sh_quote(&probed)
    );
    let vendor = setup.script("vendor/mytool-linux-x64/mytool", &body, 0o755);
    let vendor_ino = ino(&vendor);
    fs::create_dir_all(setup.at("pkg/bin")).unwrap();
    let real = setup.at("pkg/bin/mytool.exe");
    fs::hard_link(&vendor, &real).unwrap();
    fs::create_dir(setup.at("bin")).unwrap();
    let entry = setup.at("bin/mytool");
    symlink("../pkg/bin/mytool.exe", &entry).unwrap();
    setup.config(&target("mytool", &entry, "lock = true"));

    let started = Instant::now();
    let stderr = setup.px_ok(&["lock", "mytool"]);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!probed.exists(), "mytool.exe was probed with `which`");
    // The store's name still runs the program without px, and px says so.
    let locked = format!(
        "px: locked `mytool`: {}; 1 other hard link to the file still runs it without px\n",
        real.display()
    );
    assert!(stderr.ends_with(&locked), "{stderr}");
    let (report, _) = doctor(&setup, &setup.path());
    let row = "\n  file_lock   OK    locked (stub -> .px-orig.mytool.exe; 1 other hard link is \
               not locked)\n";
    assert!(report.contains(row), "{report}");
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );
    assert_eq!(
        fs::read_link(&entry).unwrap(),
        Path::new("../pkg/bin/mytool.exe")
    );
    // Vendor/store hard link keeps its original inode and binary contents untouched.
    assert_eq!(ino(&vendor), vendor_ino);
    assert_eq!(fs::read_to_string(&vendor).unwrap(), body);
    assert_prints(&run(setup.confined(&real).arg("ok")), b"ran:ok\n");

    let stderr = setup.px_ok(&["unlock", "mytool"]);
    assert_eq!(stderr, format!("px: unlocked {}\n", real.display()));
    assert_eq!(ino(&real), vendor_ino);
    assert_eq!(fs::read_to_string(&real).unwrap(), body);
    assert_eq!(fs::read_to_string(&vendor).unwrap(), body);
    assert_eq!(names(&setup.at("pkg/bin")), ["mytool.exe"]);

    // Shared with a sibling command, `mytool.exe` is still the program itself (its
    // name extends the command's), so it is not asked as a manager either.
    fs::hard_link(&real, setup.at("pkg/bin/alias")).unwrap();
    let started = Instant::now();
    let why = "shared by several commands (`alias` is the same file) and no single program was found behind it";
    assert_not_locked(&setup, why);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!probed.exists(), "mytool.exe was probed with `which`");
}

#[test]
fn a_program_other_symlinks_in_its_directory_lead_to_is_not_locked() {
    let setup = Setup::new("shared-symlinks");
    setup.script("lib/multi", "#!/bin/sh\necho multi\n", 0o755);
    fs::create_dir(setup.at("bin")).unwrap();
    symlink("../lib/multi", setup.at("bin/mytool")).unwrap();
    symlink("../lib/multi", setup.at("bin/other")).unwrap();
    setup.config(&target("mytool", &setup.at("bin/mytool"), "lock = true"));
    let why = "shared by several commands (`other` is the same file) and no single program \
               was found behind it";
    assert_not_locked(&setup, why);
}

/// Create identical shims `shims/mytool` and `shims/other` delegating to
/// `mgr/mgr`, whose `which mytool` prints `answer` and logs invocations to `asked`.
fn shims(setup: &Setup, answer: &str) -> PathBuf {
    let body = format!(
        "case $2 in\nmytool) printf '%s\\n' {} ;;\n*) exit 1 ;;\nesac\n",
        sh_quote(Path::new(answer))
    );
    shims_with(setup, &body)
}

/// Create shims with a custom `mgr/mgr` script `body` that logs calls to `asked`.
fn shims_with(setup: &Setup, body: &str) -> PathBuf {
    let manager = setup.at("mgr/mgr");
    let asked = setup.at("asked");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" \"$PATH\" >> {}\n[ \"$1\" = which ] || exit 9\n{body}",
        sh_quote(&asked),
    );
    setup.script("mgr/mgr", &script, 0o755);
    let shim = format!(
        "#!/bin/sh\nexec \"{}\" exec \"${{0##*/}}\" \"$@\"\n",
        manager.display()
    );
    for name in ["mytool", "other"] {
        setup.script(&format!("shims/{name}"), &shim, 0o755);
    }
    let entry = setup.at("shims/mytool");
    setup.config(&target("mytool", &entry, "lock = true"));
    entry
}

#[test]
fn a_template_shim_is_locked_through_its_manager_and_the_shims_stay() {
    let setup = Setup::new("shim");
    let real = setup.script("versions/1.0/bin/mytool", SCRIPT, 0o755);
    fs::write(setup.at("versions/1.0/bin/beside.txt"), BESIDE).unwrap();
    shims(&setup, real.to_str().unwrap());
    let shims_before = tree(&setup.at("shims"));

    let stderr = setup.px_ok(&["lock", "mytool"]);
    assert!(
        stderr.ends_with(&format!("px: locked `mytool`: {}\n", real.display())),
        "{stderr}"
    );
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );
    assert_eq!(tree(&setup.at("shims")), shims_before);
    // Probed once, with shadow links stripped from `PATH`.
    let clean = std::env::join_paths([setup.at("tools"), "/usr/bin".into(), "/bin".into()]);
    let clean = clean.unwrap().into_string().unwrap();
    let asked = fs::read_to_string(setup.at("asked")).unwrap();
    assert_eq!(asked, format!("which mytool\n{clean}\n"));

    setup.px_ok(&["unlock", "mytool"]);
    assert_eq!(fs::read_to_string(&real).unwrap(), SCRIPT);
    assert_eq!(tree(&setup.at("shims")), shims_before);
}

#[test]
fn a_shim_whose_manager_answers_nonsense_is_not_locked() {
    for answer in ["not a path", "/nonexistent/mytool", "relative/mytool"] {
        let setup = Setup::new("shim-nonsense");
        shims(&setup, answer);
        let why = "shared by several commands (`other` is the same script) and no single \
                   program was found behind it";
        assert_not_locked(&setup, why);
    }
}

#[test]
fn a_which_in_the_current_directory_keeps_the_manager_from_running() {
    let setup = Setup::new("shim-which");
    let real = setup.script("versions/1.0/bin/mytool", "#!/bin/sh\n", 0o755);
    shims(&setup, real.to_str().unwrap());
    // An interpreter-based manager could otherwise execute `./which` as a script.
    fs::write(setup.at("which"), "").unwrap();
    let why = "shared by several commands (`other` is the same script); its version manager \
               was not asked: the current directory has `which`";
    assert_not_locked(&setup, why);
    assert!(!setup.at("asked").exists());
}

#[test]
fn a_version_manager_can_open_no_socket_but_still_answers() {
    let setup = Setup::new("probe-sockets");
    let real = setup.script("versions/1.0/bin/mytool", SCRIPT, 0o755);
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let unix = UnixListener::bind(setup.at("socket")).unwrap();
    let report = setup.at("report");
    // Have the fake manager invoke `helper` (`ROLE=connect`) to test network confinement.
    let try_sockets = format!(
        "{ROLE}=connect PX_GUARD_TCP={} PX_GUARD_UNIX={} PX_GUARD_REPORT={} {} {} >/dev/null 2>&1\n",
        tcp.local_addr().unwrap(),
        sh_quote(&setup.at("socket")),
        sh_quote(&report),
        sh_quote(&std::env::current_exe().unwrap()),
        HELPER.join(" "),
    );
    let answer = format!("printf '%s\\n' {}\n", sh_quote(&real));
    shims_with(&setup, &(try_sockets + &answer));

    let stderr = setup.px_ok(&["lock", "mytool"]);
    let locked = format!("px: locked `mytool`: {}\n", real.display());
    assert!(stderr.ends_with(&locked), "{stderr}");
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );
    let report = fs::read_to_string(&report).unwrap();
    assert_eq!(report, "tcp: not permitted\nunix: not permitted\n");
    // Confirm neither listener queued a connection.
    tcp.set_nonblocking(true).unwrap();
    unix.set_nonblocking(true).unwrap();
    let nobody =
        |accepted: io::Result<()>| accepted.unwrap_err().kind() == io::ErrorKind::WouldBlock;
    assert!(nobody(tcp.accept().map(drop)) && nobody(unix.accept().map(drop)));
}

#[test]
fn a_version_manager_cannot_use_a_socket_px_inherited() {
    let setup = Setup::new("probe-inherited");
    let real = setup.script("versions/1.0/bin/mytool", SCRIPT, 0o755);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (theirs, _) = listener.accept().unwrap();
    let report = setup.at("report");
    let try_inherited = format!(
        "{ROLE}=inherited PX_GUARD_REPORT={} {} {} >/dev/null 2>&1\n",
        sh_quote(&report),
        sh_quote(&std::env::current_exe().unwrap()),
        HELPER.join(" "),
    );
    let answer = format!("printf '%s\\n' {}\n", sh_quote(&real));
    shims_with(&setup, &(try_inherited + &answer));

    // Duplicate `ours` onto a non-CLOEXEC fd >= 3 before execing `px`,
    // simulating a parent process leaking an open socket.
    let mut lock = setup.px(&["lock", "mytool"]);
    let fd = ours.as_raw_fd();
    // SAFETY: `fcntl(F_DUPFD)` is async-signal-safe and picks the lowest free
    // fd >= 3 without overwriting stdio.
    unsafe {
        lock.pre_exec(move || match libc::fcntl(fd, libc::F_DUPFD, 3) {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
    let stderr = quiet(&run(&mut lock), 0);
    let locked = format!("px: locked `mytool`: {}\n", real.display());
    assert!(stderr.ends_with(&locked), "{stderr}");
    assert_eq!(fs::read_to_string(&report).unwrap(), "written: 0\n");
    drop(ours);
    theirs
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut received = Vec::new();
    (&theirs).read_to_end(&mut received).unwrap();
    assert_eq!(String::from_utf8_lossy(&received), "");
}

#[test]
fn a_version_manager_that_does_not_answer_is_stopped_at_the_limit() {
    let setup = Setup::new("probe-limit");
    // Spawn a background child inside the manager to test process-group cleanup.
    let child = setup.at("child");
    let body = format!("sleep 30 &\necho $! > {}\nwait\n", sh_quote(&child));
    shims_with(&setup, &body);
    let started = Instant::now();
    let stderr = setup.px_ok(&["lock", "mytool"]);
    let took = started.elapsed();
    // Asked once: neither the links before the lock nor px's mtime after it ask again.
    assert!(
        took >= Duration::from_secs(5) && took < Duration::from_secs(9),
        "{took:?}"
    );
    let why = format!(
        "shared by several commands (`other` is the same script); `{} which mytool` did not \
         answer within 5s and was stopped",
        setup.at("mgr/mgr").display()
    );
    assert_eq!(
        stderr,
        format!(
            "{}px: warning: `mytool` is not locked: {why}\n",
            setup.created("mytool")
        )
    );
    // Background child was killed along with the manager's process group.
    let pid: libc::pid_t = fs::read_to_string(&child).unwrap().trim().parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    // SAFETY: signal 0 checks whether `pid` still exists.
    while unsafe { libc::kill(pid, 0) } == 0 {
        if Instant::now() > deadline {
            // SAFETY: `pid` is the test's own unkilled grandchild.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            panic!("{pid} was still running");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn links_under_the_command_name_are_no_other_command_but_an_alias_is() {
    let setup = Setup::new("chain");
    let real = setup.script("lib/mytool-1.0", SCRIPT, 0o755);
    symlink("mytool-1.0", setup.at("lib/mytool")).unwrap();
    fs::create_dir(setup.at("bin")).unwrap();
    symlink("../lib/mytool", setup.at("bin/mytool")).unwrap();
    setup.config(&target("mytool", &setup.at("bin/mytool"), "lock = true"));
    let stderr = setup.px_ok(&["lock", "mytool"]);
    let locked = format!("px: locked `mytool`: {}\n", real.display());
    assert!(stderr.ends_with(&locked), "{stderr}");
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );

    // Adding a differently named symlink (`alias`) makes the target shared.
    setup.px_ok(&["unlock", "mytool"]);
    symlink("mytool-1.0", setup.at("lib/alias")).unwrap();
    let why = "shared by several commands (`alias` is the same file) and no single program \
               was found behind it";
    assert_not_locked(&setup, why);
}

#[test]
fn a_program_in_a_macos_app_bundle_is_not_locked() {
    let setup = Setup::new("app-bundle");
    let real = setup.script("Tool.app/Contents/MacOS/mytool", "#!/bin/sh\n", 0o755);
    setup.config(&target("mytool", &real, "lock = true"));
    assert_not_locked(
        &setup,
        "it is part of a macOS app bundle, which its signature covers",
    );
}

/// Guard that sets a directory to `0555` and restores `0755` on drop.
struct ReadOnly(PathBuf);

impl ReadOnly {
    fn new(dir: PathBuf) -> Self {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        Self(dir)
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
    }
}

#[test]
fn a_program_in_a_read_only_directory_is_not_locked() {
    // SAFETY: `geteuid` cannot fail or touch memory.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("SKIPPED: root may write anywhere");
        return;
    }
    let setup = Setup::new("read-only");
    let real = setup.script("ro/mytool", "#!/bin/sh\n", 0o755);
    setup.config(&target("mytool", &real, "lock = true"));
    let _read_only = ReadOnly::new(setup.at("ro"));
    let why = format!("its directory {} is not writable", setup.at("ro").display());
    assert_not_locked(&setup, &why);
}

// ------------------------------------------------------ upgrades and damage

/// Lock `mytool` (v1), then atomically rename a v2 script over the stub
/// (leaving v1 at `.px-orig.mytool`), as a package manager upgrade does.
fn upgraded(setup: &Setup) -> (PathBuf, Vec<u8>) {
    let real = setup.script("opt/mytool", "#!/bin/sh\necho v1\n", 0o755);
    setup.config(&target("mytool", &real, "lock = true"));
    setup.px_ok(&["lock", "mytool"]);
    let v2 = "#!/bin/sh\necho v2\n";
    let new = setup.script("opt/mytool.new", v2, 0o755);
    fs::rename(&new, &real).unwrap();
    assert_eq!(names(&setup.at("opt")), [".px-orig.mytool", "mytool"]);
    (real, v2.into())
}

#[test]
fn unlock_after_an_upgrade_keeps_the_new_version() {
    let setup = Setup::new("upgrade-unlock");
    let (real, v2) = upgraded(&setup);
    let new = ino(&real);
    let stderr = setup.px_ok(&["unlock", "mytool"]);
    assert_eq!(
        stderr,
        format!(
            "px: removed {}: {} has been updated since it was locked\n",
            orig_of(&real).display(),
            real.display()
        )
    );
    assert_eq!((ino(&real), fs::read(&real).unwrap()), (new, v2));
    assert_eq!(names(&setup.at("opt")), ["mytool"]);
    assert_eq!(setup.record()["files"], serde_json::json!({}));
}

#[test]
fn lock_after_an_upgrade_locks_the_new_version() {
    let setup = Setup::new("upgrade-lock");
    let (real, v2) = upgraded(&setup);
    let new = ino(&real);
    let stderr = setup.px_ok(&["lock", "mytool"]);
    assert_eq!(
        stderr,
        format!(
            "px: {} is up to date\npx: locked `mytool` again, a new version had replaced its \
             stub: {}\n",
            setup.shadow().display(),
            real.display()
        )
    );
    let orig = orig_of(&real);
    assert_eq!((ino(&orig), fs::read(&orig).unwrap()), (new, v2));
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );
    assert_eq!(names(&setup.at("opt")), [".px-orig.mytool", "mytool"]);
    assert_prints(&run(&mut setup.confined(&real)), b"v2\n");
    let output = run(&mut setup.command(&real));
    assert_gated(&output, &real, |output| assert_prints(output, b"v2\n"));
}

#[test]
fn lock_after_a_reinstall_of_the_same_version_locks_it_again() {
    let setup = Setup::new("reinstall");
    let real = script_target(&setup, "lock = true");
    setup.px_ok(&["lock", "mytool"]);
    // `.px-orig.mytool` has identical content, but dotfiles are ignored by `sharing` detection.
    let new = setup.script("opt/mytool.new", SCRIPT, 0o750);
    fs::rename(&new, &real).unwrap();
    let reinstalled = ino(&real);
    let stderr = setup.px_ok(&["lock", "mytool"]);
    let again = format!(
        "px: locked `mytool` again, a new version had replaced its stub: {}\n",
        real.display()
    );
    assert!(stderr.ends_with(&again), "{stderr}");
    assert_eq!(ino(&orig_of(&real)), reinstalled);
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );
}

#[test]
fn a_stub_without_its_program_is_left_alone() {
    let setup = Setup::new("damaged");
    let real = script_target(&setup, "lock = true");
    setup.px_ok(&["lock", "mytool"]);
    let orig = orig_of(&real);
    fs::remove_file(&orig).unwrap();
    let before = tree(&setup.root);
    let damaged = format!(
        "{} is a lock stub, but its program {} is missing",
        real.display(),
        orig.display()
    );
    let stderr = quiet(&run(&mut setup.px(&["lock", "mytool"])), 1);
    let refused = format!("\npx: cannot lock `mytool`: {damaged}");
    assert!(stderr.contains(&refused), "{stderr}");
    for unlock in [&["unlock", "mytool"][..], &["unlock"]] {
        let stderr = quiet(&run(&mut setup.px(unlock)), 1);
        let refused = format!("px: cannot unlock {}: {damaged}", real.display());
        assert!(stderr.starts_with(&refused), "{stderr}");
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
    }
    assert_eq!(tree(&setup.root), before);
}

/// The new version of `brewed`, beside the old one as Homebrew installs it.
const BREWED: &str = "Cellar/mytool/1.1.0/bin/mytool";

/// Lock `bin/mytool -> ../Cellar/mytool/1.0.0/bin/mytool`, then upgrade as
/// Homebrew does: install `new`, re-point the link, and let `retire` take the
/// old version away. Returns the old and the new path.
fn brewed(setup: &Setup, new: &str, retire: fn(&Setup)) -> (PathBuf, PathBuf) {
    let old = setup.script("Cellar/mytool/1.0.0/bin/mytool", &version(1), 0o755);
    fs::create_dir(setup.at("bin")).unwrap();
    let entry = setup.at("bin/mytool");
    symlink("../Cellar/mytool/1.0.0/bin/mytool", &entry).unwrap();
    setup.config(&target("mytool", &entry, "lock = true"));
    setup.px_ok(&["lock"]);
    let new_path = setup.script(new, &version(2), 0o755);
    fs::remove_file(&entry).unwrap();
    symlink(Path::new("..").join(new), &entry).unwrap();
    retire(setup);
    (old, new_path)
}

/// Remove the old version's directory as a whole, as `brew upgrade` does.
fn uninstalled(setup: &Setup) {
    fs::remove_dir_all(setup.at("Cellar/mytool/1.0.0")).unwrap();
}

/// What is at `path`: whether it is a file, and its content.
fn left_at(path: &Path) -> (Option<bool>, Option<Vec<u8>>) {
    let kind = fs::symlink_metadata(path).map(|meta| meta.is_file());
    (kind.ok(), fs::read(path).ok())
}

/// `px lock` after `brewed` locks `new` and forgets the old path without a
/// word; `gone` (where the old version was) is left as it is.
#[track_caller]
fn assert_moved_on(setup: &Setup, new: &Path, gone: &Path) {
    let left = left_at(gone);
    let shadow = setup.shadow();
    let locked = format!(
        "px: {} is up to date\npx: locked `mytool`: {}\n",
        shadow.display(),
        new.display()
    );
    assert_eq!(setup.px_ok(&["lock"]), locked);
    assert_eq!(
        fs::read_to_string(new).unwrap(),
        stub(&setup.px_link(), new)
    );
    assert_eq!(fs::read_to_string(orig_of(new)).unwrap(), version(2));
    assert_eq!(names(new.parent().unwrap()), [".px-orig.mytool", "mytool"]);
    let files = serde_json::json!({ new.to_str().unwrap(): "mytool" });
    assert_eq!(setup.record()["files"], files);
    // Nothing left to clean up next time.
    let again = format!(
        "px: {} is up to date\npx: `mytool` is already locked: {}\n",
        shadow.display(),
        new.display()
    );
    assert_eq!(setup.px_ok(&["lock"]), again);
    assert_eq!(setup.record()["files"], files);
    assert_eq!(left_at(gone), left);
}

#[test]
fn lock_after_an_upgrade_that_removed_the_old_directory_forgets_the_old_path() {
    let setup = Setup::new("brew-lock");
    let (_, new) = brewed(&setup, BREWED, uninstalled);
    assert_moved_on(&setup, &new, &setup.at("Cellar/mytool/1.0.0"));
}

#[test]
fn an_old_path_under_a_file_or_a_removed_ancestor_is_forgotten_too() {
    // A file where the old version's directory was.
    let replaced = |setup: &Setup| {
        uninstalled(setup);
        fs::write(setup.at("Cellar/mytool/1.0.0"), "").unwrap();
    };
    // The whole `Cellar/mytool`, the new version installed elsewhere.
    let pruned = |setup: &Setup| fs::remove_dir_all(setup.at("Cellar/mytool")).unwrap();
    for (new, retire, gone) in [
        (BREWED, replaced as fn(&Setup), "Cellar/mytool/1.0.0"),
        ("opt/mytool/1.1.0/bin/mytool", pruned, "Cellar/mytool"),
    ] {
        let setup = Setup::new("brew-elsewhere");
        let (_, new) = brewed(&setup, new, retire);
        let gone = setup.at(gone);
        let left = left_at(&gone);
        assert_moved_on(&setup, &new, &gone);
        let unlocked = format!("px: unlocked {}\n", new.display());
        assert_eq!(setup.px_ok(&["unlock"]), unlocked);
        assert_eq!(fs::read_to_string(&new).unwrap(), version(2));
        assert_eq!(setup.record()["files"], serde_json::json!({}));
        assert_eq!(left_at(&gone), left);
    }
}

#[test]
fn unlock_forgets_an_old_path_whose_directory_was_removed() {
    let gone = |setup: &Setup| setup.at("Cellar/mytool/1.0.0");
    // Before the new version was locked: the record holds the vanished path only.
    for (unlock, said) in [
        (&["unlock"][..], "px: nothing is locked\n"),
        (&["unlock", "mytool"], "px: `mytool` is not locked\n"),
    ] {
        let setup = Setup::new("brew-unlock-old");
        let (old, new) = brewed(&setup, BREWED, uninstalled);
        let files = serde_json::json!({ old.to_str().unwrap(): "mytool" });
        assert_eq!(setup.record()["files"], files);
        assert_eq!(setup.px_ok(unlock), said, "{unlock:?}");
        assert_eq!(fs::read_to_string(&new).unwrap(), version(2));
        assert_eq!(names(new.parent().unwrap()), ["mytool"]);
        assert_eq!(setup.record()["files"], serde_json::json!({}));
        assert!(fs::symlink_metadata(gone(&setup)).is_err());
    }
    // After: old and new path, as the failed `px lock` of px 0.3.0 left them.
    for unlock in [&["unlock"][..], &["unlock", "mytool"]] {
        let setup = Setup::new("brew-unlock");
        let (old, new) = brewed(&setup, BREWED, uninstalled);
        run(&mut setup.px(&["lock"]));
        setup.remember(&old, "mytool");
        let record = setup.record();
        let mut files: Vec<_> = record["files"].as_object().unwrap().keys().collect();
        files.sort();
        assert_eq!(files, [old.to_str().unwrap(), new.to_str().unwrap()]);
        let unlocked = format!("px: unlocked {}\n", new.display());
        assert_eq!(setup.px_ok(unlock), unlocked, "{unlock:?}");
        assert_eq!(fs::read_to_string(&new).unwrap(), version(2));
        assert_eq!(names(new.parent().unwrap()), ["mytool"]);
        assert_eq!(setup.record()["files"], serde_json::json!({}));
        assert!(fs::symlink_metadata(gone(&setup)).is_err());
    }
}

/// Guard that takes every permission from a directory and gives `0755` back on drop.
struct Closed(PathBuf);

impl Closed {
    fn new(dir: PathBuf) -> Self {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        Self(dir)
    }
}

impl Drop for Closed {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
    }
}

#[test]
fn an_old_directory_px_cannot_search_is_still_an_error() {
    // SAFETY: `geteuid` cannot fail or touch memory.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("SKIPPED: root may search any directory");
        return;
    }
    let setup = Setup::new("brew-closed");
    let (old, new) = brewed(&setup, BREWED, |_| {});
    let _closed = Closed::new(setup.at("Cellar/mytool/1.0.0"));
    let stderr = quiet(&run(&mut setup.px(&["lock"])), 1);
    let locked = format!("\npx: locked `mytool`: {}\n", new.display());
    assert!(stderr.contains(&locked), "{stderr}");
    let old_text = old.to_str().unwrap();
    let failed = stderr
        .lines()
        .find(|line| line.starts_with("px: cannot ") && line.contains(old_text));
    assert!(
        failed.is_some_and(|line| line.ends_with("Permission denied (os error 13)")),
        "{stderr}"
    );
    assert_eq!(setup.record()["files"][old_text], "mytool");
}

// ---------------------------------------------------------- px's own mtime

/// `px sync` moves px's mtime to the newest `max(mtime, ctime)` among the
/// programs of all targets, whatever their `shadow` and `lock`, to the
/// nanosecond; a `bin` that is a symlink counts by the program it leads to. A
/// target whose program is missing or not in `PATH` is left out without a
/// word. With px there or later, nothing is written.
#[test]
fn sync_moves_px_to_the_newest_program_of_its_targets() {
    let setup = Setup::new("stamp-sync").with_own_px();
    let px = setup.px_link();
    // `bin/beta -> ../lib/beta -> ../beta/beta`, links with times of their own.
    for dir in ["bin", "lib"] {
        fs::create_dir(setup.at(dir)).unwrap();
    }
    symlink("../beta/beta", setup.at("lib/beta")).unwrap();
    symlink("../lib/beta", setup.at("bin/beta")).unwrap();
    let mut config = String::new();
    // The newest program is neither the first target's nor the last one's.
    for (name, time, extra) in [
        ("alpha", days_ahead(1, 111_111_111), ""),
        ("beta", days_ahead(3, 333_333_333), "shadow = false"),
        ("gamma", days_ahead(2, 222_222_222), "lock = true"),
    ] {
        let script = format!("#!/bin/sh\necho {name}\n");
        let real = setup.script(&format!("{name}/{name}"), &script, 0o755);
        set_mtime(&real, time);
        let bin = match name {
            "beta" => setup.at("bin/beta"),
            _ => real,
        };
        config += &target(name, &bin, extra);
    }
    config += &target("missing", Path::new("/nonexistent/x"), "");
    config += &target("unknown", Path::new("px-test-no-such-command"), "");
    setup.config(&config);

    let stderr = setup.px_ok(&["sync"]);
    let created = ["alpha", "gamma", "missing", "unknown"].map(|name| setup.created(name));
    assert_eq!(stderr, created.concat());
    // That of the program `bin/beta` leads to, which no link has.
    let newest = stamp(&setup.at("beta/beta"));
    assert_eq!(modified(&px), newest);
    let up_to_date = format!("px: {} is up to date\n", setup.shadow().display());
    assert_left_alone(&px, newest, || {
        assert_eq!(setup.px_ok(&["sync"]), up_to_date);
    });
}

/// For a locked target `px sync` follows `.px-orig.<name>`, never the stub,
/// and a stub whose program is gone leaves nothing to follow.
#[test]
fn sync_follows_the_program_of_a_locked_target_never_its_stub() {
    let setup = Setup::new("stamp-sync-locked").with_own_px();
    let px = setup.px_link();
    let real = script_target(&setup, "lock = true");
    setup.px_ok(&["lock"]);
    let program = days_ahead(1, 111_111_111);
    set_mtime(&orig_of(&real), program);
    set_mtime(&real, days_ahead(2, 222_222_222));
    let up_to_date = format!("px: {} is up to date\n", setup.shadow().display());
    for (gone, expected) in [(false, program), (true, OLD)] {
        if gone {
            fs::remove_file(orig_of(&real)).unwrap();
        }
        set_mtime(&px, OLD);
        assert_eq!(setup.px_ok(&["sync"]), up_to_date);
        assert_eq!(modified(&px), expected, "program gone: {gone}");
    }
}

/// `px doctor`, `px unlock` and `px init` leave px's times alone, however
/// new the programs of the targets are.
#[test]
fn doctor_unlock_and_init_leave_px_alone() {
    let setup = Setup::new("stamp-left-alone").with_own_px();
    let px = setup.px_link();
    let real = script_target(&setup, "lock = true");
    setup.px_ok(&["lock"]);
    set_mtime(&orig_of(&real), days_ahead(1, 111_111_111));
    // A write after this shows in the ctime.
    thread::sleep(TICK);
    let before = times(&px);
    for args in [&["doctor"][..], &["unlock"], &["init", "bash"]] {
        let output = run(&mut setup.px(args));
        let stderr = String::from_utf8_lossy(&output.stderr);
        let code = output.status.code();
        assert!(matches!(code, Some(0 | 1)), "{args:?}: {stderr}");
        assert_eq!(times(&px), before, "{args:?}");
    }
    assert_eq!(fs::read_to_string(&real).unwrap(), SCRIPT);
}

/// When `px sync` cannot make the links, px's mtime moves all the same, and
/// the command says and exits what it did before.
#[test]
fn sync_moves_px_also_when_it_cannot_make_the_links() {
    let setup = Setup::new("stamp-sync-fails").with_own_px();
    let px = setup.px_link();
    let real = setup.script("opt/mytool", "#!/bin/sh\n", 0o755);
    let in_the_way = setup.shadow().join("dir");
    fs::create_dir_all(&in_the_way).unwrap();
    let refused = format!(
        "px: cannot link `dir`: {} is not a symlink, px leaves it alone; move it away or set \
         `shadow = false` for `dir`\n",
        in_the_way.display()
    );
    let unlinkable = "px: cannot link target `a/b` to px: the name contains `/`; set \
                      `shadow = false` for it\n";
    for (other, said) in [
        (
            "dir",
            refused + &setup.created("mytool") + "px: cannot make 1 of the 2 links\n",
        ),
        ("a/b", unlinkable.to_string()),
    ] {
        let other_target = target(other, Path::new("/nonexistent/x"), "");
        setup.config(&(other_target + &target("mytool", &real, "")));
        set_mtime(&px, OLD);
        let stderr = quiet(&run(&mut setup.px(&["sync"])), 1);
        assert_eq!(stderr, said, "{other}");
        assert_eq!(modified(&px), stamp(&real), "{other}");
    }
}

/// A version put in place with an mtime older than px's, as a downgrade or an
/// archive that keeps build times leaves it, still moves px: to its ctime,
/// the time it was put in place.
#[test]
fn sync_moves_px_to_an_older_build_by_the_time_it_was_put_in_place() {
    let setup = Setup::new("stamp-downgrade").with_own_px();
    let px = setup.px_link();
    let real = setup.script("opt/mytool", &version(2), 0o755);
    setup.config(&target("mytool", &real, ""));
    setup.px_ok(&["sync"]);
    let followed = modified(&px);
    assert_eq!(followed, stamp(&real));

    // Built a day before version 2, put in place a tick after px followed it.
    thread::sleep(TICK);
    let older = setup.script("opt/mytool.new", &version(1), 0o755);
    set_mtime(&older, (followed.0 - DAY, followed.1));
    fs::rename(&older, &real).unwrap();
    let up_to_date = format!("px: {} is up to date\n", setup.shadow().display());
    assert_eq!(setup.px_ok(&["sync"]), up_to_date);
    let (built, installed) = times(&real);
    assert!(
        built < followed && followed < installed,
        "{built:?} {followed:?} {installed:?}"
    );
    assert_eq!(modified(&px), installed);
}

/// `px lock`, with names and without, moves px's mtime once it has locked: to
/// `.px-orig.<name>`, whose ctime the lock has just moved, never to its stub,
/// or to a target the run does not lock, whichever is newer. With px there or
/// later, nothing is written.
#[test]
fn lock_moves_px_to_what_it_has_locked_and_to_the_other_targets() {
    for args in [&["lock", "mytool"][..], &["lock"]] {
        let setup = Setup::new("stamp-lock").with_own_px();
        let px = setup.px_link();
        let real = setup.script("opt/mytool", "#!/bin/sh\necho mine\n", 0o755);
        let other = setup.script("other/other", "#!/bin/sh\necho other\n", 0o755);
        let config = target("mytool", &real, "lock = true") + &target("other", &other, "");
        setup.config(&config);
        let installed = stamp(&real);
        // The lock moves the ctime of the program past this one.
        thread::sleep(TICK);
        let stderr = setup.px_ok(args);
        let locked = format!("px: locked `mytool`: {}\n", real.display());
        let created = setup.created("mytool") + &setup.created("other");
        assert_eq!(stderr, created + &locked, "{args:?}");
        let orig = orig_of(&real);
        let time = stamp(&orig);
        assert!(installed < time, "{args:?}: {installed:?} {time:?}");
        assert_eq!(modified(&px), time, "{args:?}");

        // The stub newer than its program.
        let program = days_ahead(1, 111_111_111);
        set_mtime(&orig, program);
        set_mtime(&real, days_ahead(2, 222_222_222));
        let already = format!(
            "px: {} is up to date\npx: `mytool` is already locked: {}\n",
            setup.shadow().display(),
            real.display()
        );
        assert_eq!(setup.px_ok(args), already, "{args:?}");
        assert_eq!(modified(&px), program, "{args:?}");

        let newest = days_ahead(3, 333_333_333);
        set_mtime(&other, newest);
        assert_eq!(setup.px_ok(args), already, "{args:?}");
        assert_eq!(modified(&px), newest, "{args:?}");
        assert_left_alone(&px, newest, || {
            assert_eq!(setup.px_ok(args), already, "{args:?}");
        });
    }
}

/// When `px lock` has nothing to lock, or cannot lock it, px's mtime moves to
/// the programs of the other targets all the same, and the command says and
/// exits what it did before.
#[test]
fn lock_moves_px_also_when_it_locks_nothing() {
    let setup = Setup::new("stamp-lock-nothing").with_own_px();
    let px = setup.px_link();
    let real = setup.script("opt/mytool", "#!/bin/sh\n", 0o755);
    let mytool = target("mytool", &real, "");
    let missing = target("missing", Path::new("/nonexistent/x"), "lock = true");
    let cannot = "px: cannot lock `missing`: cannot execute /nonexistent/x: No such file or \
                  directory (os error 2)\n";
    for (config, code, said) in [
        (
            mytool.clone(),
            0,
            setup.created("mytool") + "px: no target has `lock = true`, nothing to lock\n",
        ),
        (missing + &mytool, 1, setup.created("missing") + cannot),
    ] {
        setup.config(&config);
        set_mtime(&px, OLD);
        let stderr = quiet(&run(&mut setup.px(&["lock"])), code);
        assert_eq!(stderr, said);
        assert_eq!(modified(&px), stamp(&real), "{said}");
    }
}

/// When an upgrade has replaced the stub, `px lock` locks the new version
/// again and moves px's mtime to it: to the ctime the lock has just given
/// `.px-orig.<name>`, though the version was built long before.
#[test]
fn lock_after_an_upgrade_moves_px_to_the_version_it_locked_again() {
    let setup = Setup::new("stamp-relock").with_own_px();
    let px = setup.px_link();
    let (real, _) = upgraded(&setup);
    set_mtime(&real, OLD);
    let installed = stamp(&real);
    // The lock moves the ctime of the new version past this one.
    thread::sleep(TICK);
    let stderr = setup.px_ok(&["lock", "mytool"]);
    let again = format!(
        "px: locked `mytool` again, a new version had replaced its stub: {}\n",
        real.display()
    );
    assert!(stderr.ends_with(&again), "{stderr}");
    let locked = stamp(&orig_of(&real));
    assert!(installed < locked, "{installed:?} {locked:?}");
    assert_eq!(modified(&px), locked);
}

/// The `which` questions the manager of `shims_with` was asked since the last
/// call, in byte order; forgets them.
fn questions(setup: &Setup) -> Vec<String> {
    let asked = setup.at("asked");
    let text = fs::read_to_string(&asked).unwrap_or_default();
    let _ = fs::remove_file(&asked);
    let mut questions: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("which "))
        .map(String::from)
        .collect();
    questions.sort();
    questions
}

/// Behind the shims of a version manager px's mtime follows the programs the
/// manager names, never a shim, and for a locked program `.px-orig.<name>`,
/// never the stub. `px sync` asks the manager once for each target, and so
/// does `px lock`, which does not ask again about what it has locked.
#[test]
fn px_follows_the_programs_behind_shims_and_asks_their_manager_once() {
    for args in [&["lock", "mytool"][..], &["lock"]] {
        let setup = Setup::new("stamp-shims").with_own_px();
        let px = setup.px_link();
        let mytool = setup.script("versions/1.0/bin/mytool", &version(1), 0o755);
        let other = setup.script("versions/2.0/bin/other", &version(2), 0o755);
        let body = format!(
            "case $2 in\nmytool) printf '%s\\n' {} ;;\nother) printf '%s\\n' {} ;;\n\
             *) exit 1 ;;\nesac\n",
            sh_quote(&mytool),
            sh_quote(&other)
        );
        let shim = shims_with(&setup, &body);
        let other_shim = setup.at("shims/other");
        let config = target("mytool", &shim, "lock = true") + &target("other", &other_shim, "");
        setup.config(&config);
        // Newer than any program, so that px would show it had it followed a shim.
        for shim in [&shim, &other_shim] {
            set_mtime(shim, days_ahead(4, 444_444_444));
        }
        let program = days_ahead(1, 111_111_111);
        set_mtime(&mytool, program);
        let once = ["which mytool", "which other"];

        setup.px_ok(&["sync"]);
        assert_eq!(modified(&px), program, "{args:?}");
        assert_eq!(questions(&setup), once, "{args:?}");

        set_mtime(&px, OLD);
        let stderr = setup.px_ok(args);
        let locked = format!("px: locked `mytool`: {}\n", mytool.display());
        assert!(stderr.ends_with(&locked), "{args:?}: {stderr}");
        // `.px-orig.mytool` has kept the program's mtime.
        assert_eq!(modified(&px), program, "{args:?}");
        assert_eq!(questions(&setup), once, "{args:?}");

        // The stub newer still, and the program of the target the run does
        // not lock newer than that of `mytool`.
        set_mtime(&mytool, days_ahead(3, 333_333_333));
        let newest = days_ahead(2, 222_222_222);
        set_mtime(&other, newest);
        setup.px_ok(args);
        assert_eq!(modified(&px), newest, "{args:?}");
        assert_eq!(questions(&setup), once, "{args:?}");
    }
}

/// `px sync`, and `px lock` for the targets it does not lock, give the version
/// managers of all those targets 5 s in all, and say nothing about one that
/// did not answer.
#[test]
fn sync_and_lock_give_managers_that_do_not_answer_5s_in_all_and_say_nothing() {
    // Both at once: each takes the 5 s.
    let running = ["sync", "lock"].map(|command| {
        let setup = Setup::new(&format!("stamp-limit-{command}"));
        let shim = shims_with(&setup, "exec sleep 30\n");
        let other = setup.at("shims/other");
        setup.config(&(target("mytool", &shim, "") + &target("other", &other, "")));
        let started = Instant::now();
        let running = start(&mut setup.px(&[command]), b"");
        (setup, command, started, running)
    });
    for (setup, command, started, running) in running {
        let output = running.finish();
        let took = started.elapsed();
        assert!(
            took >= Duration::from_secs(5) && took < Duration::from_secs(9),
            "{command}: {took:?}"
        );
        let mut said = setup.created("mytool") + &setup.created("other");
        if command == "lock" {
            said += "px: no target has `lock = true`, nothing to lock\n";
        }
        assert_eq!(quiet(&output, 0), said, "{command}");
    }
}

/// When px may not change its own mtime, `px sync` and `px lock` still do
/// all the rest, and say and exit what they do otherwise.
#[test]
fn sync_and_lock_go_on_when_px_may_not_change_its_mtime() {
    let setup = Setup::new("stamp-refused").with_own_px();
    let real = script_target(&setup, "lock = true");
    let locked = format!(
        "px: {} is up to date\npx: locked `mytool`: {}\n",
        setup.shadow().display(),
        real.display()
    );
    for (args, said) in [
        (&["sync"][..], setup.created("mytool")),
        (&["lock", "mytool"], locked),
    ] {
        let Some(mut command) = setup.px_without_utimensat(args) else {
            eprintln!("SKIPPED: this process is in a sandbox, and macOS does not nest them");
            return;
        };
        assert_eq!(quiet(&run(&mut command), 0), said, "{args:?}");
        assert_eq!(modified(&setup.px_link()), OLD, "{args:?}");
    }
    let stub_of_px = stub(&setup.px_link(), &real);
    assert_eq!(fs::read_to_string(&real).unwrap(), stub_of_px);
}

// ------------------------------------------------------------------ doctor

/// Run `px doctor` with `PATH = path`, assert empty stderr, and return `(stdout, exit_code)`.
fn doctor(setup: &Setup, path: &OsStr) -> (String, i32) {
    let output = run(setup.px(&["doctor"]).env("PATH", path));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr, "");
    let report = String::from_utf8(output.stdout).unwrap();
    (report, output.status.code().unwrap())
}

/// Replace the machine-dependent `sandbox` row with `  sandbox     <machine>`
/// and report whether that row was `FAIL`.
#[track_caller]
fn without_sandbox(report: &str) -> (String, bool) {
    let mut failed = None;
    let lines: Vec<String> = report
        .split_inclusive('\n')
        .map(|line| match line.strip_prefix("  sandbox     ") {
            Some(rest) => {
                let (level, detail) = rest.split_at(6);
                assert!(
                    ["OK    ", "WARN  ", "FAIL  "].contains(&level) && detail.len() > 1,
                    "{line}"
                );
                failed = Some(level == "FAIL  ");
                "  sandbox     <machine>\n".to_string()
            }
            None => line.to_string(),
        })
        .collect();
    let failed = failed.unwrap_or_else(|| panic!("no sandbox row: {report}"));
    (lines.concat(), failed)
}

/// Build a `PATH` with `before` followed by the shadow dir and `tools/`.
fn doctor_path(setup: &Setup, before: &[PathBuf]) -> OsString {
    let mut dirs = before.to_vec();
    dirs.extend([setup.shadow(), setup.at("tools")]);
    std::env::join_paths(dirs).unwrap()
}

/// Set up a healthy locked target (`bin/mytool -> ../opt/mytool`), a `0600`
/// config with a node, and an executable `~/.local/bin/mihomo`.
fn healthy(setup: &Setup) -> PathBuf {
    let real = setup.script("opt/mytool", "#!/bin/sh\necho mine\n", 0o755);
    fs::create_dir(setup.at("bin")).unwrap();
    let entry = setup.at("bin/mytool");
    symlink("../opt/mytool", &entry).unwrap();
    let config = "default_node = \"a\"\n[nodes]\na = \"anytls://secret@example.com\"\n";
    setup.config(&(config.to_string() + &target("mytool", &entry, "lock = true")));
    // `px doctor` checks only that `mihomo` is an executable file.
    fs::create_dir_all(setup.at("home/.local/bin")).unwrap();
    let mihomo = setup.at("home/.local/bin/mihomo");
    fs::write(&mihomo, "").unwrap();
    fs::set_permissions(&mihomo, fs::Permissions::from_mode(0o755)).unwrap();
    setup.px_ok(&["lock"]);
    real
}

/// Expected `px doctor` report for `healthy` with custom row values.
fn healthy_report(
    setup: &Setup,
    shadow_dir: &str,
    shadow: &str,
    file_lock: &str,
    duplicates: &str,
) -> String {
    let real = setup.at("opt/mytool");
    format!(
        "[core]
  config      OK    {config} (mode 0600, default_node: a)
  shadow_dir  {shadow_dir}
  mihomo      OK    {mihomo}
  sandbox     <machine>
  ssh/ts      OK    allow_ssh=true, allow_tailscale=true

[target: mytool]
  shadow      {shadow}
  real_bin    OK    {entry} -> {real}
  file_lock   {file_lock}
  duplicates  {duplicates}
",
        config = setup.at("config.toml").display(),
        mihomo = setup.at("home/.local/bin/mihomo").display(),
        entry = setup.at("bin/mytool").display(),
        real = real.display(),
    )
}

#[test]
fn doctor_reports_a_healthy_setup_on_stdout() {
    let setup = Setup::new("doctor-healthy");
    healthy(&setup);
    let (report, code) = doctor(&setup, &doctor_path(&setup, &[]));
    let (report, sandbox_failed) = without_sandbox(&report);
    let shadow = setup.shadow();
    let expected = healthy_report(
        &setup,
        &format!("OK    PATH[0] is {}", shadow.display()),
        &format!("OK    PATH[0] {} -> px", shadow.join("mytool").display()),
        "OK    locked (stub -> .px-orig.mytool)",
        "NONE  no other `mytool` in PATH",
    );
    assert_eq!(report, expected);
    assert!(!report.contains("secret"));
    assert_eq!(code, i32::from(sandbox_failed));
}

#[test]
fn doctor_fails_a_target_another_program_has_taken_over_in_path() {
    let setup = Setup::new("doctor-taken");
    healthy(&setup);
    let other = setup.script("other/mytool", "#!/bin/sh\necho other\n", 0o755);
    let path = doctor_path(&setup, &[setup.at("other")]);
    let (report, code) = doctor(&setup, &path);
    let shadow = setup.shadow();
    let expected = healthy_report(
        &setup,
        &format!(
            "WARN  {} is PATH[1], not PATH[0]; add `eval \"$(px init <shell>)\"` to the \
             shell's startup file (fish: `px init fish | source`)",
            shadow.display()
        ),
        &format!(
            "FAIL  PATH[0] {} is not px; run `px sync` and load `px init <shell>` from the \
             shell's startup file",
            other.display()
        ),
        "OK    locked (stub -> .px-orig.mytool)",
        &format!("WARN  {} (not locked)", other.display()),
    );
    assert_eq!(without_sandbox(&report).0, expected);
    assert_eq!(code, 1);
}

#[test]
fn doctor_fails_a_lock_an_upgrade_has_replaced() {
    let setup = Setup::new("doctor-upgraded");
    let real = healthy(&setup);
    let new = setup.script("opt/mytool.new", "#!/bin/sh\necho v2\n", 0o755);
    fs::rename(new, &real).unwrap();
    let (report, code) = doctor(&setup, &doctor_path(&setup, &[]));
    assert!(
        report.contains("\n  file_lock   FAIL  not locked; run `px lock mytool`\n"),
        "{report}"
    );
    assert_eq!(code, 1);
}

#[test]
fn doctor_fails_a_damaged_lock() {
    let setup = Setup::new("doctor-damaged");
    let real = healthy(&setup);
    fs::remove_file(orig_of(&real)).unwrap();
    let (report, code) = doctor(&setup, &doctor_path(&setup, &[]));
    let line = format!(
        "\n  file_lock   FAIL  {} is a stub, but its .px-orig.mytool is gone",
        real.display()
    );
    assert!(report.contains(&line), "{report}");
    assert_eq!(code, 1);
}

#[test]
fn doctor_points_at_the_program_of_a_deleted_stub() {
    let setup = Setup::new("doctor-stub-gone");
    let real = healthy(&setup);
    let program = (ino(&orig_of(&real)), fs::read(orig_of(&real)).unwrap());
    fs::remove_file(&real).unwrap();
    let (report, code) = doctor(&setup, &doctor_path(&setup, &[]));
    let line = format!(
        "\n  file_lock   FAIL  the stub is gone, its program is at {}; `px unlock mytool` puts \
         it back\n",
        orig_of(&real).display()
    );
    assert!(report.contains(&line), "{report}");
    assert_eq!(code, 1);
    // The advice works.
    setup.px_ok(&["unlock", "mytool"]);
    assert_eq!((ino(&real), fs::read(&real).unwrap()), program);
}

#[test]
fn doctor_warns_about_a_shared_program_that_shadow_still_protects() {
    let setup = Setup::new("doctor-shared");
    let real = healthy(&setup);
    setup.px_ok(&["unlock"]);
    fs::hard_link(&real, setup.at("opt/alias")).unwrap();
    let (report, code) = doctor(&setup, &doctor_path(&setup, &[]));
    let (report, sandbox_failed) = without_sandbox(&report);
    let line = "\n  file_lock   WARN  skipped: shared by several commands (`alias` is the same \
                file) and no single program was found behind it\n";
    assert!(report.contains(line), "{report}");
    assert!(!report.contains("FAIL"), "{report}");
    assert_eq!(code, i32::from(sandbox_failed));
}

#[test]
fn doctor_warns_about_nodes_in_a_config_others_can_read() {
    let setup = Setup::new("doctor-mode");
    setup.config("[nodes]\na = \"anytls://secret@example.com\"\n");
    let config = setup.at("config.toml");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
    let (report, code) = doctor(&setup, &doctor_path(&setup, &[]));
    let line = format!(
        "[core]\n  config      WARN  {config} has mode 0644 and holds the links of `[nodes]`; \
         run `chmod 600 {config}`\n",
        config = config.display()
    );
    assert!(report.starts_with(&line), "{report}");
    assert!(!report.contains("secret"), "{report}");
    let (_, sandbox_failed) = without_sandbox(&report);
    assert_eq!(code, i32::from(sandbox_failed));
}

#[test]
fn doctor_warns_about_a_missing_mihomo_and_downloads_nothing() {
    let setup = Setup::new("doctor-mihomo");
    // Put a canary `curl` in `PATH` to catch any unexpected download attempt.
    let tried = setup.at("curl-was-run");
    let curl = format!("#!/bin/sh\n: > {}\nexit 1\n", sh_quote(&tried));
    setup.script("sys/curl", &curl, 0o755);
    let started = Instant::now();
    let (report, _) = doctor(&setup, &doctor_path(&setup, &[setup.at("sys")]));
    assert!(
        report.contains("\n  mihomo      WARN  not installed; px downloads it on first run\n"),
        "{report}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!tried.exists());
    assert_eq!(names(&setup.at("home")), Vec::<String>::new());

    // `PATH` comes before `~/.local/bin`.
    for dir in ["home/.local/bin", "sys"] {
        setup.script(&format!("{dir}/mihomo"), "", 0o755);
    }
    let (report, _) = doctor(&setup, &doctor_path(&setup, &[setup.at("sys")]));
    let line = format!(
        "\n  mihomo      OK    {}\n",
        setup.at("sys/mihomo").display()
    );
    assert!(report.contains(&line), "{report}");
}

#[test]
fn doctor_follows_a_shim_through_its_version_manager() {
    let setup = Setup::new("doctor-shim");
    let real = setup.script("versions/1.0/bin/mytool", "#!/bin/sh\n", 0o755);
    let entry = shims(&setup, real.to_str().unwrap());
    setup.px_ok(&["lock"]);
    let (report, _) = doctor(&setup, &doctor_path(&setup, &[]));
    let real_bin = format!(
        "\n  real_bin    OK    {} -> {}\n",
        entry.display(),
        real.display()
    );
    assert!(report.contains(&real_bin), "{report}");
    let file_lock = "\n  file_lock   OK    locked (stub -> .px-orig.mytool)\n";
    assert!(report.contains(file_lock), "{report}");
    // Probed once during `px lock` and once during `px doctor`.
    let asked = fs::read_to_string(setup.at("asked")).unwrap();
    assert_eq!(asked.matches("which mytool\n").count(), 2, "{asked}");
}

#[test]
fn doctor_fails_another_program_in_the_shadow_directory_and_warns_about_another_px() {
    let setup = Setup::new("doctor-shadow-entries");
    let real = setup.script("opt/mytool", "#!/bin/sh\n", 0o755);
    setup.config(&target("mytool", &real, ""));
    let other_px = setup.script("old/px", "#!/bin/sh\n", 0o755);
    let program = setup.script("other/program", "#!/bin/sh\n", 0o755);
    let link = setup.shadow().join("mytool");
    let at = format!("PATH[0] {}", link.display());
    let file = format!("FAIL  {at} is not px and not a symlink; move it away and run `px sync`");
    let elsewhere = format!("FAIL  {at} is not px; run `px sync`");
    let another = format!(
        "WARN  {at} -> {}, another px; run `px sync`",
        other_px.display()
    );
    for (entry, row) in [("file", file), ("program", elsewhere), ("px", another)] {
        match entry {
            "file" => drop(setup.script("data/px/bin/mytool", "#!/bin/sh\n", 0o755)),
            "program" => symlink(&program, &link).unwrap(),
            _ => symlink(&other_px, &link).unwrap(),
        }
        let (report, code) = doctor(&setup, &doctor_path(&setup, &[]));
        let line = format!("\n  shadow      {row}\n");
        assert!(report.contains(&line), "{report}");
        let failed = row.starts_with("FAIL") || without_sandbox(&report).1;
        assert_eq!(code, i32::from(failed), "{report}");
        fs::remove_file(&link).unwrap();
    }
}

#[test]
fn doctor_changes_nothing_on_disk() {
    let setup = Setup::new("doctor-read-only");
    let real = script_target(&setup, "lock = true");
    setup.script("other/mytool", SCRIPT, 0o755);
    let path = doctor_path(&setup, &[setup.at("other")]);
    let unchanged = || {
        let before = tree(&setup.root);
        let (report, code) = doctor(&setup, &path);
        assert!(report.contains("\n[target: mytool]\n"), "{report}");
        assert_eq!(code, 1);
        assert_eq!(tree(&setup.root), before);
    };
    // Check four states: unlocked, locked, upgraded over stub, and damaged.
    unchanged();
    setup.px_ok(&["lock"]);
    unchanged();
    let new = setup.script("opt/mytool.new", SCRIPT, 0o755);
    fs::rename(new, &real).unwrap();
    unchanged();
    setup.px_ok(&["lock"]);
    fs::remove_file(orig_of(&real)).unwrap();
    unchanged();
}

// --------------------------------------------------------------- the rest

#[test]
fn odd_paths_are_quoted_in_the_stub() {
    let setup = Setup::new("odd-paths");
    let tools = setup.at("it's px");
    fs::create_dir(&tools).unwrap();
    let px = tools.join("px");
    symlink(PX, &px).unwrap();
    let path = std::env::join_paths([setup.shadow(), tools, "/usr/bin".into(), "/bin".into()]);
    let path = path.unwrap();
    let real = setup.script("a \"b\" $c\\d/it's mytool", SCRIPT, 0o755);
    fs::write(real.with_file_name("beside.txt"), BESIDE).unwrap();
    setup.config(&target("mytool", &real, ""));
    quiet(&run(setup.px(&["lock", "mytool"]).env("PATH", &path)), 0);
    assert_eq!(fs::read_to_string(&real).unwrap(), stub(&px, &real));

    let expected = script_output(&orig_of(&real), &ARGS);
    assert_prints(&run(setup.confined(&real).args(ARGS)), &expected);
    let output = run(setup.command(&real).args(ARGS));
    assert_gated(&output, &real, |output| assert_prints(output, &expected));
    quiet(&run(setup.px(&["unlock", "mytool"]).env("PATH", &path)), 0);
    assert_eq!(fs::read_to_string(&real).unwrap(), SCRIPT);
}

#[test]
fn a_bare_name_is_locked_where_path_finds_it_past_px_and_its_links() {
    let setup = Setup::new("bare-name");
    let real = setup.script("bin/mytool", SCRIPT, 0o755);
    // Place a symlink to `px` earlier in `PATH` (outside the shadow dir) to check that lookup skips it.
    fs::create_dir(setup.at("first")).unwrap();
    symlink(PX, setup.at("first/mytool")).unwrap();
    setup.config(&target("mytool", Path::new("mytool"), ""));
    let mut dirs = vec![setup.shadow(), setup.at("first"), setup.at("tools")];
    dirs.extend([setup.at("bin"), "/usr/bin".into(), "/bin".into()]);
    let path = std::env::join_paths(dirs).unwrap();
    let stderr = quiet(&run(setup.px(&["lock", "mytool"]).env("PATH", &path)), 0);
    assert!(
        stderr.ends_with(&format!("px: locked `mytool`: {}\n", real.display())),
        "{stderr}"
    );
    assert!(setup.shadow().join("mytool").is_symlink());
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );
}

#[test]
fn a_relative_bin_is_found_from_the_current_directory() {
    let setup = Setup::new("relative-bin");
    let real = setup.script("opt/mytool", SCRIPT, 0o755);
    setup.config(&target("mytool", Path::new("opt/mytool"), ""));
    let mut elsewhere = setup.px(&["lock", "mytool"]);
    let stderr = quiet(&run(elsewhere.current_dir(setup.at("home"))), 1);
    assert!(
        stderr.ends_with(
            "px: cannot lock `mytool`: cannot execute opt/mytool: No such file or directory \
             (os error 2)\n"
        ),
        "{stderr}"
    );
    let stderr = setup.px_ok(&["lock", "mytool"]);
    assert!(
        stderr.ends_with(&format!("px: locked `mytool`: {}\n", real.display())),
        "{stderr}"
    );
}

#[test]
fn px_does_not_lock_itself() {
    let setup = Setup::new("lock-px");
    fs::create_dir(setup.at("bin")).unwrap();
    let link = setup.at("bin/mytool");
    symlink(PX, &link).unwrap();
    setup.config(&target("mytool", &link, "lock = true"));
    setup.px_ok(&["sync"]);
    let before = tree(&setup.root);
    let stderr = quiet(&run(&mut setup.px(&["lock"])), 1);
    let refused = format!(
        "px: cannot lock `mytool`: target binary {} is px itself; set `bin` to the real program\n",
        link.display()
    );
    let up_to_date = format!("px: {} is up to date\n", setup.shadow().display());
    assert_eq!(stderr, up_to_date + &refused);
    assert_eq!(tree(&setup.root), before);
}

#[test]
fn an_original_name_px_did_not_make_stops_the_lock_and_is_no_lock() {
    let setup = Setup::new("strange-orig");
    let real = script_target(&setup, "lock = true");
    fs::create_dir(orig_of(&real)).unwrap();
    setup.px_ok(&["sync"]);
    let before = tree(&setup.at("opt"));
    let stderr = quiet(&run(&mut setup.px(&["lock", "mytool"])), 1);
    assert!(
        stderr.ends_with(&format!(
            "px: cannot lock `mytool`: {} is in the way and was not made by px; move it \
             elsewhere\n",
            orig_of(&real).display()
        )),
        "{stderr}"
    );
    assert_eq!(tree(&setup.at("opt")), before);
    assert_eq!(setup.record()["files"], serde_json::json!({}));
    // `.px-orig.mytool` was not created by px, so `px unlock` treats the target as unlocked.
    assert_eq!(setup.px_ok(&["unlock"]), "px: nothing is locked\n");
    assert_eq!(
        setup.px_ok(&["unlock", "mytool"]),
        "px: `mytool` is not locked\n"
    );
    assert_eq!(tree(&setup.at("opt")), before);
}

#[test]
fn a_stub_whose_px_is_gone_fails_until_px_lock_renews_it() {
    let setup = Setup::new("px-gone");
    let real = script_target(&setup, "");
    setup.px_ok(&["lock", "mytool"]);
    fs::remove_file(setup.px_link()).unwrap();
    let output = run(setup.command(&real).arg("x"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    // POSIX shells exit 127 (bash/dash) or 126 (macOS `/bin/sh`) when an `exec` target is missing.
    assert!(
        matches!(output.status.code(), Some(126 | 127)),
        "{:?}: {stderr}",
        output.status
    );
    assert_eq!(output.stdout, b"");
    assert!(
        stderr.contains(setup.px_link().to_str().unwrap()),
        "{stderr}"
    );

    // With `px` absent from `PATH`, `px lock` writes `current_exe()` into the renewed stub.
    let stderr = setup.px_ok(&["lock", "mytool"]);
    assert!(
        stderr.ends_with(&format!(
            "px: renewed the stub of `mytool`: {}\n",
            real.display()
        )),
        "{stderr}"
    );
    let text = fs::read_to_string(&real).unwrap();
    let px = text
        .strip_prefix("#!/bin/sh\n# px-lock-v1\nexec '")
        .and_then(|rest| rest.split_once("' __locked "))
        .map(|(px, _)| PathBuf::from(px))
        .unwrap_or_else(|| panic!("{text}"));
    assert_eq!(text, stub(&px, &real));
    assert_eq!(
        px.canonicalize().unwrap(),
        Path::new(PX).canonicalize().unwrap()
    );
    let expected = script_output(&orig_of(&real), &["x"]);
    assert_prints(&run(setup.confined(&real).arg("x")), &expected);
}

#[test]
fn a_stub_of_a_px_that_is_gone_or_another_is_renewed_and_doctor_says_so() {
    for other in ["gone", "another"] {
        let setup = Setup::new("stub-other-px");
        let real = healthy(&setup);
        let orig = ino(&orig_of(&real));
        let old = setup.at("old/px");
        if other == "another" {
            setup.script("old/px", "#!/bin/sh\n", 0o755);
        }
        let outdated = || write_program(&real, &stub(&old, &real), 0o755);
        outdated();
        let path = doctor_path(&setup, &[]);
        let (report, code) = doctor(&setup, &path);
        let warn = "\n  file_lock   WARN  locked, but the stub runs a px that is gone or another \
                    one; the next start through px or `px lock mytool` renews it\n";
        assert!(report.contains(warn), "{other}: {report}");
        assert_eq!(code, i32::from(without_sandbox(&report).1), "{report}");

        // With `lock = false`, starting the target does not auto-renew an outdated stub.
        let config = fs::read_to_string(setup.at("config.toml")).unwrap();
        setup.config(&config.replace("lock = true", "lock = false"));
        let (report, code) = doctor(&setup, &path);
        let fail = "\n  file_lock   FAIL  `lock = false`, but locked by a stub that runs a px that \
                    is gone or another one, and nothing renews it; run `px lock mytool` or \
                    `px unlock mytool`\n";
        assert!(report.contains(fail), "{other}: {report}");
        assert_eq!(code, 1);

        let stderr = setup.px_ok(&["lock", "mytool"]);
        let renewed = format!("px: renewed the stub of `mytool`: {}\n", real.display());
        assert!(stderr.ends_with(&renewed), "{other}: {stderr}");
        assert_eq!(
            fs::read_to_string(&real).unwrap(),
            stub(&setup.px_link(), &real)
        );
        assert_eq!(ino(&orig_of(&real)), orig);
        setup.config(&config);
        let (report, _) = doctor(&setup, &path);
        let ok = "\n  file_lock   OK    locked (stub -> .px-orig.mytool)\n";
        assert!(report.contains(ok), "{other}: {report}");

        // `px unlock` still restores a target whose stub points to a missing or different `px`.
        outdated();
        let stderr = setup.px_ok(&["unlock", "mytool"]);
        assert_eq!(stderr, format!("px: unlocked {}\n", real.display()));
        assert_eq!(fs::read_to_string(&real).unwrap(), "#!/bin/sh\necho mine\n");
    }
}

#[test]
fn a_stub_of_this_px_under_another_path_is_left_alone() {
    let setup = Setup::new("stub-same-px");
    let real = script_target(&setup, "lock = true");
    // Without `tools` in `PATH`, `px` records its own executable path in the stub.
    let elsewhere = std::env::join_paths([setup.shadow(), "/usr/bin".into(), "/bin".into()]);
    let elsewhere = elsewhere.unwrap();
    let already = format!("px: `mytool` is already locked: {}\n", real.display());
    for (lock_with, then) in [
        (setup.path(), &elsewhere),
        (elsewhere.clone(), &setup.path()),
    ] {
        quiet(
            &run(setup.px(&["lock", "mytool"]).env("PATH", &lock_with)),
            0,
        );
        let before = fs::read(&real).unwrap();
        let stderr = quiet(&run(setup.px(&["lock", "mytool"]).env("PATH", then)), 0);
        assert!(stderr.ends_with(&already), "{stderr}");
        assert_eq!(fs::read(&real).unwrap(), before);
        let (report, _) = doctor(&setup, then);
        let ok = "\n  file_lock   OK    locked (stub -> .px-orig.mytool)\n";
        assert!(report.contains(ok), "{report}");
        setup.px_ok(&["unlock", "mytool"]);
    }
}

#[test]
fn a_stub_needs_no_config() {
    let setup = Setup::new("stub-no-config");
    let real = script_target(&setup, "");
    setup.px_ok(&["lock", "mytool"]);
    setup.config("[targets.broken\n");
    let expected = script_output(&orig_of(&real), &["x"]);
    assert_prints(&run(setup.confined(&real).arg("x")), &expected);
    let mut direct = setup.command(&real);
    direct
        .arg("x")
        .env_remove("HOME")
        .env_remove("XDG_DATA_HOME");
    assert_gated(&run(&mut direct), &real, |output| {
        assert_prints(output, &expected)
    });
}

#[test]
fn the_hidden_command_wants_both_paths_and_a_program_to_run() {
    let setup = Setup::new("hidden");
    let stderr = quiet(&run(&mut setup.px(&["__locked", "/x"])), 1);
    assert_eq!(
        stderr,
        "px: internal command, not meant to be run by hand\n"
    );
    let missing = setup.at("opt/missing");
    let mut confined = setup.confined(Path::new(PX));
    confined.arg("__locked").args([Path::new("/x"), &missing]);
    let stderr = quiet(&run(&mut confined), 127);
    assert_eq!(
        stderr,
        format!(
            "px: cannot execute {}: No such file or directory (os error 2)\n",
            missing.display()
        )
    );
}

#[test]
fn eight_px_lock_at_once_lock_once() {
    let setup = Setup::new("concurrent-lock");
    let real = script_target(&setup, "lock = true");
    let program = ino(&real);
    // Start with no shadow directory so all 8 processes race on `shadow::sync` too.
    let running: Vec<_> = (0..8)
        .map(|_| start(&mut setup.px(&["lock", "mytool"]), b""))
        .collect();
    let (mut created, mut locked) = (0, 0);
    let link = setup.shadow().join("mytool");
    for output in finish_all(running) {
        let stderr = quiet(&output, 0);
        let lines: Vec<&str> = stderr.lines().collect();
        let [first, last] = lines[..] else {
            panic!("{stderr}");
        };
        match first
            == format!(
                "px: created {} -> {}",
                link.display(),
                setup.px_link().display()
            ) {
            true => created += 1,
            false => assert_eq!(
                first,
                format!("px: {} is up to date", setup.shadow().display())
            ),
        }
        match last == format!("px: locked `mytool`: {}", real.display()) {
            true => locked += 1,
            false => assert_eq!(
                last,
                format!("px: `mytool` is already locked: {}", real.display())
            ),
        }
    }
    assert_eq!((created, locked), (1, 1));
    assert_eq!(
        fs::read_to_string(&real).unwrap(),
        stub(&setup.px_link(), &real)
    );
    assert_eq!(ino(&orig_of(&real)), program);
    assert_eq!(
        names(&setup.at("opt")),
        [".px-orig.mytool", "beside.txt", "mytool"]
    );
}

#[test]
fn locks_and_unlocks_at_once_leave_one_whole_state() {
    let setup = Setup::new("concurrent-mixed");
    let real = script_target(&setup, "lock = true");
    let program = (ino(&real), fs::read(&real).unwrap());
    setup.px_ok(&["sync"]);
    // A concurrent `px lock` that resolved the file right before `px unlock` swapped it reports `Changed`.
    let changed = format!(
        "px: cannot lock `mytool`: {} has changed while px was looking at it; try again",
        real.display()
    );
    for _ in 0..3 {
        let running: Vec<_> = (0..8)
            .map(|index| {
                let command = if index % 2 == 0 { "lock" } else { "unlock" };
                start(&mut setup.px(&[command, "mytool"]), b"")
            })
            .collect();
        for output in finish_all(running) {
            let code = output.status.code();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            if code != Some(0) {
                assert_eq!(code, Some(1), "{stderr}");
                assert_eq!(stderr.lines().last(), Some(changed.as_str()), "{stderr}");
            }
            assert_eq!(output.stdout, b"");
        }
        let at = |path: &Path| (ino(path), fs::read(path).unwrap());
        match names(&setup.at("opt")).len() {
            2 => assert_eq!(at(&real), program),
            _ => {
                assert_eq!(at(&orig_of(&real)), program);
                assert_eq!(
                    fs::read_to_string(&real).unwrap(),
                    stub(&setup.px_link(), &real)
                );
                assert_eq!(
                    names(&setup.at("opt")),
                    [".px-orig.mytool", "beside.txt", "mytool"]
                );
            }
        }
    }
}

#[test]
fn share_links_typed_as_target_names_or_bins_are_never_printed() {
    let setup = Setup::new("share-links");
    setup.config(
        "[targets.\"anytls://secret@host\"]\nbin = \"/nonexistent/x\"\nlock = true\n\
         [targets.other]\nbin = \"anytls://secret@host/x\"\nlock = true\n",
    );
    let link = "anytls://secret@host";
    for (args, names_it) in [
        (&["sync"][..], true),
        (&["lock"], true),
        (&["lock", link], true),
        (&["lock", "other"], true),
        (&["unlock"], false),
        (&["unlock", link], true),
        (&["unlock", "other"], false),
        (&["doctor"], true),
    ] {
        let output = run(&mut setup.px(args));
        let printed = [output.stdout, output.stderr].concat();
        let printed = String::from_utf8_lossy(&printed);
        assert!(!printed.contains("secret"), "{args:?}: {printed}");
        assert_eq!(
            printed.contains("<share link>"),
            names_it,
            "{args:?}: {printed}"
        );
    }
    let stderr = quiet(&run(&mut setup.px(&["lock", link])), 1);
    let line = "px: cannot lock `<share link>`: cannot execute /nonexistent/x: No such file or \
                directory (os error 2)\n";
    assert!(stderr.ends_with(line), "{stderr}");
    let stderr = quiet(&run(&mut setup.px(&["lock", "other"])), 1);
    assert!(
        stderr.ends_with("px: cannot lock `other`: <share link>\n"),
        "{stderr}"
    );
}

#[test]
fn syncs_at_once_all_succeed() {
    let setup = Setup::new("concurrent-sync");
    let names_of_targets = ["a", "b", "c", "d", "e", "f", "g", "h"];
    let bin = Path::new("/nonexistent/x");
    let config: Vec<String> = names_of_targets
        .iter()
        .map(|name| target(name, bin, ""))
        .collect();
    setup.config(&config.concat());
    // Alternate between an empty data dir (even rounds) and stale links to another `px` (odd rounds).
    let other_px = setup.script("old/px", "#!/bin/sh\n", 0o755);
    for round in 0..24 {
        match round % 2 {
            0 => drop(fs::remove_dir_all(setup.at("data/px"))),
            _ => {
                for name in names_of_targets {
                    let link = setup.shadow().join(name);
                    fs::remove_file(&link).unwrap();
                    symlink(&other_px, &link).unwrap();
                }
            }
        }
        let running: Vec<_> = (0..10)
            .map(|_| start(&mut setup.px(&["sync"]), b""))
            .collect();
        for output in finish_all(running) {
            quiet(&output, 0);
        }
        assert_eq!(names(&setup.shadow()), names_of_targets, "round {round}");
        for name in names_of_targets {
            let link = fs::read_link(setup.shadow().join(name)).unwrap();
            assert_eq!(link, setup.px_link(), "round {round}");
        }
    }
}

fn version(number: usize) -> String {
    format!("#!/bin/sh\necho v{number}\n")
}

/// Sets an `AtomicBool` on drop so background threads stop even on panic.
struct Raise<'a>(&'a AtomicBool);

impl Drop for Raise<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Stress-test concurrent `px lock`, `px unlock`, and rapid atomic package
/// upgrades (`rename` over `real`). Invariants:
/// - `real` is never transiently absent (`ENOENT`);
/// - every `px` exits 0 or exits 1 with `has changed ...; try again`;
/// - after each round, the newest version sits either at `real` (with at most
///   an older backup at `.px-orig.mytool`) or at `.px-orig.mytool` behind a valid stub.
#[test]
fn locks_unlocks_and_upgrades_at_once_never_lose_the_newest_version() {
    const VERSIONS: usize = 60;
    let setup = Setup::new("exchange");
    let real = setup.script("opt/mytool", &version(0), 0o755);
    let orig = orig_of(&real);
    setup.config(&target("mytool", &real, "lock = true"));
    setup.px_ok(&["sync"]);
    let missing = AtomicUsize::new(0);
    let done = AtomicBool::new(false);
    let mut newest = 0;
    thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                if fs::symlink_metadata(&real).is_err() {
                    missing.fetch_add(1, Ordering::Relaxed);
                }
                thread::yield_now();
            }
        });
        let _done = Raise(&done);
        for round in 0..10 {
            let first = newest + 1;
            newest += VERSIONS;
            // Stage executables in a child process to avoid `ETXTBSY`.
            let staging = setup.at(&format!("staging/{round}"));
            let script = r#"mkdir -p "$0" && cd "$0" && i=$1 && while [ "$i" -le "$2" ]; do
                printf '#!/bin/sh\necho v%s\n' "$i" > "$i" && chmod 755 "$i" && i=$((i + 1)); done"#;
            let mut writer = Command::new("/bin/sh");
            writer.args(["-c", script]).arg(&staging);
            writer.args([first.to_string(), newest.to_string()]);
            assert!(writer.status().unwrap().success());
            let running: Vec<_> = (0..8)
                .map(|index| {
                    let command = ["lock", "unlock"][index % 2];
                    start(&mut setup.px(&[command, "mytool"]), b"")
                })
                .collect();
            for number in first..=newest {
                fs::rename(staging.join(number.to_string()), &real).unwrap();
                thread::sleep(Duration::from_micros(500));
            }
            for output in finish_all(running) {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if output.status.code() != Some(0) {
                    let last = stderr.lines().last().unwrap_or_default();
                    let again = last.contains(" has changed while px was ")
                        && last.ends_with("; try again");
                    assert!(
                        output.status.code() == Some(1) && again,
                        "round {round}: {stderr}"
                    );
                }
                assert_eq!(output.stdout, b"");
            }
            let content = |path: &Path| fs::read_to_string(path).unwrap();
            let present = names(&setup.at("opt"));
            match fs::read(&real)
                .unwrap()
                .starts_with(b"#!/bin/sh\n# px-lock-v1\n")
            {
                true => {
                    assert_eq!(content(&real), stub(&setup.px_link(), &real));
                    assert_eq!(content(&orig), version(newest), "round {round}");
                    assert_eq!(present, [".px-orig.mytool", "mytool"]);
                }
                false => {
                    assert_eq!(content(&real), version(newest), "round {round}");
                    if present.len() == 2 {
                        let older = content(&orig);
                        let older = older["#!/bin/sh\necho v".len()..].trim();
                        assert!(older.parse::<usize>().unwrap() < newest, "round {round}");
                    }
                    assert_eq!(present[present.len() - 1], "mytool");
                    assert!(present.len() == 1 || present[0] == ".px-orig.mytool");
                }
            }
        }
    });
    assert_eq!(missing.load(Ordering::Relaxed), 0);
    // Subsequent lock and unlock settle cleanly onto the final version.
    setup.px_ok(&["lock", "mytool"]);
    assert_prints(
        &run(&mut setup.confined(&real)),
        format!("v{newest}\n").as_bytes(),
    );
    setup.px_ok(&["unlock", "mytool"]);
    assert_eq!(fs::read_to_string(&real).unwrap(), version(newest));
    assert_eq!(names(&setup.at("opt")), ["mytool"]);
}

/// Sweep upgrade timing across `px lock` (fresh), `px unlock`, and `px lock`
/// (stub renewal): a concurrent `rename` over `real` never loses the new version.
#[test]
fn a_version_installed_while_px_locks_or_unlocks_is_kept() {
    const OFFSETS: u64 = 41;
    let setup = Setup::new("install-during");
    let real = setup.script("opt/mytool", &version(0), 0o755);
    let orig = orig_of(&real);
    setup.config(&target("mytool", &real, "lock = true"));
    setup.px_ok(&["sync"]);
    let rounds = 3 * OFFSETS as usize;
    let staging = setup.at("staging");
    let script = r#"mkdir -p "$0" && cd "$0" && i=1 && while [ "$i" -le "$1" ]; do
        printf '#!/bin/sh\necho v%s\n' "$i" > "$i" && chmod 755 "$i" && i=$((i + 1)); done"#;
    let mut writer = Command::new("/bin/sh");
    writer
        .args(["-c", script])
        .arg(&staging)
        .arg(rounds.to_string());
    assert!(writer.status().unwrap().success());
    let other_px = setup.at("old/px");
    for round in 0..rounds {
        let newest = round + 1;
        let command = match round % 3 {
            0 => {
                setup.px_ok(&["unlock", "mytool"]);
                "lock"
            }
            1 => {
                setup.px_ok(&["lock", "mytool"]);
                "unlock"
            }
            _ => {
                setup.px_ok(&["lock", "mytool"]);
                write_program(&real, &stub(&other_px, &real), 0o755);
                "lock"
            }
        };
        let running = start(&mut setup.px(&[command, "mytool"]), b"");
        thread::sleep(Duration::from_micros(100 * (round as u64 / 3)));
        fs::rename(staging.join(newest.to_string()), &real).unwrap();
        let output = running.finish();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.code() != Some(0) {
            let last = stderr.lines().last().unwrap_or_default();
            let again =
                last.contains(" has changed while px was ") && last.ends_with("; try again");
            assert!(
                output.status.code() == Some(1) && again,
                "round {round}: {stderr}"
            );
        }
        let content = |path: &Path| fs::read_to_string(path).unwrap();
        let newest = version(newest);
        match content(&real).starts_with("#!/bin/sh\n# px-lock-v1\n") {
            true => assert_eq!(content(&orig), newest, "round {round}, {command}: {stderr}"),
            false => assert_eq!(content(&real), newest, "round {round}, {command}: {stderr}"),
        }
    }
}
