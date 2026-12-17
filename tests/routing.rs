//! Drives the real binary. `PX_SANDBOX_ACTIVE=1` makes it exec the target in
//! place, so neither mihomo nor a sandbox is involved.
//!
//! Targets are `/bin/sh` with a script in `prepend_args` rather than script
//! files: a file that was just written can fail to exec with ETXTBSY while
//! another test thread is forking.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const PX: &str = env!("CARGO_BIN_EXE_px");

const CONFIG: &str = r#"
[targets.dump]
bin = "/bin/sh"
prepend_args = ["-c", 'printf "%s\0" "$TARGET_VAR" "$@"', "sh", "--fixed"]
env = { TARGET_VAR = "from target" }

[targets.sh]
bin = "sh"
prepend_args = ["-c", "echo real sh"]

[targets.loop]
bin = "./loop"

[targets.lost]
bin = "lost"
"#;

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new(test: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("routing-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = Self { dir };
        std::fs::write(fixture.dir.join("config.toml"), CONFIG).unwrap();
        fixture
    }

    /// A symlink to px, by which it is then invoked.
    fn link(&self, name: &str) -> Command {
        let link = self.dir.join(name);
        symlink(PX, &link).unwrap();
        self.command(link)
    }

    fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("PX_CONFIG", self.dir.join("config.toml"))
            .env("PX_SANDBOX_ACTIVE", "1")
            .current_dir(&self.dir);
        command
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Like `Command::output`, but a px that keeps executing itself is killed.
fn output(command: &mut Command) -> Output {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("{command:?} did not finish");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    child.wait_with_output().unwrap()
}

fn hostile() -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "--",
        "-n",
        "node",
        "--help",
        "-V",
        "",
        "--url",
        "--port=0",
        "--",
        "two words",
        "line\nbreak",
        "$HOME",
        "__enter-sandbox",
    ]
    .map(Into::into)
    .into();
    args.push(OsString::from_vec(b"\xff\xfe=\x80".to_vec()));
    args.push("".into());
    args
}

fn nul_separated(first: &[&str], rest: &[OsString]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for arg in first
        .iter()
        .map(OsStr::new)
        .chain(rest.iter().map(|a| &**a))
    {
        bytes.extend_from_slice(arg.as_bytes());
        bytes.push(0);
    }
    bytes
}

#[track_caller]
fn assert_prints(command: &mut Command, expected: &[u8]) {
    let output = output(command);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(expected),
        "stderr: {stderr}"
    );
    // The lossy comparison above is for readable failures only.
    assert_eq!(output.stdout, expected);
    assert!(output.status.success());
    assert_eq!(stderr, "");
}

#[track_caller]
fn assert_fails(command: &mut Command, code: i32, message: &str) {
    let output = output(command);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{stderr}");
    assert!(
        stderr.starts_with("px: ") && stderr.contains(message),
        "{stderr}"
    );
    assert_eq!(output.stdout, b"");
}

#[test]
fn symlink_mode_is_transparent() {
    let fixture = Fixture::new("symlink");
    assert_prints(
        fixture.link("dump").args(hostile()),
        &nul_separated(&["from target", "--fixed"], &hostile()),
    );
    // The link is found by stem, too.
    assert_prints(
        fixture.link("dump.x").args(["--version"]),
        &nul_separated(&["from target", "--fixed", "--version"], &[]),
    );
}

#[test]
fn env_target_mode_is_transparent() {
    let fixture = Fixture::new("env-target");
    // A leading `--` would make it an explicit command.
    let args = &hostile()[3..];
    assert_prints(
        fixture.command(PX).env("PX_TARGET", "dump").args(args),
        &nul_separated(&["from target", "--fixed"], args),
    );
    assert_prints(
        fixture.command(PX).env("PX_TARGET", "dump"),
        &nul_separated(&["from target", "--fixed"], &[]),
    );
}

#[test]
fn explicit_mode_is_transparent() {
    let fixture = Fixture::new("explicit");
    let script = r#"printf "%s\0" "$TARGET_VAR" "$@""#;
    assert_prints(
        fixture
            .command(PX)
            .env("PX_TARGET", "dump")
            .args(["-n", "any", "--port=1234", "--", "sh", "-c", script, "sh"])
            .args(hostile()),
        &nul_separated(&[""], &hostile()),
    );
}

/// `/proc/<pid>/cmdline` shows `argv[0]` as well, which a script cannot see.
#[cfg(target_os = "linux")]
#[test]
fn argv0_is_the_configured_or_typed_name() {
    let fixture = Fixture::new("argv0");
    let config = "[targets.show]\nbin = \"/bin/cat\"";
    std::fs::write(fixture.dir.join("config.toml"), config).unwrap();
    let file = "/proc/self/cmdline";
    assert_prints(
        fixture.link("show").arg(file),
        &nul_separated(&["/bin/cat", file], &[]),
    );
    assert_prints(
        fixture.command(PX).args(["--", "cat", file]),
        &nul_separated(&["cat", file], &[]),
    );
}

#[test]
fn a_target_never_resolves_to_px() {
    let fixture = Fixture::new("loop");
    assert_fails(&mut fixture.link("loop"), 126, "is px itself");

    // The link shadows the real program of the same name in PATH.
    let mut path = OsString::from(&fixture.dir);
    path.push(":/usr/bin:/bin");
    assert_prints(fixture.link("sh").env("PATH", &path), b"real sh\n");
    assert_fails(
        fixture.link("lost").env("PATH", &path),
        127,
        "command not found: lost",
    );
}

#[test]
fn errors_go_to_stderr_only() {
    let fixture = Fixture::new("errors");
    let mut unknown = fixture.link("nosuch");
    assert_fails(unknown.arg("--help"), 1, "`nosuch`");
    assert_fails(
        fixture.command(PX).env("PX_TARGET", "nosuch"),
        1,
        "`nosuch`",
    );
    assert_fails(&mut fixture.command(PX), 2, "missing `--`");
    assert_fails(
        fixture.command(PX).args(["--port", "x", "--", "true"]),
        2,
        "invalid port",
    );
    assert_fails(
        fixture.command(PX).args(["--", "/nonexistent/x"]),
        127,
        "/nonexistent/x",
    );
    assert_fails(
        fixture.command(PX).env("PX_CONFIG", "missing.toml"),
        1,
        "missing.toml",
    );
}

#[test]
fn verbose_output_stays_off_stdout() {
    let fixture = Fixture::new("verbose");
    let output = output(
        fixture
            .command(PX)
            .env("PX_VERBOSE", "1")
            .args(["--", "true"]),
    );
    assert!(output.status.success());
    assert_eq!(output.stdout, b"");
    assert!(output.stderr.starts_with(b"px: [verbose] "));
}
