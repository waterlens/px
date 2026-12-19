//! Drives the real binary. `PX_SANDBOX_ACTIVE=1` makes it exec the target in
//! place, so neither mihomo nor a sandbox is involved.
//!
//! Targets are `/bin/sh` with a script in `prepend_args` rather than script
//! files: a file that was just written can fail to exec with ETXTBSY while
//! another test thread is forking.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::panic::AssertUnwindSafe;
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
        if link.symlink_metadata().is_err() {
            symlink(PX, &link).unwrap();
        }
        self.command(link)
    }

    /// `HOME` is set: without it px would find the real one through `getpwuid`.
    fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("HOME", &self.dir)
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

fn strings(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// Subcommands recognized when `px` is invoked directly with them first.
const SUBCOMMANDS: [&[&str]; 5] = [
    &["doctor"],
    &["lock", "x"],
    &["unlock"],
    &["sync"],
    &["init", "zsh"],
];

#[test]
fn subcommands_are_arguments_of_a_target() {
    let fixture = Fixture::new("subcommand-args");
    for args in SUBCOMMANDS {
        let expected = nul_separated(&["from target", "--fixed"], &strings(args));
        assert_prints(fixture.link("dump").args(args), &expected);
        assert_prints(
            fixture.command(PX).env("PX_TARGET", "dump").args(args),
            &expected,
        );
    }
    // Internal `__*` commands are also forwarded as target args in symlink mode.
    for args in [&["__locked", "a", "b"][..], &["__enter-sandbox"]] {
        let expected = nul_separated(&["from target", "--fixed"], &strings(args));
        assert_prints(fixture.link("dump").args(args), &expected);
    }
}

#[test]
fn subcommands_are_commands_and_arguments_after_double_dash() {
    let fixture = Fixture::new("subcommand-explicit");
    let script = r#"printf "%s\0" "$@""#;
    for args in SUBCOMMANDS {
        assert_prints(
            fixture
                .command(PX)
                .env("PX_TARGET", "dump")
                .args(["--", "sh", "-c", script, "sh"])
                .args(args),
            &nul_separated(&[], &strings(args)),
        );
    }
    let mut doctor = fixture.command(PX);
    assert_fails(
        doctor.args(["--", "doctor"]),
        127,
        "command not found: doctor",
    );
}

#[test]
fn subcommands_check_their_arguments() {
    let fixture = Fixture::new("subcommand-usage");
    for (args, code, message) in [
        (
            &["sync", "x"][..],
            2,
            "`px sync` takes no arguments\nusage: px sync ",
        ),
        (&["sync", "--"], 2, "`px sync` takes no arguments\n"),
        (
            &["doctor", "--help"],
            2,
            "`px doctor` takes no arguments\nusage: px doctor ",
        ),
        (
            &["init"],
            2,
            "`px init` needs the name of a shell\nusage: px init <fish|zsh|bash> ",
        ),
        (&["init", "tcsh"], 2, "unknown shell `tcsh` for `px init`\n"),
        (
            &["init", "zsh", "bash"],
            2,
            "`px init` takes the name of one shell\n",
        ),
        (&["init", "-h"], 2, "unknown option `-h` for `px init`\n"),
        (
            &["lock", "-a"],
            2,
            "unknown option `-a` for `px lock`\nusage: px lock [TARGET...] ",
        ),
        (
            &["lock", "--", "dump"],
            2,
            "unknown option `--` for `px lock`\n",
        ),
        (
            &["unlock", "dump", "--all"],
            2,
            "unknown option `--all` for `px unlock`\n",
        ),
        (&["lock", "nosuch"], 1, "no target `nosuch` in the config"),
        (
            &["unlock", "dump", "nosuch"],
            1,
            "no target `nosuch` in the config",
        ),
        (
            &["lock", "anytls://secret@h"],
            1,
            "no target `<share link>` in the config",
        ),
        (
            &["init", "anytls://secret@h"],
            2,
            "unknown shell `<share link>`",
        ),
        // Options before a subcommand name fall through to normal command parsing.
        (&["-n", "x", "sync"], 2, "missing `--` before `sync`"),
    ] {
        let mut command = fixture.command(PX);
        assert_fails(command.args(args), code, message);
        let stderr = output(&mut command).stderr;
        assert!(!String::from_utf8_lossy(&stderr).contains("secret"));
    }
    let mut odd = fixture.command(PX);
    odd.arg("init").arg(OsStr::from_bytes(b"\xff"));
    assert_fails(&mut odd, 2, "unknown shell");
}

#[test]
fn init_and_doctor_need_no_usable_config() {
    let fixture = Fixture::new("bad-config");
    std::fs::write(fixture.dir.join("broken.toml"), "[targets.x\n").unwrap();
    let data = fixture.dir.join("data");
    let quoted = format!("'{}'", data.join("px/bin").display());
    for (config, problem) in [
        ("broken.toml", "invalid config"),
        ("missing.toml", "cannot read config"),
    ] {
        let config = fixture.dir.join(config);
        let px = || {
            let mut command = fixture.command(PX);
            command
                .env("PX_CONFIG", &config)
                .env("XDG_DATA_HOME", &data);
            command
        };
        let message = format!("{problem} {}", config.display());
        for shell in ["fish", "zsh", "bash"] {
            let output = output(px().args(["init", shell]));
            assert!(output.status.success(), "{shell}: {output:?}");
            let script = String::from_utf8(output.stdout).unwrap();
            assert!(
                script.contains("_px_hook") && script.contains(&quoted),
                "{script}"
            );
            assert_eq!(output.stderr, b"", "{shell}");
        }

        let output = output(px().arg("doctor"));
        let report = String::from_utf8(output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(1), "{report}");
        assert!(report.starts_with("[core]\n"), "{report}");
        let config_line = report
            .lines()
            .find(|line| line.trim_start().starts_with("config"));
        assert!(
            config_line.is_some_and(|line| line.contains("FAIL") && line.contains(&message)),
            "{report}"
        );
        assert_eq!(output.stderr, b"");

        // Usage errors still return exit code 2 regardless of config validity.
        for (args, usage) in [
            (
                &["init", "tcsh"][..],
                "unknown shell `tcsh` for `px init`\nusage: px init <",
            ),
            (
                &["init"],
                "`px init` needs the name of a shell\nusage: px init <",
            ),
            (
                &["init", "zsh", "bash"],
                "`px init` takes the name of one shell\nusage: px init <",
            ),
            (
                &["init", "-h"],
                "unknown option `-h` for `px init`\nusage: px init <",
            ),
            (
                &["doctor", "x"],
                "`px doctor` takes no arguments\nusage: px doctor ",
            ),
        ] {
            assert_fails(px().args(args), 2, usage);
        }
        // `sync`, `lock`, and `unlock` load and validate the config first.
        for args in [
            &["sync"][..],
            &["sync", "x"],
            &["lock"],
            &["lock", "-x"],
            &["lock", "x"],
            &["unlock"],
            &["unlock", "--all"],
        ] {
            assert_fails(px().args(args), 1, &message);
        }
        assert!(!data.exists());
    }
}

#[test]
fn a_config_that_does_not_load_still_names_the_target_variables() {
    let fixture = Fixture::new("bad-config-vars");
    let config = fixture.dir.join("config.toml");
    // Valid TOML syntax, but fails `Config` deserialization due to `bogus`.
    let custom = "target_env_vars = [\"MYTARGET\"]\nbogus = 1\n";
    std::fs::write(&config, custom).unwrap();
    let px = |vars: &[(&str, &str)]| {
        let mut command = fixture.command(PX);
        command
            .env("XDG_DATA_HOME", fixture.dir.join("data"))
            .envs(vars.iter().copied());
        command
    };
    let works = |command: &mut Command| {
        let init = output(command.args(["init", "bash"]));
        assert!(init.status.success(), "{init:?}");
        assert!(String::from_utf8(init.stdout).unwrap().contains("_px_hook"));
    };

    // Non-empty `MYTARGET` selects target mode, which loads the full config and fails.
    for args in [
        &["init", "bash"][..],
        &["init", "tcsh"],
        &["doctor"],
        &["sync"],
    ] {
        assert_fails(
            px(&[("MYTARGET", "dump")]).args(args),
            1,
            "unknown field `bogus`",
        );
    }
    // Unset/empty `MYTARGET` (or overridden default `PX_TARGET`) stays in subcommand mode.
    for vars in [&[][..], &[("MYTARGET", "")], &[("PX_TARGET", "dump")]] {
        works(&mut px(vars));
        let doctor = output(px(vars).arg("doctor"));
        assert_eq!(doctor.status.code(), Some(1));
        assert!(doctor.stdout.starts_with(b"[core]\n"));
    }

    // Even with broken TOML later in the file, a single-line top-level `target_env_vars` is honored.
    std::fs::write(&config, "target_env_vars = [\"MYTARGET\"]\n[targets.x\n").unwrap();
    let mut init = px(&[("MYTARGET", "dump")]);
    assert_fails(init.args(["init", "bash"]), 1, "unclosed table");
    works(&mut px(&[("PX_TARGET", "dump")]));
    // Multi-line `target_env_vars` in invalid TOML falls back to default `PX_TARGET`.
    let spread = "target_env_vars = [\n  \"MYTARGET\",\n]\n[targets.x\n";
    std::fs::write(&config, spread).unwrap();
    let mut init = px(&[("PX_TARGET", "dump")]);
    assert_fails(init.args(["init", "bash"]), 1, "unclosed table");
    works(&mut px(&[("MYTARGET", "dump")]));

    // Same fallback extraction applies to `$XDG_CONFIG_HOME/px/config.toml`.
    let xdg = fixture.dir.join("xdg");
    std::fs::create_dir_all(xdg.join("px")).unwrap();
    std::fs::write(xdg.join("px/config.toml"), custom).unwrap();
    let default_file = |vars: &[(&str, &str)]| {
        let mut command = px(vars);
        command.env_remove("PX_CONFIG").env("XDG_CONFIG_HOME", &xdg);
        command
    };
    let mut init = default_file(&[("MYTARGET", "dump")]);
    assert_fails(init.args(["init", "bash"]), 1, "unknown field `bogus`");
    works(&mut default_file(&[("PX_TARGET", "dump")]));
}

#[test]
fn a_config_that_does_not_load_is_read_only_once() {
    let fixture = Fixture::new("bad-config-pipe");
    let fifo = fixture.dir.join("config.fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    // Nobody writes a second time: a second read would wait forever.
    let writer = std::thread::spawn({
        let fifo = fifo.clone();
        move || std::fs::write(fifo, "target_env_vars = [\"MYTARGET\"]\nbogus = 1\n")
    });
    let mut init = fixture.command(PX);
    init.env("PX_CONFIG", &fifo)
        .env("MYTARGET", "dump")
        .args(["init", "bash"]);
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| output(&mut init)));
    // Let the writer go even if px never opened the pipe.
    let reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo);
    writer.join().unwrap().unwrap();
    drop(reader);
    let output = result.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    // `MYTARGET` routes this as a target invocation, so the broken config fails
    // instead of running `px init`.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("unknown field `bogus`"), "{stderr}");
}

/// A reader that left early is no error, a full disk is.
#[test]
fn output_px_cannot_write_fails_unless_nobody_reads_it() {
    let fixture = Fixture::new("unwritten");
    let run = |args: &[&str], stdout: Stdio| {
        let mut command = fixture.command(PX);
        command
            .env("XDG_DATA_HOME", fixture.dir.join("data"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(Stdio::piped());
        command.output().unwrap()
    };
    for args in [&["init", "bash"][..], &["--help"], &["doctor"]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = run(args, writer.into());
        let stderr = String::from_utf8_lossy(&output.stderr);
        let code = if args == ["doctor"] { 1 } else { 0 };
        assert_eq!(output.status.code(), Some(code), "{args:?}: {stderr}");
        assert_eq!(stderr, "", "{args:?}");
        #[cfg(target_os = "linux")]
        {
            let full = std::fs::OpenOptions::new().write(true).open("/dev/full");
            let output = run(args, full.unwrap().into());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
            assert_eq!(
                stderr,
                "px: cannot write to stdout: No space left on device (os error 28)\n"
            );
        }
    }
}

#[test]
fn an_empty_target_variable_leaves_the_subcommand_to_px() {
    let fixture = Fixture::new("empty-target-var");
    let data = fixture.dir.join("data");
    let px = || {
        let mut command = fixture.command(PX);
        command.env("PX_TARGET", "").env("XDG_DATA_HOME", &data);
        command
    };
    let doctor = output(px().arg("doctor"));
    let report = String::from_utf8(doctor.stdout).unwrap();
    assert!(report.starts_with("[core]\n"), "{report}");
    assert!(report.contains("\n[target: dump]\n"), "{report}");
    let sync = output(px().arg("sync"));
    assert!(sync.status.success(), "{sync:?}");
    assert_eq!(sync.stdout, b"");
    assert!(
        data.join("px/bin/dump")
            .symlink_metadata()
            .unwrap()
            .is_symlink()
    );
}

#[test]
fn sync_links_the_targets_to_px() {
    let fixture = Fixture::new("sync");
    let names = ["dump", "loop", "lost", "sh"];
    let px = Path::new(PX).canonicalize().unwrap();
    let note = |bin: &Path| {
        format!(
            "px: {} is not first in PATH; load `px init <shell>` from the shell's startup file\n",
            bin.display()
        )
    };
    for (home, data) in [("XDG_DATA_HOME", "data"), ("HOME", "home/.local/share")] {
        let bin = fixture.dir.join(data).join("px/bin");
        let root = fixture.dir.join(data.split('/').next().unwrap());
        let output = output(fixture.command(PX).env(home, &root).arg("sync"));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        assert_eq!(output.stdout, b"");
        let mut expected = String::new();
        for name in names {
            let link = bin.join(name);
            let target = std::fs::read_link(&link).unwrap();
            assert_eq!(target.canonicalize().unwrap(), px);
            expected += &format!("px: created {} -> {}\n", link.display(), target.display());
        }
        assert_eq!(stderr, expected + &note(&bin));
        // `bin.lock` sits beside `px/bin` so it does not pollute `PATH`.
        assert!(fixture.dir.join(data).join("px/bin.lock").is_file());
    }

    let tools = fixture.dir.join("tools");
    std::fs::create_dir(&tools).unwrap();
    symlink(PX, tools.join("px")).unwrap();
    let tools_first = format!("{}:/usr/bin:/bin", tools.display());
    let sync = |data: &str, path: &str| {
        let mut command = fixture.command(PX);
        command
            .env("XDG_DATA_HOME", fixture.dir.join(data))
            .env("PATH", path)
            .arg("sync");
        let output = output(&mut command);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        assert_eq!(output.stdout, b"");
        stderr
    };
    let up_to_date = |bin: &Path| format!("px: {} is up to date\n", bin.display());
    let targets = |bin: &Path| names.map(|name| std::fs::read_link(bin.join(name)).unwrap());

    // Links to the path px took from `current_exe()` move to the `px` that `PATH`
    // offers, which survives an upgrade of px ...
    let bin = fixture.dir.join("data/px/bin");
    let moved: String = names
        .iter()
        .zip(targets(&bin))
        .map(|(name, old)| {
            let (link, new) = (bin.join(name), tools.join("px"));
            let (link, new, old) = (link.display(), new.display(), old.display());
            format!("px: changed {link} -> {new} (was {old})\n")
        })
        .collect();
    assert_eq!(sync("data", &tools_first), moved + &note(&bin));
    assert_eq!(targets(&bin), names.map(|_| tools.join("px")));
    // ... and stay there when a run finds no px in `PATH`, as under cron.
    assert_eq!(
        sync("data", "/usr/bin:/bin"),
        up_to_date(&bin) + &note(&bin)
    );

    // Fresh links point to the `px` symlink found in `PATH`, and stay valid when `PATH` later omits it.
    let bin = fixture.dir.join("other/px/bin");
    let created: String = names
        .iter()
        .map(|name| {
            let link = bin.join(name);
            let target = tools.join("px");
            format!("px: created {} -> {}\n", link.display(), target.display())
        })
        .collect();
    assert_eq!(sync("other", &tools_first), created + &note(&bin));
    assert_eq!(
        sync("other", "/usr/bin:/bin"),
        up_to_date(&bin) + &note(&bin)
    );
    assert_eq!(targets(&bin), names.map(|_| tools.join("px")));

    // Broken links whose `px` target disappeared are updated.
    std::fs::remove_file(tools.join("px")).unwrap();
    let stderr = sync("other", "/usr/bin:/bin");
    let mut expected = String::new();
    for (name, target) in names.iter().zip(targets(&bin)) {
        assert_eq!(target.canonicalize().unwrap(), px);
        let (link, old) = (bin.join(name), tools.join("px"));
        expected += &format!(
            "px: changed {} -> {} (was {})\n",
            link.display(),
            target.display(),
            old.display()
        );
    }
    assert_eq!(stderr, expected + &note(&bin));
}

#[test]
fn a_target_is_never_found_in_the_shadow_directory() {
    let fixture = Fixture::new("shadowed");
    let bin = fixture.dir.join("data/px/bin");
    std::fs::create_dir_all(&bin).unwrap();
    // Any entry inside `px/bin` is skipped when resolving the target binary.
    symlink("/usr/bin/false", bin.join("sh")).unwrap();
    let path = format!("{}:/usr/bin:/bin", bin.display());
    assert_prints(
        fixture
            .link("sh")
            .env("PATH", &path)
            .env("XDG_DATA_HOME", fixture.dir.join("data")),
        b"real sh\n",
    );
}

#[test]
fn syncs_at_the_same_time_all_succeed() {
    let fixture = Fixture::new("sync-race");
    let other = fixture.dir.join("other.toml");
    let targets = "[targets.dump]\nbin = \"/bin/sh\"\n[targets.extra]\nbin = \"/bin/sh\"\n";
    std::fs::write(&other, targets).unwrap();
    let tools = fixture.dir.join("tools");
    std::fs::create_dir(&tools).unwrap();
    symlink(PX, tools.join("px")).unwrap();
    let data = fixture.dir.join("data");
    let tools_first = format!("{}:/usr/bin:/bin", tools.display());
    // Alternate configs and `PATH` across concurrent runs to race link creation, updates, and removals.
    for round in 0..20 {
        let syncs: Vec<_> = (0..6)
            .map(|n| {
                let mut command = fixture.command(PX);
                command.env("XDG_DATA_HOME", &data).arg("sync");
                if (n + round) % 2 == 0 {
                    command.env("PX_CONFIG", &other);
                }
                if n % 3 == 0 {
                    command.env("PATH", &tools_first);
                }
                command
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for sync in syncs {
            let output = sync.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "round {round}: {stderr}");
        }
    }
}
