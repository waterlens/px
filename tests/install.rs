//! Runs `install.sh` in remote mode against a fake `curl` that serves a
//! release from a local directory. Each case runs under every shell found
//! among `/bin/sh`, `/bin/dash` and `/bin/bash`, with umask 022.

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/install.sh");
const DOWNLOADS: &str = "github/o/r/releases/download/v9.8.7";
const EXAMPLE: &str = "# example config\n";
const TEMPLATE: &str = "# example template\n";

/// Fails unless install.sh insists on https; answers from `$FAKE_GITHUB`.
const CURL: &str = r#"#!/bin/sh
case " $* " in *" --proto =https --proto-redir =https "*) ;; *) exit 99 ;; esac
out=/dev/null format= url=
while [ $# -gt 0 ]; do
    case $1 in
    -o) out=$2; shift ;;
    -w) format=$2; shift ;;
    https://github.com/*) url=$1 ;;
    esac
    shift
done
echo "$url" >>"$FAKE_GITHUB/requests"
file=$FAKE_GITHUB/${url#https://github.com/}
code=404
if [ -f "$file" ]; then
    code=200
    case $url in
    */releases/latest) url=${url%latest}tag/$(cat "$file") ;;
    *) cp "$file" "$out" ;;
    esac
fi
printf '%s' "$format" | sed "s|%{http_code}|$code|; s|%{url_effective}|$url|"
"#;

/// The architecture install.sh installs for: under Rosetta, the Mac's own.
fn native_arch() -> &'static str {
    let translated = Command::new("/usr/sbin/sysctl")
        .args(["-n", "sysctl.proc_translated"])
        .output()
        .is_ok_and(|output| output.stdout == b"1\n");
    match translated {
        true => "aarch64",
        false => std::env::consts::ARCH,
    }
}

struct Fixture {
    dir: PathBuf,
    shell: PathBuf,
    /// The asset name for this machine.
    asset: String,
}

impl Fixture {
    /// Publishes `v9.8.7` with a correct `SHA256SUMS` as the latest release.
    fn new(test: &str, shell: &Path) -> Self {
        let shell_name = shell.file_name().unwrap().to_str().unwrap();
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "install-{test}-{shell_name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["bin", "home", "tmp", "stage/assets", DOWNLOADS] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let os = if cfg!(target_os = "macos") {
            "apple-darwin"
        } else {
            "unknown-linux-musl"
        };
        let asset = format!("px-v9.8.7-{}-{os}.tar.gz", native_arch());
        let fixture = Self {
            dir,
            shell: shell.into(),
            asset,
        };
        fixture.write("bin/curl", CURL, 0o755);
        fixture.write("stage/px", "#!/bin/sh\necho px 9.8.7\n", 0o755);
        fixture.write("stage/config.example.toml", EXAMPLE, 0o644);
        fixture.write("stage/assets/mihomo.yaml.tmpl", TEMPLATE, 0o644);
        fixture.write("stage/README.md", "# px\n", 0o644);
        fixture.write("stage/LICENSE", "MIT License\n", 0o644);
        fixture.write("github/o/r/releases/latest", "v9.8.7", 0o644);
        let status = Command::new("tar")
            .arg("-czf")
            .arg(fixture.release_file(&fixture.asset))
            .args(["px", "config.example.toml", "assets/mihomo.yaml.tmpl"])
            .args(["README.md", "LICENSE"])
            .current_dir(fixture.dir.join("stage"))
            .status()
            .unwrap();
        assert!(status.success());
        let sums = format!("{}  {}\n", fixture.sha256(), fixture.asset);
        fixture.write_sums(&sums);
        fixture
    }

    fn path(&self, path: &str) -> PathBuf {
        self.dir.join(path)
    }

    fn write(&self, path: &str, contents: &str, mode: u32) {
        common::write_program(&self.path(path), contents, mode);
    }

    fn release_file(&self, name: &str) -> PathBuf {
        self.path(&format!("{DOWNLOADS}/{name}"))
    }

    fn write_sums(&self, sums: &str) {
        fs::write(self.release_file("SHA256SUMS"), sums).unwrap();
    }

    fn sha256(&self) -> String {
        let output = Command::new("sh")
            .args([
                "-c",
                r#"sha256sum "$1" 2>/dev/null || shasum -a 256 "$1""#,
                "sh",
            ])
            .arg(self.release_file(&self.asset))
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()[..64].to_string()
    }

    /// Runs install.sh in the fixture with `PX_REPO=o/r` and its own `HOME`.
    fn install(&self, args: &[&str], env: &[(&str, &Path)]) -> Output {
        let mut command = Command::new(&self.shell);
        command
            .current_dir(&self.dir)
            .args(["-c", r#"umask 022 && exec "$0" "$@""#])
            .arg(&self.shell)
            .arg(SCRIPT)
            .args(args)
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("bin").display()),
            )
            .env("HOME", self.path("home"))
            .env("TMPDIR", self.path("tmp"))
            .env("FAKE_GITHUB", self.path("github"))
            .env("PX_REPO", "o/r")
            .stdin(Stdio::null());
        for (name, value) in env {
            command.env(name, value);
        }
        let output = command.output().unwrap();
        // The temporary directory goes, whatever the outcome.
        assert_eq!(fs::read_dir(self.path("tmp")).unwrap().count(), 0);
        output
    }

    fn requests(&self) -> String {
        fs::read_to_string(self.path("github/requests")).unwrap_or_default()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Runs `case` once per available shell, each time with a new fixture.
fn each_shell(test: &str, case: impl Fn(&Fixture)) {
    let mut seen = Vec::new();
    for shell in ["/bin/sh", "/bin/dash", "/bin/bash"] {
        let Ok(real) = fs::canonicalize(shell) else {
            continue;
        };
        if !seen.contains(&real) {
            seen.push(real);
            case(&Fixture::new(test, Path::new(shell)));
        }
    }
}

#[track_caller]
fn assert_success(fixture: &Fixture, output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{}: {stderr}",
        fixture.shell.display()
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[track_caller]
fn assert_fails(fixture: &Fixture, output: &Output, code: i32, message: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let shell = fixture.shell.display();
    assert_eq!(output.status.code(), Some(code), "{shell}: {stderr}");
    assert!(stderr.contains(message), "{shell}: {stderr}");
}

#[track_caller]
fn assert_file(path: &Path, contents: &str, mode: u32) {
    assert_eq!(
        fs::read_to_string(path).unwrap(),
        contents,
        "{}",
        path.display()
    );
    let actual = fs::symlink_metadata(path).unwrap().mode() & 0o7777;
    assert_eq!(actual, mode, "{}: {actual:o}", path.display());
}

#[test]
fn installs_and_reinstalls_without_touching_the_config() {
    each_shell("fresh", |fixture| {
        let bin = fixture.path("home/.local/bin");
        let config = fixture.path("home/.config/px");
        // An absolute link to px counts as done, even before px exists.
        fs::create_dir_all(&bin).unwrap();
        symlink(bin.join("px"), bin.join("b")).unwrap();
        // A relative XDG_CONFIG_HOME is ignored, as px ignores it.
        let relative = Path::new("relative");
        let env = [("XDG_CONFIG_HOME", relative)];

        let output = fixture.install(&["--link", "a,b"], &env);
        let stdout = assert_success(fixture, &output);
        assert!(stdout.contains("(px 9.8.7)"), "{stdout}");
        assert!(stdout.contains("replace its example nodes"), "{stdout}");
        assert!(stdout.contains("[targets.a]"), "{stdout}");
        assert_file(&bin.join("px"), "#!/bin/sh\necho px 9.8.7\n", 0o755);
        assert_file(&config.join("config.toml"), EXAMPLE, 0o600);
        assert_file(&config.join("mihomo.yaml.tmpl"), TEMPLATE, 0o600);
        assert_eq!(fs::read_link(bin.join("a")).unwrap(), Path::new("px"));
        assert_eq!(fs::read_link(bin.join("b")).unwrap(), bin.join("px"));
        assert!(fixture.requests().contains("/releases/latest"));

        // The binary is replaced by a rename, the edited config is kept.
        fs::write(config.join("config.toml"), "edited").unwrap();
        let inode = fs::metadata(bin.join("px")).unwrap().ino();
        let output = fixture.install(&["--version", "9.8.7", "--link", "b,a"], &env);
        let stdout = assert_success(fixture, &output);
        assert!(stdout.contains("kept existing"), "{stdout}");
        assert!(!stdout.contains("replace its example nodes"), "{stdout}");
        assert_ne!(fs::metadata(bin.join("px")).unwrap().ino(), inode);
        assert_file(&config.join("config.toml"), "edited", 0o600);
        assert_eq!(fs::read_link(bin.join("a")).unwrap(), Path::new("px"));
        assert_eq!(fs::read_dir(&bin).unwrap().count(), 3);
        assert_eq!(fs::read_dir(&config).unwrap().count(), 2);
    });
}

#[test]
fn a_bad_download_installs_nothing() {
    each_shell("checksum", |fixture| {
        let line = format!("{}  {}\n", fixture.sha256(), fixture.asset);
        let other = line.replace("px-v9.8.7", "px-v0.0.0");
        let wrong = format!("{}  {}\n", "0".repeat(64), fixture.asset);
        for (sums, message) in [
            (wrong, "checksum mismatch"),
            (other, "no entry for"),
            (format!("{line}{line}"), "repeated entry"),
        ] {
            fixture.write_sums(&sums);
            let output = fixture.install(&[], &[]);
            assert_fails(fixture, &output, 1, message);
            assert_eq!(fs::read_dir(fixture.path("home")).unwrap().count(), 0);
        }
        fs::remove_file(fixture.release_file("SHA256SUMS")).unwrap();
        let output = fixture.install(&[], &[]);
        assert_fails(fixture, &output, 1, "not found: https://github.com/o/r/");
        assert_eq!(fs::read_dir(fixture.path("home")).unwrap().count(), 0);
    });
}

#[test]
fn existing_config_files_are_never_touched() {
    each_shell("config", |fixture| {
        let xdg = fixture.path("xdg");
        let config = xdg.join("px");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.toml"), "mine").unwrap();
        fs::set_permissions(
            config.join("config.toml"),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        // A dotfile manager's link whose target is not there yet.
        let dangling = fixture.path("dotfiles/mihomo.yaml.tmpl");
        symlink(&dangling, config.join("mihomo.yaml.tmpl")).unwrap();

        let output = fixture.install(&[], &[("XDG_CONFIG_HOME", &xdg)]);
        let stdout = assert_success(fixture, &output);
        assert_eq!(stdout.matches("kept existing").count(), 2, "{stdout}");
        assert_file(&config.join("config.toml"), "mine", 0o640);
        assert_eq!(
            fs::read_link(config.join("mihomo.yaml.tmpl")).unwrap(),
            dangling
        );
        assert!(!fixture.path("dotfiles").exists());
        assert_eq!(fs::read_dir(&config).unwrap().count(), 2);
        assert!(!fixture.path("home/.config").exists());
    });
}

#[test]
fn conflicts_are_refused_before_anything_is_fetched() {
    each_shell("conflict", |fixture| {
        let bin = fixture.path("my bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("tool"), "real tool").unwrap();
        symlink("/elsewhere/old", bin.join("old")).unwrap();
        let env = [("PX_INSTALL_DIR", bin.as_path())];

        let output = fixture.install(&["--link", "new,tool,old"], &env);
        assert_fails(fixture, &output, 1, "[targets.tool]");
        assert_fails(
            fixture,
            &output,
            1,
            &format!("{}/old exists", bin.display()),
        );
        assert_eq!(fs::read_to_string(bin.join("tool")).unwrap(), "real tool");
        assert_eq!(
            fs::read_link(bin.join("old")).unwrap(),
            Path::new("/elsewhere/old")
        );
        assert_eq!(fs::read_dir(&bin).unwrap().count(), 2);

        fs::create_dir(bin.join("px")).unwrap();
        let output = fixture.install(&[], &env);
        assert_fails(fixture, &output, 1, "px is a directory");

        assert_eq!(fs::read_dir(fixture.path("home")).unwrap().count(), 0);
        assert_eq!(fixture.requests(), "");
    });
}

#[test]
fn bad_usage_exits_2() {
    each_shell("usage", |fixture| {
        for args in [
            &["--nope"][..],
            &["--repo"],
            &["--repo", "o/r/x"],
            &["--version", "v1;x"],
            &["--local", "--version", "v1.0.0"],
            &["--link", "a,,b"],
            &["--link", "../x"],
            &["--link", "px"],
        ] {
            let output = fixture.install(args, &[]);
            assert_fails(fixture, &output, 2, "install.sh: ");
        }
        assert_eq!(fs::read_dir(fixture.path("home")).unwrap().count(), 0);
        assert_eq!(fixture.requests(), "");
    });
}
