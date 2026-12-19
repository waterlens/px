//! `px doctor`: read-only health check for core settings, the sandbox, and
//! each target's `PATH` shadow and file lock.
//!
//! [`report`] probes the filesystem and kernel once; rendering and status
//! classification are pure functions over [`Facts`].

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::lock::{self, Found, Inspection, Other, Status};
use crate::node::hide_link;
use crate::types::{Config, LoadedConfig, Target};
use crate::{cli, paths, shadow, util};

/// Build the formatted `px doctor` report and return `(output, has_failure)`. A
/// config load error becomes a `FAIL` row under `[core]`.
pub fn report(loaded: std::result::Result<&LoadedConfig, &anyhow::Error>) -> (String, bool) {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let shadow_dir = paths::shadow_dir().map_err(|error| format!("{error:#}"));
    #[cfg(target_os = "linux")]
    let sandbox = {
        let wanted = loaded.map_or_else(
            |_| Config::default().linux_namespaces,
            |loaded| loaded.config.linux_namespaces,
        );
        // Skip the forking probe when namespaces are disabled in config.
        let available = wanted && crate::sandbox::linux::namespaces_available();
        linux_sandbox_row(wanted, available, crate::sandbox::in_kernel_sandbox())
    };
    #[cfg(target_os = "macos")]
    let sandbox = macos_sandbox_row(crate::sandbox::in_kernel_sandbox());
    let facts = Facts {
        config: loaded.map(|loaded| configured(loaded, &path, shadow_dir)),
        mihomo: find_mihomo(&path, std::env::var_os("HOME").as_deref()),
        sandbox,
    };
    render(&sections(facts))
}

struct Facts<'a> {
    config: std::result::Result<Configured<'a>, &'a anyhow::Error>,
    mihomo: Option<PathBuf>,
    sandbox: Row,
}

struct Configured<'a> {
    loaded: &'a LoadedConfig,
    /// Config file permission bits (`mode & 0o7777`).
    mode: io::Result<u32>,
    shadow_dir: std::result::Result<PathBuf, String>,
    /// Zero-based index of `shadow_dir` in `PATH`.
    shadow_index: Option<usize>,
    targets: Vec<TargetFacts<'a>>,
}

struct TargetFacts<'a> {
    name: &'a str,
    target: &'a Target,
    /// First `PATH` match for `name`, or an error if `name` cannot be a filename.
    hit: std::result::Result<Option<Hit>, String>,
    inspection: Inspection,
    /// `real_bin` shows `entry -> real` (see [`followed`]).
    followed: bool,
}

/// First executable matching a target's name in `PATH`.
#[derive(Debug, PartialEq, Eq)]
struct Hit {
    /// Zero-based `PATH` entry index, counting skipped relative entries.
    index: usize,
    path: PathBuf,
    in_shadow_dir: bool,
    is: Is,
}

#[derive(Debug, PartialEq, Eq)]
enum Is {
    /// Resolves to the running `px` binary.
    ThisPx,
    /// Symlink pointing to a different `px` binary.
    OtherPx(PathBuf),
    /// Any other executable (`px sync` replaces symlinks, never regular files).
    Program { symlink: bool },
}

fn configured<'a>(
    loaded: &'a LoadedConfig,
    path: &OsStr,
    shadow_dir: std::result::Result<PathBuf, String>,
) -> Configured<'a> {
    let dir = shadow_dir.as_deref().ok();
    let targets = loaded
        .config
        .targets
        .iter()
        .map(|(name, target)| {
            let inspection = lock::inspect(&target.bin, path);
            TargetFacts {
                name: name.as_str(),
                target,
                hit: first_hit(name, path, dir),
                followed: inspection.found.as_ref().is_ok_and(followed),
                inspection,
            }
        })
        .collect();
    Configured {
        loaded,
        mode: mode_of(&loaded.path),
        shadow_index: dir.and_then(|dir| index_in(path, dir)),
        shadow_dir,
        targets,
    }
}

/// Whether the entry is a symlink or a shim was followed; a parent directory
/// that is a symlink (`/tmp` on macOS) does not count.
fn followed(found: &Found) -> bool {
    let link = fs::symlink_metadata(&found.entry).is_ok_and(|meta| meta.is_symlink());
    link || found.entry.canonicalize().ok().as_ref() != Some(&found.real)
}

fn mode_of(path: &Path) -> io::Result<u32> {
    Ok(fs::metadata(path)?.permissions().mode() & 0o7777)
}

/// Locate an existing `mihomo` binary in `PATH` or `~/.local/bin` without
/// downloading it.
fn find_mihomo(path: &OsStr, home: Option<&OsStr>) -> Option<PathBuf> {
    if let Some(found) = util::which_all(OsStr::new("mihomo"), path).next() {
        return Some(found);
    }
    let home = std::path::absolute(home.filter(|home| !home.is_empty())?).ok()?;
    Some(home.join(".local/bin/mihomo")).filter(|binary| util::is_executable(binary))
}

fn first_hit(
    name: &str,
    path: &OsStr,
    shadow_dir: Option<&Path>,
) -> std::result::Result<Option<Hit>, String> {
    shadow::check_name(name)?;
    let Some((index, found)) = first_in_path(OsStr::new(name), path) else {
        return Ok(None);
    };
    let is = match paths::is_this_binary(&found) {
        true => Is::ThisPx,
        false => match fs::read_link(&found) {
            Ok(target) if cli::is_px(target.as_os_str()) => Is::OtherPx(target),
            link => Is::Program {
                symlink: link.is_ok(),
            },
        },
    };
    let parent = found.parent();
    Ok(Some(Hit {
        index,
        in_shadow_dir: parent
            .zip(shadow_dir)
            .is_some_and(|(one, other)| same_dir(one, other)),
        is,
        path: found,
    }))
}

/// Like `util::which_all`, returning the `PATH` index alongside the first
/// executable match (relative `PATH` entries are skipped, still advancing the index).
fn first_in_path(name: &OsStr, path: &OsStr) -> Option<(usize, PathBuf)> {
    std::env::split_paths(path)
        .enumerate()
        .filter(|(_, dir)| dir.is_absolute())
        .map(|(index, dir)| (index, dir.join(name)))
        .find(|(_, candidate)| util::is_executable(candidate))
}

fn index_in(path: &OsStr, dir: &Path) -> Option<usize> {
    std::env::split_paths(path).position(|entry| entry.is_absolute() && same_dir(&entry, dir))
}

/// Whether two directory paths match literally or after canonicalization.
fn same_dir(one: &Path, other: &Path) -> bool {
    let real = |dir: &Path| dir.canonicalize().ok();
    one == other || real(one).is_some_and(|one| Some(one) == real(other))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Ok,
    Warn,
    Fail,
    Off,
    None,
}

impl Level {
    fn word(self) -> &'static str {
        match self {
            Level::Ok => "OK",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
            Level::Off => "OFF",
            Level::None => "NONE",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Row {
    label: &'static str,
    level: Level,
    detail: String,
}

impl Row {
    fn new(label: &'static str, level: Level, detail: impl Into<String>) -> Self {
        Self {
            label,
            level,
            detail: detail.into(),
        }
    }
}

struct Section {
    title: String,
    rows: Vec<Row>,
}

fn render(sections: &[Section]) -> (String, bool) {
    let text: Vec<String> = sections
        .iter()
        .map(|section| {
            let mut text = format!("[{}]\n", section.title);
            for row in &section.rows {
                let word = row.level.word();
                text.push_str(&format!("  {:<12}{word:<6}{}\n", row.label, row.detail));
            }
            text
        })
        .collect();
    let failed = sections
        .iter()
        .flat_map(|section| &section.rows)
        .any(|row| row.level == Level::Fail);
    (text.join("\n"), failed)
}

fn sections(facts: Facts<'_>) -> Vec<Section> {
    let Facts {
        config,
        mihomo,
        sandbox,
    } = facts;
    let mihomo = mihomo_row(mihomo.as_deref());
    let configured = match config {
        Ok(configured) => configured,
        Err(error) => {
            let config = Row::new("config", Level::Fail, format!("{error:#}"));
            return vec![Section {
                title: "core".into(),
                rows: vec![config, mihomo, sandbox],
            }];
        }
    };
    let config = &configured.loaded.config;
    let core = vec![
        config_row(configured.loaded, &configured.mode),
        shadow_dir_row(config, &configured.shadow_dir, configured.shadow_index),
        mihomo,
        sandbox,
        switches_row(config),
    ];
    let core = Section {
        title: "core".into(),
        rows: core,
    };
    let targets = configured.targets.into_iter().map(target_section);
    std::iter::once(core).chain(targets).collect()
}

fn target_section(facts: TargetFacts<'_>) -> Section {
    let TargetFacts {
        name,
        target,
        hit,
        inspection,
        followed,
    } = facts;
    let shadow = shadow_row(name, target.shadow, hit);
    let file_lock = file_lock_row(name, target.lock, &inspection, shadow.level);
    Section {
        title: format!("target: {}", hide_link(name)),
        rows: vec![
            shadow,
            real_bin_row(&inspection.found, followed),
            file_lock,
            duplicates_row(&target.bin, &inspection.others),
        ],
    }
}

fn config_row(loaded: &LoadedConfig, mode: &io::Result<u32>) -> Row {
    let path = loaded.path.display();
    let (level, detail) = match mode {
        _ if !loaded.exists => (
            Level::Warn,
            format!("{path} does not exist; px uses the defaults"),
        ),
        Err(error) => (
            Level::Warn,
            format!("cannot read the mode of {path}: {error}"),
        ),
        Ok(mode) if mode & 0o077 != 0 && !loaded.config.nodes.is_empty() => (
            Level::Warn,
            format!(
                "{path} has mode {mode:04o} and holds the links of `[nodes]`; \
                 run `chmod 600 {path}`"
            ),
        ),
        Ok(mode) => {
            let node = loaded.config.default_node.as_deref();
            let node = node.map_or("none", hide_link);
            (
                Level::Ok,
                format!("{path} (mode {mode:04o}, default_node: {node})"),
            )
        }
    };
    Row::new("config", level, detail)
}

const INIT: &str = "add `eval \"$(px init <shell>)\"` to the shell's startup file \
                    (fish: `px init fish | source`)";

fn shadow_dir_row(
    config: &Config,
    dir: &std::result::Result<PathBuf, String>,
    index: Option<usize>,
) -> Row {
    let row = |level, detail: String| Row::new("shadow_dir", level, detail);
    if !config.targets.values().any(|target| target.shadow) {
        return row(Level::Off, "no target has `shadow = true`".into());
    }
    let dir = match dir {
        Ok(dir) => dir.display(),
        Err(reason) => return row(Level::Fail, reason.clone()),
    };
    match index {
        Some(0) => row(Level::Ok, format!("PATH[0] is {dir}")),
        Some(index) => row(
            Level::Warn,
            format!("{dir} is PATH[{index}], not PATH[0]; {INIT}"),
        ),
        None => row(Level::Warn, format!("{dir} is not in PATH; {INIT}")),
    }
}

fn mihomo_row(found: Option<&Path>) -> Row {
    match found {
        Some(path) => Row::new("mihomo", Level::Ok, path.display().to_string()),
        None => Row::new(
            "mihomo",
            Level::Warn,
            "not installed; px downloads it on first run",
        ),
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_sandbox_row(wanted: bool, available: bool, sandboxed: bool) -> Row {
    let (level, detail) = match (wanted, available) {
        (true, true) => (Level::Ok, "linux namespaces (user+net+mnt+uts) + seccomp"),
        (true, false) => (
            Level::Warn,
            "unprivileged namespaces are not available here; \
             px falls back to host mode (landlock + seccomp)",
        ),
        (false, _) => (
            Level::Ok,
            "linux host mode (landlock + seccomp), as `linux_namespaces = false` asks",
        ),
    };
    if !sandboxed {
        return Row::new("sandbox", level, detail);
    }
    let detail = format!(
        "{detail}; this process is itself in a sandbox, which shows files as the sandbox \
         does; run `px doctor` outside it"
    );
    Row::new("sandbox", Level::Warn, detail)
}

#[cfg(any(target_os = "macos", test))]
fn macos_sandbox_row(sandboxed: bool) -> Row {
    match sandboxed {
        true => Row::new(
            "sandbox",
            Level::Fail,
            "already inside a sandbox, and macOS gives a process only one; run px outside it",
        ),
        false => Row::new("sandbox", Level::Ok, "macos seatbelt"),
    }
}

fn switches_row(config: &Config) -> Row {
    let detail = format!(
        "allow_ssh={}, allow_tailscale={}",
        config.allow_ssh, config.allow_tailscale
    );
    Row::new("ssh/ts", Level::Ok, detail)
}

const SYNC_AND_INIT: &str =
    "run `px sync` and load `px init <shell>` from the shell's startup file";

fn shadow_row(name: &str, shadow: bool, hit: std::result::Result<Option<Hit>, String>) -> Row {
    let row = |level, detail: String| Row::new("shadow", level, detail);
    if !shadow {
        return row(Level::Off, "`shadow = false`".into());
    }
    let hit = match hit {
        Ok(Some(hit)) => hit,
        Ok(None) => {
            let name = hide_link(name);
            return row(Level::Fail, format!("no `{name}` in PATH; {SYNC_AND_INIT}"));
        }
        Err(reason) => return row(Level::Fail, hide_link(&reason).into()),
    };
    let at = format!("PATH[{}] {}", hit.index, hit.path.display());
    match (hit.in_shadow_dir, hit.is) {
        (true, Is::ThisPx) => row(Level::Ok, format!("{at} -> px")),
        (true, Is::OtherPx(px)) => row(
            Level::Warn,
            format!("{at} -> {}, another px; run `px sync`", px.display()),
        ),
        (true, Is::Program { symlink: true }) => {
            row(Level::Fail, format!("{at} is not px; run `px sync`"))
        }
        (true, Is::Program { symlink: false }) => row(
            Level::Fail,
            format!("{at} is not px and not a symlink; move it away and run `px sync`"),
        ),
        (false, Is::ThisPx) => row(
            Level::Warn,
            format!("{at} -> px, a link outside the shadow directory; {SYNC_AND_INIT}"),
        ),
        (false, Is::OtherPx(px)) => row(
            Level::Warn,
            format!(
                "{at} -> {}, another px outside the shadow directory; {SYNC_AND_INIT}",
                px.display()
            ),
        ),
        (false, Is::Program { .. }) => row(Level::Fail, format!("{at} is not px; {SYNC_AND_INIT}")),
    }
}

fn real_bin_row(found: &std::result::Result<Found, String>, followed: bool) -> Row {
    let detail = match found {
        Err(reason) => return Row::new("real_bin", Level::Fail, hide_link(reason)),
        Ok(found) if followed => format!("{} -> {}", found.entry.display(), found.real.display()),
        Ok(found) => found.entry.display().to_string(),
    };
    Row::new("real_bin", Level::Ok, detail)
}

/// Classify a target's file lock; a skipped lock escalates to `FAIL` when
/// `shadow` is `Off` or `Fail`.
fn file_lock_row(name: &str, lock: bool, inspection: &Inspection, shadow: Level) -> Row {
    let row = |level, detail: String| Row::new("file_lock", level, detail);
    let off = || row(Level::Off, "`lock = false`".into());
    let name = hide_link(name);
    let found = match (&inspection.found, &inspection.stranded) {
        (Ok(found), _) => found,
        (Err(_), Some(orig)) => {
            let orig = orig.display();
            return row(
                Level::Fail,
                format!(
                    "the stub is gone, its program is at {orig}; `px unlock {name}` puts it back"
                ),
            );
        }
        (Err(_), None) if lock => return row(Level::Fail, "nothing to lock".into()),
        (Err(_), None) => return off(),
    };
    let orig = format!(".px-orig.{}", file_name(&found.real));
    // Hard links elsewhere run the program without the stub (`px lock` allows them).
    let unlocked = match found.other_links {
        0 => None,
        1 => Some("1 other hard link is not locked".to_string()),
        n => Some(format!("{n} other hard links are not locked")),
    };
    let aside = unlocked
        .as_ref()
        .map_or(String::new(), |note| format!(" ({note})"));
    match (&found.status, lock) {
        (Status::Damaged, _) => row(
            Level::Fail,
            format!(
                "{} is a stub, but its {orig} is gone; `px lock {name}` repairs an interrupted \
                 lock, otherwise reinstall the program",
                found.real.display()
            ),
        ),
        (Status::Locked, true) => {
            let note = unlocked.map_or(String::new(), |note| format!("; {note}"));
            row(Level::Ok, format!("locked (stub -> {orig}{note})"))
        }
        (Status::Outdated, true) => row(
            Level::Warn,
            format!(
                "locked{aside}, but the stub runs a px that is gone or another one; the next \
                 start through px or `px lock {name}` renews it"
            ),
        ),
        (Status::Outdated, false) => row(
            Level::Fail,
            format!(
                "`lock = false`, but locked{aside} by a stub that runs a px that is gone or \
                 another one, and nothing renews it; run `px lock {name}` or `px unlock {name}`"
            ),
        ),
        (Status::Locked, false) => row(
            Level::Off,
            format!("`lock = false`, but locked on disk{aside}; `px unlock {name}` undoes it"),
        ),
        (Status::Unlocked | Status::Skipped(_), false) => off(),
        (Status::Unlocked, true) => row(Level::Fail, format!("not locked; run `px lock {name}`")),
        (Status::Skipped(reason), true) if matches!(shadow, Level::Off | Level::Fail) => row(
            Level::Fail,
            format!("skipped: {reason}, and `shadow` does not protect it either"),
        ),
        (Status::Skipped(reason), true) => row(Level::Warn, format!("skipped: {reason}")),
    }
}

fn duplicates_row(bin: &Path, others: &[Other]) -> Row {
    if others.is_empty() {
        // Redact `bin` if a share link was accidentally pasted into the config.
        let whole = bin.to_string_lossy();
        let name = match hide_link(&whole) {
            shown if shown == whole => file_name(bin),
            hidden => hidden.to_string(),
        };
        return Row::new(
            "duplicates",
            Level::None,
            format!("no other `{name}` in PATH"),
        );
    }
    let others: Vec<String> = others
        .iter()
        .map(|other| {
            let state = if other.locked { "locked" } else { "not locked" };
            format!("{} ({state})", other.entry.display())
        })
        .collect();
    Row::new("duplicates", Level::Warn, others.join(", "))
}

fn file_name(path: &Path) -> String {
    let name = path.file_name().unwrap_or(path.as_os_str());
    name.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::tempdir::TempDir;

    const CONFIG: &str = "/home/user/.config/px/config.toml";
    const SHADOW: &str = "/home/user/.local/share/px/bin";

    /// Reference output for a healthy installation.
    const EXAMPLE: &str = "\
[core]
  config      OK    /home/user/.config/px/config.toml (mode 0600, default_node: node_a)
  shadow_dir  OK    PATH[0] is /home/user/.local/share/px/bin
  mihomo      OK    /home/user/.local/bin/mihomo
  sandbox     OK    linux namespaces (user+net+mnt+uts) + seccomp
  ssh/ts      OK    allow_ssh=true, allow_tailscale=true

[target: mytool]
  shadow      OK    PATH[0] /home/user/.local/share/px/bin/mytool -> px
  real_bin    OK    /opt/mytool/bin/mytool
  file_lock   OK    locked (stub -> .px-orig.mytool)
  duplicates  NONE  no other `mytool` in PATH
";

    fn loaded(toml: &str) -> LoadedConfig {
        LoadedConfig {
            config: toml::from_str(toml).unwrap(),
            dir: "/home/user/.config/px".into(),
            path: CONFIG.into(),
            exists: true,
        }
    }

    fn hit(index: usize, path: &str, in_shadow_dir: bool, is: Is) -> Option<Hit> {
        Some(Hit {
            index,
            path: path.into(),
            in_shadow_dir,
            is,
        })
    }

    fn program(symlink: bool) -> Is {
        Is::Program { symlink }
    }

    fn found(entry: &str, real: &str, status: Status) -> std::result::Result<Found, String> {
        Ok(Found {
            entry: entry.into(),
            real: real.into(),
            status,
            other_links: 0,
        })
    }

    fn inspection(found: std::result::Result<Found, String>) -> Inspection {
        Inspection {
            found,
            others: Vec::new(),
            stranded: None,
        }
    }

    /// All checks healthy for every target in `loaded`.
    fn healthy(loaded: &LoadedConfig) -> Facts<'_> {
        let targets = loaded.config.targets.iter().map(|(name, target)| {
            let link = format!("{SHADOW}/{name}");
            let bin = target.bin.to_str().unwrap();
            TargetFacts {
                name: name.as_str(),
                target,
                hit: Ok(hit(0, &link, true, Is::ThisPx)),
                inspection: inspection(found(bin, bin, Status::Locked)),
                followed: false,
            }
        });
        Facts {
            config: Ok(Configured {
                loaded,
                mode: Ok(0o600),
                shadow_dir: Ok(SHADOW.into()),
                shadow_index: Some(0),
                targets: targets.collect(),
            }),
            mihomo: Some("/home/user/.local/bin/mihomo".into()),
            sandbox: linux_sandbox_row(true, true, false),
        }
    }

    fn example() -> LoadedConfig {
        loaded(
            r#"
            default_node = "node_a"
            [nodes]
            node_a = "anytls://secret@example.com"
            [targets.mytool]
            bin = "/opt/mytool/bin/mytool"
            lock = true
            "#,
        )
    }

    fn report_of(facts: Facts<'_>) -> (String, bool) {
        render(&sections(facts))
    }

    #[test]
    fn the_example_of_the_specification_comes_out_byte_for_byte() {
        let loaded = example();
        assert_eq!(report_of(healthy(&loaded)), (EXAMPLE.to_string(), false));
    }

    #[test]
    fn the_config_warns_when_absent_unreadable_or_open_to_others_with_nodes() {
        let row = |level, detail: &str| Row::new("config", level, detail);
        let nodes = loaded("[nodes]\na = \"anytls://secret@host\"");
        let plain = loaded("default_node = \"a\"");
        assert_eq!(
            config_row(&nodes, &Ok(0o600)),
            row(
                Level::Ok,
                &format!("{CONFIG} (mode 0600, default_node: none)")
            )
        );
        assert_eq!(
            config_row(&plain, &Ok(0o644)),
            row(Level::Ok, &format!("{CONFIG} (mode 0644, default_node: a)"))
        );
        for mode in [0o640, 0o604, 0o610, 0o601, 0o4600] {
            let expected = match mode & 0o077 {
                0 => row(
                    Level::Ok,
                    &format!("{CONFIG} (mode 4600, default_node: none)"),
                ),
                _ => row(
                    Level::Warn,
                    &format!(
                        "{CONFIG} has mode {mode:04o} and holds the links of `[nodes]`; \
                         run `chmod 600 {CONFIG}`"
                    ),
                ),
            };
            assert_eq!(config_row(&nodes, &Ok(mode)), expected, "{mode:o}");
        }
        let denied = Err(io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(
            config_row(&plain, &denied),
            row(
                Level::Warn,
                &format!("cannot read the mode of {CONFIG}: permission denied")
            )
        );
        let absent = LoadedConfig {
            exists: false,
            ..loaded("")
        };
        let not_found = Err(io::Error::from(io::ErrorKind::NotFound));
        assert_eq!(
            config_row(&absent, &not_found),
            row(
                Level::Warn,
                &format!("{CONFIG} does not exist; px uses the defaults")
            )
        );
    }

    #[test]
    fn the_shadow_directory_belongs_first_in_path() {
        let row = |level, detail: &str| Row::new("shadow_dir", level, detail);
        let shadowed = loaded("[targets.a]\nbin = \"a\"\nshadow = false\n[targets.b]\nbin = \"b\"");
        let dir = Ok(PathBuf::from(SHADOW));
        let init = "add `eval \"$(px init <shell>)\"` to the shell's startup file \
                    (fish: `px init fish | source`)";
        assert_eq!(
            shadow_dir_row(&shadowed.config, &dir, Some(0)),
            row(Level::Ok, &format!("PATH[0] is {SHADOW}"))
        );
        assert_eq!(
            shadow_dir_row(&shadowed.config, &dir, Some(2)),
            row(
                Level::Warn,
                &format!("{SHADOW} is PATH[2], not PATH[0]; {init}")
            )
        );
        assert_eq!(
            shadow_dir_row(&shadowed.config, &dir, None),
            row(Level::Warn, &format!("{SHADOW} is not in PATH; {init}"))
        );
        let unknown = Err("cannot determine the home directory".to_string());
        assert_eq!(
            shadow_dir_row(&shadowed.config, &unknown, None),
            row(Level::Fail, "cannot determine the home directory")
        );
        let off = row(Level::Off, "no target has `shadow = true`");
        let unshadowed = loaded("[targets.a]\nbin = \"a\"\nshadow = false");
        assert_eq!(shadow_dir_row(&unshadowed.config, &unknown, None), off);
        assert_eq!(shadow_dir_row(&loaded("").config, &dir, None), off);
    }

    #[test]
    fn mihomo_the_sandbox_and_the_switches_are_judged_from_their_facts() {
        let mihomo = Path::new("/usr/bin/mihomo");
        assert_eq!(
            mihomo_row(Some(mihomo)),
            Row::new("mihomo", Level::Ok, "/usr/bin/mihomo")
        );
        assert_eq!(
            mihomo_row(None),
            Row::new(
                "mihomo",
                Level::Warn,
                "not installed; px downloads it on first run"
            )
        );

        let sandbox = |level, detail: &str| Row::new("sandbox", level, detail);
        let namespaces = "linux namespaces (user+net+mnt+uts) + seccomp";
        let fallback = "unprivileged namespaces are not available here; \
                        px falls back to host mode (landlock + seccomp)";
        let host = "linux host mode (landlock + seccomp), as `linux_namespaces = false` asks";
        let inside = "; this process is itself in a sandbox, which shows files as the sandbox \
                      does; run `px doctor` outside it";
        for (wanted, available, level, detail) in [
            (true, true, Level::Ok, namespaces),
            (true, false, Level::Warn, fallback),
            (false, true, Level::Ok, host),
            (false, false, Level::Ok, host),
        ] {
            let outside = linux_sandbox_row(wanted, available, false);
            assert_eq!(outside, sandbox(level, detail));
            // Never better than a warning from inside a sandbox.
            let within = linux_sandbox_row(wanted, available, true);
            assert_eq!(within, sandbox(Level::Warn, &format!("{detail}{inside}")));
        }
        assert_eq!(
            macos_sandbox_row(false),
            sandbox(Level::Ok, "macos seatbelt")
        );
        assert_eq!(
            macos_sandbox_row(true),
            sandbox(
                Level::Fail,
                "already inside a sandbox, and macOS gives a process only one; \
                 run px outside it"
            )
        );

        let config = loaded("allow_ssh = false");
        assert_eq!(
            switches_row(&config.config),
            Row::new("ssh/ts", Level::Ok, "allow_ssh=false, allow_tailscale=true")
        );
    }

    #[test]
    fn a_target_is_shadowed_only_by_this_px_in_the_shadow_directory() {
        let row = |level, detail: &str| Row::new("shadow", level, detail);
        let advice = "run `px sync` and load `px init <shell>` from the shell's startup file";
        let link = format!("{SHADOW}/tool");
        assert_eq!(
            shadow_row("tool", false, Ok(None)),
            row(Level::Off, "`shadow = false`")
        );
        assert_eq!(
            shadow_row("tool", true, Ok(hit(0, &link, true, Is::ThisPx))),
            row(Level::Ok, &format!("PATH[0] {link} -> px"))
        );
        // Reports the actual `PATH` index even when `shadow_dir` is not `PATH[0]`.
        assert_eq!(
            shadow_row("tool", true, Ok(hit(3, &link, true, Is::ThisPx))),
            row(Level::Ok, &format!("PATH[3] {link} -> px"))
        );
        let old = || Is::OtherPx("/old/bin/px".into());
        assert_eq!(
            shadow_row("tool", true, Ok(hit(0, &link, true, old()))),
            row(
                Level::Warn,
                &format!("PATH[0] {link} -> /old/bin/px, another px; run `px sync`")
            )
        );
        // Any non-px executable in the shadow slot blocks shadowing.
        assert_eq!(
            shadow_row("tool", true, Ok(hit(0, &link, true, program(true)))),
            row(
                Level::Fail,
                &format!("PATH[0] {link} is not px; run `px sync`")
            )
        );
        assert_eq!(
            shadow_row("tool", true, Ok(hit(0, &link, true, program(false)))),
            row(
                Level::Fail,
                &format!(
                    "PATH[0] {link} is not px and not a symlink; move it away and run `px sync`"
                )
            )
        );

        let manual = "/usr/local/bin/tool";
        assert_eq!(
            shadow_row("tool", true, Ok(hit(1, manual, false, Is::ThisPx))),
            row(
                Level::Warn,
                &format!("PATH[1] {manual} -> px, a link outside the shadow directory; {advice}")
            )
        );
        assert_eq!(
            shadow_row("tool", true, Ok(hit(1, manual, false, old()))),
            row(
                Level::Warn,
                &format!(
                    "PATH[1] {manual} -> /old/bin/px, another px outside the shadow directory; \
                     {advice}"
                )
            )
        );
        for symlink in [true, false] {
            let other = hit(0, "/usr/bin/tool", false, program(symlink));
            assert_eq!(
                shadow_row("tool", true, Ok(other)),
                row(
                    Level::Fail,
                    &format!("PATH[0] /usr/bin/tool is not px; {advice}")
                )
            );
        }
        assert_eq!(
            shadow_row("tool", true, Ok(None)),
            row(Level::Fail, &format!("no `tool` in PATH; {advice}"))
        );
        assert_eq!(
            shadow_row("a/b", true, Err("`a/b` contains a `/`".into())),
            row(Level::Fail, "`a/b` contains a `/`")
        );
    }

    #[test]
    fn real_bin_shows_the_entry_and_the_file_it_leads_to() {
        let row = |level, detail: &str| Row::new("real_bin", level, detail);
        let found = found("/usr/local/bin/tool", "/opt/tool/1.2/tool", Status::Locked);
        assert_eq!(
            real_bin_row(&found, true),
            row(Level::Ok, "/usr/local/bin/tool -> /opt/tool/1.2/tool")
        );
        assert_eq!(
            real_bin_row(&found, false),
            row(Level::Ok, "/usr/local/bin/tool")
        );
        assert_eq!(
            real_bin_row(&Err("no `tool` in PATH".into()), true),
            row(Level::Fail, "no `tool` in PATH")
        );
    }

    #[test]
    fn real_bin_follows_a_link_or_a_shim_but_not_a_linked_directory() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        fs::create_dir_all(at("real/bin")).unwrap();
        fs::write(at("real/bin/tool"), "").unwrap();
        symlink("real", at("linked")).unwrap();
        symlink("tool", at("real/bin/alias")).unwrap();
        let real = at("real/bin/tool").canonicalize().unwrap();
        let leads = |entry: &str, real: &Path| {
            followed(&Found {
                entry: at(entry),
                real: real.into(),
                status: Status::Unlocked,
                other_links: 0,
            })
        };
        assert!(!leads("real/bin/tool", &real));
        assert!(!leads("linked/bin/tool", &real));
        assert!(leads("linked/bin/alias", &real));
        // A shim: the entry is a file of its own.
        assert!(leads("real/bin/tool", Path::new("/opt/tool/1.2/tool")));
    }

    #[test]
    fn file_lock_judges_every_state_on_disk_against_the_config() {
        let (ok, warn, fail, off) = (Level::Ok, Level::Warn, Level::Fail, Level::Off);
        let real = "/opt/tool/1.2/tool";
        let at = |status| found("/usr/local/bin/tool", real, status);
        let skipped = || at(Status::Skipped("owned by root".into()));
        let missing = Err("no `tool` in PATH".to_string());
        let unlock = "`lock = false`, but locked on disk; `px unlock tool` undoes it";
        let damaged = format!(
            "{real} is a stub, but its .px-orig.tool is gone; `px lock tool` repairs an \
             interrupted lock, otherwise reinstall the program"
        );
        let raised = "skipped: owned by root, and `shadow` does not protect it either";
        let locked = "locked (stub -> .px-orig.tool)";
        let unlocked = "not locked; run `px lock tool`";
        let outdated = "locked, but the stub runs a px that is gone or another one; \
                        the next start through px or `px lock tool` renews it";
        let unrenewed = "`lock = false`, but locked by a stub that runs a px that is gone or \
                         another one, and nothing renews it; run `px lock tool` or `px unlock tool`";
        let cases = [
            (false, at(Status::Unlocked), ok, off, "`lock = false`"),
            (false, skipped(), ok, off, "`lock = false`"),
            (false, at(Status::Locked), ok, off, unlock),
            (false, at(Status::Damaged), ok, fail, damaged.as_str()),
            (false, missing.clone(), ok, off, "`lock = false`"),
            (true, at(Status::Locked), ok, ok, locked),
            (true, at(Status::Outdated), ok, warn, outdated),
            (true, at(Status::Outdated), fail, warn, outdated),
            (false, at(Status::Outdated), ok, fail, unrenewed),
            (true, at(Status::Damaged), ok, fail, damaged.as_str()),
            (true, skipped(), ok, warn, "skipped: owned by root"),
            (true, skipped(), warn, warn, "skipped: owned by root"),
            (true, skipped(), off, fail, raised),
            (true, skipped(), fail, fail, raised),
            (true, at(Status::Unlocked), ok, fail, unlocked),
            (true, missing, ok, fail, "nothing to lock"),
        ];
        for (lock, found, shadow, level, detail) in cases {
            assert_eq!(
                file_lock_row("tool", lock, &inspection(found.clone()), shadow),
                Row::new("file_lock", level, detail),
                "lock = {lock}, {found:?}, shadow {shadow:?}"
            );
        }
    }

    #[test]
    fn file_lock_counts_the_hard_links_a_lock_leaves_unlocked() {
        let linked = |status, other_links| {
            inspection(Ok(Found {
                other_links,
                ..found("/opt/bin/tool", "/opt/pkg/tool.exe", status).unwrap()
            }))
        };
        let row =
            |lock, status, links| file_lock_row("tool", lock, &linked(status, links), Level::Ok);
        let (one, two) = (
            "1 other hard link is not locked",
            "2 other hard links are not locked",
        );
        assert_eq!(
            row(true, Status::Locked, 1),
            Row::new(
                "file_lock",
                Level::Ok,
                format!("locked (stub -> .px-orig.tool.exe; {one})")
            )
        );
        assert_eq!(
            row(true, Status::Locked, 2).detail,
            format!("locked (stub -> .px-orig.tool.exe; {two})")
        );
        let outdated = row(true, Status::Outdated, 2);
        assert_eq!(outdated.level, Level::Warn);
        assert!(
            outdated
                .detail
                .starts_with(&format!("locked ({two}), but the stub runs ")),
            "{outdated:?}"
        );
        let off = row(false, Status::Locked, 1);
        assert_eq!(off.level, Level::Off);
        assert_eq!(
            off.detail,
            format!("`lock = false`, but locked on disk ({one}); `px unlock tool` undoes it")
        );
        assert!(
            row(false, Status::Outdated, 1)
                .detail
                .contains(&format!("locked ({one}) by"))
        );
    }

    #[test]
    fn file_lock_says_where_the_program_of_a_deleted_stub_is() {
        let orig = PathBuf::from("/opt/bin/.px-orig.tool");
        for lock in [true, false] {
            let gone = Inspection {
                found: Err("cannot execute /opt/bin/tool: No such file or directory".into()),
                others: Vec::new(),
                stranded: Some(orig.clone()),
            };
            assert_eq!(
                file_lock_row("tool", lock, &gone, Level::Ok),
                Row::new(
                    "file_lock",
                    Level::Fail,
                    "the stub is gone, its program is at /opt/bin/.px-orig.tool; \
                     `px unlock tool` puts it back"
                ),
                "lock = {lock}"
            );
        }
    }

    #[test]
    fn duplicates_are_listed_with_their_lock_state() {
        assert_eq!(
            duplicates_row(Path::new("/opt/tool/bin/tool"), &[]),
            Row::new("duplicates", Level::None, "no other `tool` in PATH")
        );
        assert_eq!(
            duplicates_row(Path::new("tool"), &[]),
            Row::new("duplicates", Level::None, "no other `tool` in PATH")
        );
        let other = |entry: &str, locked| Other {
            entry: entry.into(),
            locked,
        };
        let others = [other("/usr/bin/tool", false), other("/snap/bin/tool", true)];
        assert_eq!(
            duplicates_row(Path::new("tool"), &others),
            Row::new(
                "duplicates",
                Level::Warn,
                "/usr/bin/tool (not locked), /snap/bin/tool (locked)"
            )
        );
    }

    #[test]
    fn labels_and_statuses_of_any_length_line_up() {
        let section = |title: &str, rows| Section {
            title: title.into(),
            rows,
        };
        let sections = [
            section(
                "one",
                vec![
                    Row::new("a", Level::Ok, "1"),
                    Row::new("shadow_dir", Level::None, "2 2"),
                ],
            ),
            section(
                "two",
                vec![
                    Row::new("file_lock", Level::Off, "3"),
                    Row::new("duplicates", Level::Warn, "4"),
                ],
            ),
        ];
        let (text, failed) = render(&sections);
        assert_eq!(
            text,
            "[one]\n  a           OK    1\n  shadow_dir  NONE  2 2\n\n\
             [two]\n  file_lock   OFF   3\n  duplicates  WARN  4\n"
        );
        assert!(!failed);
        for line in text.lines().filter(|line| line.starts_with("  ")) {
            assert_eq!(line.find(|c: char| c.is_ascii_digit()), Some(20), "{line}");
        }
    }

    #[test]
    fn the_report_fails_exactly_when_a_line_says_fail() {
        let all = [Level::Ok, Level::Warn, Level::Off, Level::None, Level::Fail];
        for count in 0..=all.len() {
            let rows = all[..count]
                .iter()
                .map(|&level| Row::new("row", level, "detail"))
                .collect();
            let (text, failed) = render(&[Section {
                title: "core".into(),
                rows,
            }]);
            assert_eq!(failed, text.contains("FAIL"), "{text}");
            assert_eq!(failed, count == all.len());
        }

        // A single bad target is enough.
        let loaded = example();
        let mut facts = healthy(&loaded);
        if let Ok(configured) = &mut facts.config {
            configured.targets[0].inspection = inspection(found(
                "/opt/mytool/bin/mytool",
                "/opt/mytool/bin/mytool",
                Status::Unlocked,
            ));
        }
        let (text, failed) = report_of(facts);
        assert!(failed);
        assert!(
            text.contains("  file_lock   FAIL  not locked; run `px lock mytool`\n"),
            "{text}"
        );
    }

    #[test]
    fn a_config_that_failed_leaves_only_what_needs_none() {
        let error = anyhow::anyhow!("line 3, column 1: unknown field `nodez`")
            .context(format!("invalid config {CONFIG}"));
        let facts = Facts {
            config: Err(&error),
            mihomo: None,
            sandbox: linux_sandbox_row(true, false, false),
        };
        let expected = format!(
            "[core]\n\
             \x20 config      FAIL  invalid config {CONFIG}: line 3, column 1: unknown field `nodez`\n\
             \x20 mihomo      WARN  not installed; px downloads it on first run\n\
             \x20 sandbox     WARN  unprivileged namespaces are not available here; \
             px falls back to host mode (landlock + seccomp)\n"
        );
        assert_eq!(report_of(facts), (expected, true));
    }

    #[test]
    fn a_path_taken_over_by_another_directory_fails_the_target() {
        let loaded = example();
        let mut facts = healthy(&loaded);
        if let Ok(configured) = &mut facts.config {
            configured.shadow_index = Some(1);
            let nvm = "/home/user/.nvm/bin/mytool";
            configured.targets[0].hit = Ok(hit(0, nvm, false, program(true)));
        }
        let (text, failed) = report_of(facts);
        assert!(failed);
        let lines: Vec<_> = text.lines().filter(|line| line.contains("PATH[")).collect();
        assert_eq!(
            lines,
            [
                format!(
                    "  shadow_dir  WARN  {SHADOW} is PATH[1], not PATH[0]; \
                     add `eval \"$(px init <shell>)\"` to the shell's startup file \
                     (fish: `px init fish | source`)"
                ),
                "  shadow      FAIL  PATH[0] /home/user/.nvm/bin/mytool is not px; \
                 run `px sync` and load `px init <shell>` from the shell's startup file"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn a_skipped_lock_fails_when_shadow_does_not_protect_the_target() {
        let loaded = loaded("[targets.tool]\nbin = \"/opt/tool\"\nlock = true");
        let mut facts = healthy(&loaded);
        if let Ok(configured) = &mut facts.config {
            let target = &mut configured.targets[0];
            target.hit = Ok(None);
            let skipped = Status::Skipped("in a read-only file system".into());
            target.inspection = inspection(found("/opt/tool", "/opt/tool", skipped));
        }
        let (text, failed) = report_of(facts);
        assert!(failed);
        assert!(
            text.contains(
                "  file_lock   FAIL  skipped: in a read-only file system, \
                 and `shadow` does not protect it either\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn share_links_typed_into_the_config_are_never_printed() {
        let loaded = loaded(
            r#"
            default_node = "anytls://secret@host"
            [nodes]
            a = "anytls://secret@host"
            [targets."anytls://secret@host"]
            bin = "anytls://secret@host"
            lock = true
            "#,
        );
        let mut facts = healthy(&loaded);
        if let Ok(configured) = &mut facts.config {
            configured.mode = Ok(0o600);
            let target = &mut configured.targets[0];
            target.hit = Ok(None);
            target.inspection = inspection(found("/opt/tool", "/opt/tool", Status::Unlocked));
        }
        let (text, _) = report_of(facts);
        assert!(!text.contains("secret"), "{text}");
        for expected in [
            "default_node: <share link>)",
            "[target: <share link>]",
            "no `<share link>` in PATH",
            "run `px lock <share link>`",
            "no other `<share link>` in PATH",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        let shadow = shadow_row("t", true, Err("`anytls://secret@host` has a `/`".into()));
        assert_eq!(shadow, Row::new("shadow", Level::Fail, "<share link>"));
        let real_bin = real_bin_row(&Err("cannot find anytls://secret@host".into()), true);
        assert_eq!(real_bin, Row::new("real_bin", Level::Fail, "<share link>"));
    }

    #[test]
    fn targets_are_gathered_from_the_given_path_in_the_order_of_their_names() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        for name in ["shadow", "bin"] {
            fs::create_dir(at(name)).unwrap();
        }
        symlink(std::env::current_exe().unwrap(), at("shadow/zeta")).unwrap();
        symlink("/bin/sh", at("shadow/other")).unwrap();
        symlink("/bin/sh", at("bin/alpha")).unwrap();
        // Never executed; only mode bits are inspected.
        for name in ["old/px", "shadow/copy"] {
            fs::create_dir_all(at(name).parent().unwrap()).unwrap();
            fs::write(at(name), "").unwrap();
            fs::set_permissions(at(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
        symlink(at("old/px"), at("shadow/older")).unwrap();
        fs::write(at("config.toml"), "").unwrap();
        fs::set_permissions(at("config.toml"), fs::Permissions::from_mode(0o640)).unwrap();
        let loaded = LoadedConfig {
            config: toml::from_str(
                r#"
                [targets.zeta]
                bin = "/nonexistent/zeta"
                [targets.alpha]
                bin = "/nonexistent/alpha"
                [targets.Mid]
                bin = "/nonexistent/mid"
                shadow = false
                [targets.other]
                bin = "/nonexistent/other"
                [targets.older]
                bin = "/nonexistent/older"
                [targets.copy]
                bin = "/nonexistent/copy"
                "#,
            )
            .unwrap(),
            dir: dir.path().into(),
            path: at("config.toml"),
            exists: true,
        };
        let path = std::env::join_paths([at("shadow"), at("bin")]).unwrap();
        let configured = configured(&loaded, &path, Ok(at("shadow")));
        assert_eq!(configured.mode.as_ref().unwrap(), &0o640);
        assert_eq!(configured.shadow_index, Some(0));
        let hits: Vec<_> = configured
            .targets
            .iter()
            .map(|facts| (facts.name, facts.hit.as_ref().unwrap()))
            .collect();
        let hit = |index, name: &str, in_shadow_dir, is| Hit {
            index,
            path: at(name),
            in_shadow_dir,
            is,
        };
        let older = Is::OtherPx(at("old/px"));
        assert_eq!(
            hits,
            [
                ("Mid", &None),
                ("alpha", &Some(hit(1, "bin/alpha", false, program(true)))),
                ("copy", &Some(hit(0, "shadow/copy", true, program(false)))),
                ("older", &Some(hit(0, "shadow/older", true, older))),
                ("other", &Some(hit(0, "shadow/other", true, program(true)))),
                ("zeta", &Some(hit(0, "shadow/zeta", true, Is::ThisPx))),
            ]
        );

        let facts = Facts {
            config: Ok(configured),
            mihomo: None,
            sandbox: linux_sandbox_row(true, true, false),
        };
        let titles: Vec<_> = sections(facts).into_iter().map(|s| s.title).collect();
        let expected = [
            "core",
            "target: Mid",
            "target: alpha",
            "target: copy",
            "target: older",
            "target: other",
            "target: zeta",
        ];
        assert_eq!(titles, expected);
    }

    #[test]
    fn the_mode_is_that_of_the_file() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("config.toml");
        fs::write(&file, "").unwrap();
        for mode in [0o600, 0o644, 0o711] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(mode_of(&file).unwrap(), mode);
            // Follows symlinks, matching `config::load`.
            let link = dir.path().join(format!("link{mode:o}"));
            symlink(&file, &link).unwrap();
            assert_eq!(mode_of(&link).unwrap(), mode);
        }
        let error = mode_of(&dir.path().join("missing")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn mihomo_is_looked_for_where_px_looks_for_it() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        for name in ["plain", "bin", "home/.local/bin", "empty/.local/bin"] {
            fs::create_dir_all(at(name)).unwrap();
        }
        // Never executed; only mode bits are inspected.
        let file = |name: &str, mode| {
            fs::write(at(name), "").unwrap();
            fs::set_permissions(at(name), fs::Permissions::from_mode(mode)).unwrap();
        };
        file("plain/mihomo", 0o644);
        file("bin/mihomo", 0o755);
        file("home/.local/bin/mihomo", 0o755);
        file("empty/.local/bin/mihomo", 0o600);
        let path = |dirs: &[&str]| {
            std::env::join_paths(dirs.iter().map(|name| dir.path().join(name))).unwrap()
        };
        let home = at("home").into_os_string();
        let empty = at("empty").into_os_string();

        let both = path(&["plain", "bin"]);
        assert_eq!(find_mihomo(&both, Some(&home)), Some(at("bin/mihomo")));
        let plain = path(&["plain"]);
        let installed = Some(at("home/.local/bin/mihomo"));
        assert_eq!(find_mihomo(&plain, Some(&home)), installed);
        assert_eq!(find_mihomo(&plain, Some(&empty)), None);
        assert_eq!(find_mihomo(&plain, Some(OsStr::new(""))), None);
        assert_eq!(find_mihomo(&plain, None), None);
        assert_eq!(find_mihomo(OsStr::new(""), None), None);
    }

    #[test]
    fn the_first_hit_counts_every_entry_of_path() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        for name in ["a", "b", "c/tool", "d", "e"] {
            fs::create_dir_all(at(name)).unwrap();
        }
        fs::write(at("b/tool"), "").unwrap();
        symlink("/bin/sh", at("d/tool")).unwrap();
        symlink("/bin/sh", at("e/tool")).unwrap();
        let mut entries = vec![OsString::from("relative")];
        entries.extend(["a", "b", "c", "d", "e"].map(|name| at(name).into_os_string()));
        let path = std::env::join_paths(&entries).unwrap();
        let tool = OsStr::new("tool");
        assert_eq!(first_in_path(tool, &path), Some((4, at("d/tool"))));
        assert_eq!(first_in_path(OsStr::new("none"), &path), None);
        assert_eq!(first_in_path(tool, OsStr::new("")), None);
    }

    #[test]
    fn the_shadow_directory_is_found_in_path_by_any_spelling() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        fs::create_dir_all(at("data/px/bin")).unwrap();
        fs::create_dir(at("other")).unwrap();
        symlink("data", at("link")).unwrap();
        let shadow = at("data/px/bin");
        let index =
            |entries: &[OsString]| index_in(&std::env::join_paths(entries).unwrap(), &shadow);
        let spelled = |text: &str| OsString::from(format!("{}/{text}", dir.path().display()));
        let other = spelled("other");

        assert_eq!(index(&[spelled("data/px/bin")]), Some(0));
        assert_eq!(index(&[other.clone(), spelled("data/px/bin/")]), Some(1));
        assert_eq!(index(&[other.clone(), spelled("link/px/bin")]), Some(1));
        assert_eq!(index(&[other.clone(), spelled("data/px/./bin")]), Some(1));
        assert_eq!(index(&["relative".into(), spelled("data/px/bin")]), Some(1));
        assert_eq!(index(&[other.clone(), spelled("data/px")]), None);
        assert_eq!(index(&[other]), None);
        // Before the first `px sync` the directory need not exist.
        let missing = at("none/px/bin");
        let entries = std::env::join_paths([at("other"), missing.clone()]).unwrap();
        assert_eq!(index_in(&entries, &missing), Some(1));
    }
}
