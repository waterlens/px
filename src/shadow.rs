//! Shadow `PATH` directory (`px sync` and `px init`): `<target> -> px` symlinks
//! kept ahead of the real binaries in `PATH`.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::cli::is_px;
use crate::node::hide_link;
use crate::paths;
use crate::types::{Config, Result, Shell};
use crate::util;

/// `px sync`: populate `paths::shadow_dir()` with `<target> -> px` symlinks
/// for all targets with `shadow = true`, and remove stale symlinks. Logs
/// changes to stderr.
pub fn sync(config: &Config) -> Result<()> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut say = |line: String| util::error_line(format_args!("{line}"));
    let (px, in_path) = paths::px_with_origin()?;
    sync_in(&paths::shadow_dir()?, &px, in_path, config, &path, &mut say)
}

/// `px init <shell>`: shell snippet that keeps `paths::shadow_dir()` first in
/// `PATH`. Does not load `config.toml`.
pub fn init(shell: Shell) -> Result<String> {
    script(shell, &paths::shadow_dir()?)
}

/// Validate that `name` is a single filename that `px` will not mistake for
/// its own binary.
pub fn check_name(name: &str) -> std::result::Result<(), String> {
    Err(if name.is_empty() {
        "the name is empty".into()
    } else if name == "." || name == ".." {
        format!("`{name}` is not a file name")
    } else if name.contains('/') {
        "the name contains `/`".into()
    } else if name.contains(char::is_control) {
        "the name contains a control character".into()
    } else if is_px(OsStr::new(name)) {
        format!("px would take a link called `{name}` for itself, not for a target")
    } else {
        return Ok(());
    })
}

/// Testable core of [`sync`]: `in_path` tells whether `px` is a `px` entry of
/// `PATH`, `path` is `PATH`, and diagnostics go to `say`.
fn sync_in(
    dir: &Path,
    px: &Path,
    in_path: bool,
    config: &Config,
    path: &OsStr,
    say: &mut dyn FnMut(String),
) -> Result<()> {
    let wanted: Vec<&str> = config
        .targets
        .iter()
        .filter(|(_, target)| target.shadow)
        .map(|(name, _)| name.as_str())
        .collect();
    for name in &wanted {
        if let Err(why) = check_name(name) {
            bail!(
                "cannot link target `{}` to px: {why}; set `shadow = false` for it",
                hide_link(&name.escape_debug().to_string())
            );
        }
    }
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let _lock = lock(dir)?;

    let mut said = 0;
    let mut tell = |line: String| {
        said += 1;
        say(line);
    };
    let mut blocked = 0;
    for name in &wanted {
        let link = dir.join(name);
        match fs::symlink_metadata(&link) {
            Ok(meta) if meta.is_symlink() => {
                let old = fs::read_link(&link)
                    .with_context(|| format!("cannot read {}", link.display()))?;
                // Another spelling of this px stays only when `PATH` offers
                // none: a path from `current_exe()` may vanish with an upgrade.
                let keep = old == px || (!in_path && is_this_px(&dir.join(&old)));
                if !keep {
                    replace(&link, px)?;
                    tell(format!(
                        "changed {} -> {} (was {})",
                        link.display(),
                        px.display(),
                        old.display()
                    ));
                }
            }
            // Non-symlinks were not created by px; leave them untouched.
            Ok(_) => {
                blocked += 1;
                tell(format!(
                    "cannot link `{name}`: {} is not a symlink, px leaves it alone; move it \
                     away or set `shadow = false` for `{name}`",
                    link.display()
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                symlink(px, &link).with_context(|| format!("cannot create {}", link.display()))?;
                tell(format!("created {} -> {}", link.display(), px.display()));
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", link.display()));
            }
        }
    }

    // Remove every other symlink: of deleted or `shadow = false` targets,
    // foreign ones, and leftover `.px-sync.*` temps.
    let keep: BTreeSet<&OsStr> = wanted.iter().map(OsStr::new).collect();
    let mut stale = Vec::new();
    let reading = || format!("cannot read {}", dir.display());
    for entry in fs::read_dir(dir).with_context(reading)? {
        let entry = entry.with_context(reading)?;
        let is_symlink = entry.file_type().with_context(reading)?.is_symlink();
        if is_symlink && !keep.contains(entry.file_name().as_os_str()) {
            stale.push(entry.path());
        }
    }
    stale.sort();
    for link in stale {
        fs::remove_file(&link).with_context(|| format!("cannot remove {}", link.display()))?;
        tell(format!("removed {}", link.display()));
    }

    if said == 0 {
        say(format!("{} is up to date", dir.display()));
    }
    if !wanted.is_empty() && !first_in(dir, path) {
        say(format!(
            "{} is not first in PATH; load `px init <shell>` from the shell's startup file",
            dir.display()
        ));
    }
    match blocked {
        0 => Ok(()),
        _ => bail!("cannot make {blocked} of the {} links", wanted.len()),
    }
}

/// True if `target` already resolves to the running `px` under the name `px`,
/// avoiding needless churn when `PATH` lacks px (e.g. under cron).
fn is_this_px(target: &Path) -> bool {
    target.file_name() == Some(OsStr::new("px")) && paths::is_this_binary(target)
}

/// Acquire an exclusive `flock` on `<dir>.lock` (kept outside `dir` so it
/// cannot collide with a target name, and opened writable for NFS). Times out
/// if another process holds it for more than 10s.
fn lock(dir: &Path) -> Result<File> {
    let Some(name) = dir.file_name() else {
        bail!("cannot lock {}: it has no name", dir.display());
    };
    let mut name = name.to_owned();
    name.push(".lock");
    let path = dir.with_file_name(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        // SAFETY: plain system call on an open descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::WouldBlock if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            io::ErrorKind::WouldBlock => {
                bail!(
                    "cannot lock {}: another px has held it too long",
                    path.display()
                )
            }
            io::ErrorKind::Interrupted => {}
            _ => return Err(error).with_context(|| format!("cannot lock {}", path.display())),
        }
    }
}

/// Atomically repoint `link` at `px` via a temporary symlink and `rename`.
fn replace(link: &Path, px: &Path) -> Result<()> {
    let temp = link.with_file_name(format!(".px-sync.{}", std::process::id()));
    symlink(px, &temp).with_context(|| format!("cannot create {}", temp.display()))?;
    fs::rename(&temp, link)
        .inspect_err(|_| {
            let _ = fs::remove_file(&temp);
        })
        .with_context(|| format!("cannot replace {}", link.display()))
}

/// Whether `dir` is the first entry in `path`, comparing canonical paths.
fn first_in(dir: &Path, path: &OsStr) -> bool {
    std::env::split_paths(path).next().is_some_and(|first| {
        first == dir
            || first
                .canonicalize()
                .is_ok_and(|first| dir.canonicalize().is_ok_and(|dir| dir == first))
    })
}

const DIR: &str = "@DIR@";

// Prompt hooks run before every prompt, so they stick to builtins and preserve
// `$?`. In bash < 5.1 `PROMPT_COMMAND` is a single command string, so `_px_hook`
// runs first and returns the prior exit status; in bash >= 5.1 each array
// element receives the command's status, so `_px_hook` appends last to run
// after anything else that modifies `PATH`.
const BASH: &str = r#"# Keeps the shadow directory of px first in PATH. At the end of
# ~/.bashrc: eval "$(px init bash)"
_px_hook() {
    local s=$? d=@DIR@ rest entry kept=
    case ${PATH-} in
    "$d" | "$d":*) return $s ;;
    esac
    rest=${PATH:+$PATH:}
    while [ -n "$rest" ]; do
        entry=${rest%%:*}
        rest=${rest#*:}
        [ "$entry" = "$d" ] || kept=$kept:$entry
    done
    PATH=$d$kept
    return $s
}
_px_hook
case ${PROMPT_COMMAND[*]-} in
*_px_hook*) ;;
*)
    if ((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 501)); then
        PROMPT_COMMAND+=(_px_hook)
    else
        PROMPT_COMMAND="_px_hook
${PROMPT_COMMAND-}"
    fi
    ;;
esac
"#;

// `emulate -L zsh` isolates the hook from user options (`GLOB_SUBST`,
// `KSH_ARRAYS`) so `$d` is matched literally. When `PATH` is empty, zsh
// exposes `path` as `[""]` (current directory); clear it first, matching bash.
// `add-zsh-hook` deduplicates automatically.
const ZSH: &str = r#"# Keeps the shadow directory of px first in PATH. At the end of
# ~/.zshrc: eval "$(px init zsh)"
_px_hook() {
    local s=$? d=@DIR@
    emulate -L zsh
    [[ ${path[1]-} == "$d" ]] && return $s
    [[ -n $PATH ]] || path=()
    path=("$d" "${(@)path:#$d}")
    return $s
}
_px_hook
autoload -Uz add-zsh-hook
add-zsh-hook precmd _px_hook
"#;

// Re-sourcing redefines `_px_hook` in place without duplicating the handler.
const FISH: &str = r#"# Keeps the shadow directory of px first in PATH. At the end of
# ~/.config/fish/config.fish: px init fish | source
function _px_hook --on-event fish_prompt
    set -l s $status
    set -l d @DIR@
    if test "$PATH[1]" != "$d"
        set -l kept
        for entry in $PATH
            test "$entry" = "$d"; or set -a kept $entry
        end
        set -gx PATH $d $kept
    end
    return $s
end
_px_hook
"#;

fn script(shell: Shell, dir: &Path) -> Result<String> {
    let advice = "set XDG_DATA_HOME to another directory";
    let Some(text) = dir.to_str() else {
        bail!(
            "cannot write `px init` for {}: the path is not valid UTF-8; {advice}",
            dir.display()
        );
    };
    let problem = if text.contains(char::is_control) {
        "contains a control character"
    } else if text.contains(':') {
        "contains `:`, which separates the entries of PATH"
    } else {
        return Ok(match shell {
            Shell::Bash => BASH.replace(DIR, &sh_quote(text)),
            Shell::Zsh => ZSH.replace(DIR, &sh_quote(text)),
            Shell::Fish => FISH.replace(DIR, &fish_quote(text)),
        });
    };
    bail!(
        "cannot write `px init` for {}: the path {problem}; {advice}",
        text.escape_debug()
    )
}

fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Single-quote `text` for fish, where `\` and `'` are escaped inside `'...'`.
fn fish_quote(text: &str) -> String {
    format!("'{}'", text.replace('\\', r"\\").replace('\'', r"\'"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::io::Write;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use super::*;
    use crate::tempdir::TempDir;

    #[test]
    fn a_link_has_one_name_that_is_not_px() {
        for name in [
            "tool",
            "python3.12",
            ".hidden",
            "a b",
            "-x",
            "it's",
            "工具",
            "pxx",
            "xpx",
            "PX",
            "px-tool",
            ".px",
            "...",
        ] {
            assert_eq!(check_name(name), Ok(()), "{name}");
        }
        for (name, why) in [
            ("", "the name is empty"),
            (".", "`.` is not a file name"),
            ("..", "`..` is not a file name"),
            ("a/b", "the name contains `/`"),
            ("/", "the name contains `/`"),
            ("tool/", "the name contains `/`"),
            ("a\nb", "the name contains a control character"),
            ("a\u{7f}", "the name contains a control character"),
            (
                "px",
                "px would take a link called `px` for itself, not for a target",
            ),
            (
                "px.1",
                "px would take a link called `px.1` for itself, not for a target",
            ),
            (
                "px.",
                "px would take a link called `px.` for itself, not for a target",
            ),
        ] {
            assert_eq!(check_name(name), Err(why.to_string()), "{name:?}");
        }
    }

    fn config(text: &str) -> Config {
        toml::from_str(text).unwrap()
    }

    type Synced = (Vec<String>, std::result::Result<(), String>);

    /// Sync to `px` found in `PATH`.
    fn sync_lines(dir: &Path, px: &Path, config: &Config, path: &OsStr) -> Synced {
        sync_from(dir, px, true, config, path)
    }

    fn sync_from(dir: &Path, px: &Path, in_path: bool, config: &Config, path: &OsStr) -> Synced {
        let mut lines = Vec::new();
        let result = sync_in(dir, px, in_path, config, path, &mut |line| lines.push(line));
        (lines, result.map_err(|error| format!("{error:#}")))
    }

    /// Map each entry in `dir` to `Some(target)` for symlinks or `None` otherwise.
    fn entries(dir: &Path) -> BTreeMap<String, Option<PathBuf>> {
        let mut found = BTreeMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            found.insert(name, fs::read_link(&path).ok());
        }
        found
    }

    #[test]
    fn sync_links_each_shadowed_target_to_px_and_nothing_else() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("data/px/bin");
        let at = |name: &str| dir.join(name);
        let (px, new_px) = (temp.path().join("one/px"), temp.path().join("two/px"));
        let first = dir.as_os_str().to_owned();
        let links = |px: &Path, names: &[&str]| -> BTreeMap<String, Option<PathBuf>> {
            names
                .iter()
                .map(|name| (name.to_string(), Some(px.to_path_buf())))
                .collect()
        };
        let text = "[targets.a]\nbin = \"x\"\n\
                    [targets.b]\nbin = \"x\"\nshadow = true\n\
                    [targets.c]\nbin = \"x\"\nshadow = false\n";

        let (lines, result) = sync_lines(&dir, &px, &config(text), &first);
        assert_eq!(result, Ok(()));
        assert_eq!(
            lines,
            [
                format!("created {} -> {}", at("a").display(), px.display()),
                format!("created {} -> {}", at("b").display(), px.display()),
            ]
        );
        assert_eq!(entries(&dir), links(&px, &["a", "b"]));

        let (lines, result) = sync_lines(&dir, &px, &config(text), &first);
        assert_eq!(result, Ok(()));
        assert_eq!(lines, [format!("{} is up to date", dir.display())]);

        // Binary moved, plus an orphaned `.px-sync.*` temp link from an interrupted run.
        symlink(&px, at(".px-sync.1")).unwrap();
        let (lines, result) = sync_lines(&dir, &new_px, &config(text), &first);
        assert_eq!(result, Ok(()));
        let changed = |name: &str| {
            let (link, new, old) = (at(name), new_px.display(), px.display());
            format!("changed {} -> {new} (was {old})", link.display())
        };
        assert_eq!(
            lines,
            [
                changed("a"),
                changed("b"),
                format!("removed {}", at(".px-sync.1").display()),
            ]
        );
        assert_eq!(entries(&dir), links(&new_px, &["a", "b"]));

        // `a` off, `b` gone, `c` on.
        let text = "[targets.a]\nbin = \"x\"\nshadow = false\n[targets.c]\nbin = \"x\"\n";
        let (lines, result) = sync_lines(&dir, &new_px, &config(text), &first);
        assert_eq!(result, Ok(()));
        assert_eq!(
            lines,
            [
                format!("created {} -> {}", at("c").display(), new_px.display()),
                format!("removed {}", at("a").display()),
                format!("removed {}", at("b").display()),
            ]
        );
        assert_eq!(entries(&dir), links(&new_px, &["c"]));

        // No shadowed targets left: remove remaining links without warning about PATH.
        let (lines, result) = sync_lines(&dir, &new_px, &config(""), OsStr::new("/bin"));
        assert_eq!(result, Ok(()));
        assert_eq!(lines, [format!("removed {}", at("c").display())]);
        assert_eq!(entries(&dir), links(&new_px, &[]));
    }

    #[test]
    fn syncs_at_the_same_time_all_succeed() {
        let temp = TempDir::new().unwrap();
        let dir = &temp.path().join("data/px/bin");
        let configs = &[
            config("[targets.a]\nbin = \"x\"\n[targets.b]\nbin = \"x\"\n"),
            config("[targets.b]\nbin = \"x\"\n[targets.c]\nbin = \"x\"\n"),
        ];
        let pxs = [Path::new("/one/px"), Path::new("/two/px")];
        // Each round links, relinks and removes, in the same directory.
        std::thread::scope(|scope| {
            for thread in 0..8 {
                scope.spawn(move || {
                    for round in 0..100 {
                        let config = &configs[(thread + round) % 2];
                        let px = pxs[(thread / 2 + round) % 2];
                        let (_, result) = sync_lines(dir, px, config, dir.as_os_str());
                        assert_eq!(result, Ok(()), "thread {thread}, round {round}");
                    }
                });
            }
        });
        let (_, result) = sync_lines(dir, pxs[0], &configs[0], dir.as_os_str());
        assert_eq!(result, Ok(()));
        let links = ["a", "b"].map(|name| (name.to_string(), Some(pxs[0].to_path_buf())));
        assert_eq!(entries(dir), links.into());
    }

    #[test]
    fn a_link_to_this_px_stays_only_while_path_offers_no_px() {
        let temp = TempDir::new().unwrap();
        let at = |name: &str| temp.path().join(name);
        let dir = at("bin");
        let exe = std::env::current_exe().unwrap();
        for name in ["bin", "one", "two", "other"] {
            fs::create_dir(at(name)).unwrap();
        }
        // Two symlinks to the running `px`; `two/px` is the one in `PATH`.
        symlink(&exe, at("one/px")).unwrap();
        symlink(&exe, at("two/px")).unwrap();
        // An unrelated binary named `px`, and this `px` under a non-`px` name.
        symlink("/bin/sh", at("other/px")).unwrap();
        symlink(&exe, at("other/tool")).unwrap();
        let links = [
            ("absolute", at("one/px")),
            ("another", at("other/px")),
            ("dangling", at("gone/px")),
            ("relative", PathBuf::from("../one/px")),
            ("renamed", at("other/tool")),
        ];
        let mut text = String::new();
        for (name, target) in &links {
            symlink(target, dir.join(name)).unwrap();
            text += &format!("[targets.{name}]\nbin = \"x\"\n");
        }
        let config = config(&text);
        let changed = |name: &str, old: &Path, new: &Path| {
            let link = dir.join(name).display().to_string();
            format!(
                "changed {link} -> {} (was {})",
                new.display(),
                old.display()
            )
        };
        let first = dir.as_os_str();

        // No px in `PATH`: px names itself by `current_exe()`, and links that
        // already lead to this px under the name `px` stay.
        let (lines, result) = sync_from(&dir, &exe, false, &config, first);
        assert_eq!(result, Ok(()));
        assert_eq!(
            lines,
            [
                changed("another", &at("other/px"), &exe),
                changed("dangling", &at("gone/px"), &exe),
                changed("renamed", &at("other/tool"), &exe),
            ]
        );
        let mut expected: BTreeMap<_, _> = ["another", "dangling", "renamed"]
            .map(|name| (name.to_string(), Some(exe.clone())))
            .into();
        expected.insert("absolute".into(), Some(at("one/px")));
        expected.insert("relative".into(), Some("../one/px".into()));
        assert_eq!(entries(&dir), expected);

        // `PATH` offers `two/px`: every link moves to it.
        let stable = at("two/px");
        let (lines, result) = sync_from(&dir, &stable, true, &config, first);
        assert_eq!(result, Ok(()));
        let moved: Vec<_> = links
            .iter()
            .map(|(name, old)| match *name {
                "absolute" | "relative" => changed(name, old, &stable),
                _ => changed(name, &exe, &stable),
            })
            .collect();
        assert_eq!(lines, moved);
        let all = links.map(|(name, _)| (name.to_string(), Some(stable.clone())));
        assert_eq!(entries(&dir), all.into());

        // And stay there when a later run finds no px in `PATH`.
        let (lines, _) = sync_from(&dir, &exe, false, &config, first);
        assert_eq!(lines, [format!("{} is up to date", dir.display())]);
    }

    #[test]
    fn the_lock_is_a_file_beside_the_directory() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("data/px/bin");
        let path = temp.path().join("data/px/bin.lock");
        let config = config("[targets.a]\nbin = \"x\"\n");
        for _ in 0..2 {
            let (_, result) = sync_lines(&dir, Path::new("/px"), &config, dir.as_os_str());
            assert_eq!(result, Ok(()));
            let meta = fs::symlink_metadata(&path).unwrap();
            assert!(meta.is_file() && meta.len() == 0);
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            assert_eq!(entries(&dir).into_keys().collect::<Vec<_>>(), ["a"]);
        }
        let held = lock(&dir).unwrap();
        let other = File::open(&path).unwrap();
        // SAFETY: plain system call on an open descriptor.
        let taken = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(taken, -1);
        drop(held);
        // A concurrently forked test child may briefly inherit the fd before `exec`.
        let deadline = Instant::now() + Duration::from_secs(5);
        // SAFETY: as above.
        while unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            assert!(Instant::now() < deadline, "{} stays locked", path.display());
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn sync_leaves_what_is_not_a_symlink_alone() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("bin");
        let at = |name: &str| dir.join(name);
        let px = Path::new("/opt/px");
        fs::create_dir(&dir).unwrap();
        fs::write(at("file"), "mine").unwrap();
        fs::create_dir(at("dir")).unwrap();
        fs::write(at("notes"), "mine too").unwrap();
        fs::create_dir(at("sub")).unwrap();
        symlink("/elsewhere", at("stale")).unwrap();
        let text = "[targets.dir]\nbin = \"x\"\n[targets.file]\nbin = \"x\"\n\
                    [targets.ok]\nbin = \"x\"\n";

        let path = OsString::from(format!("/usr/bin:{}", dir.display()));
        let (lines, result) = sync_lines(&dir, px, &config(text), &path);
        assert_eq!(result, Err("cannot make 2 of the 3 links".into()));
        let refused = |name: &str| {
            format!(
                "cannot link `{name}`: {} is not a symlink, px leaves it alone; move it away or \
                 set `shadow = false` for `{name}`",
                at(name).display()
            )
        };
        assert_eq!(
            lines,
            [
                refused("dir"),
                refused("file"),
                format!("created {} -> /opt/px", at("ok").display()),
                format!("removed {}", at("stale").display()),
                format!(
                    "{} is not first in PATH; load `px init <shell>` from the shell's startup \
                     file",
                    dir.display()
                ),
            ]
        );
        assert_eq!(fs::read_to_string(at("file")).unwrap(), "mine");
        assert_eq!(fs::read_to_string(at("notes")).unwrap(), "mine too");
        assert!(at("dir").is_dir() && at("sub").is_dir());
        assert_eq!(fs::read_link(at("ok")).unwrap(), px);
        assert!(!at("stale").exists());
    }

    #[test]
    fn sync_changes_nothing_for_a_name_it_cannot_link() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("bin");
        fs::create_dir(&dir).unwrap();
        symlink("/elsewhere", dir.join("stale")).unwrap();
        for (target, shown) in [
            ("px", "`px`"),
            ("\"px.real\"", "`px.real`"),
            ("\"a\\nb\"", "`a\\nb`"),
            ("\"..\"", "`..`"),
            ("\"anytls://secret@h\"", "`<share link>`"),
        ] {
            let text = format!("[targets.good]\nbin = \"x\"\n[targets.{target}]\nbin = \"x\"\n");
            let (lines, result) =
                sync_lines(&dir, Path::new("/px"), &config(&text), dir.as_os_str());
            let error = result.unwrap_err();
            assert!(
                error.starts_with(&format!("cannot link target {shown} to px: "))
                    && error.ends_with("; set `shadow = false` for it"),
                "{error}"
            );
            assert_eq!(lines, Vec::<String>::new());
            let unchanged = [("stale".to_string(), Some(PathBuf::from("/elsewhere")))];
            assert_eq!(entries(&dir), unchanged.into());
            // Bad target names are allowed when `shadow = false`.
            let text = format!("{text}shadow = false\n");
            let (_, result) = sync_lines(&dir, Path::new("/px"), &config(&text), dir.as_os_str());
            assert_eq!(result, Ok(()));
            symlink("/elsewhere", dir.join("stale")).unwrap();
            fs::remove_file(dir.join("good")).unwrap();
        }
    }

    #[test]
    fn the_first_entry_of_path_is_known_by_any_spelling() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("bin");
        fs::create_dir(&dir).unwrap();
        symlink(temp.path(), temp.path().join("link")).unwrap();
        let first = |path: String| first_in(&dir, OsStr::new(&path));
        let shown = dir.display();
        assert!(first(shown.to_string()));
        assert!(first(format!("{shown}/:/usr/bin")));
        assert!(first(format!(
            "{}/link/./bin:/usr/bin",
            temp.path().display()
        )));
        assert!(!first(format!("/usr/bin:{shown}")));
        assert!(!first(String::new()));
        assert!(!first(format!(":{shown}")));
    }

    /// Quotes, a space, glob characters and a backslash.
    const ODD: &str = r#"/nonexistent/px it's "$HOME" [a]*\x/bin"#;
    /// Matches `ODD` if unquoted as a glob.
    const DECOY: &str = "/nonexistent/px it's aQQx/bin";

    #[test]
    fn the_scripts_quote_the_directory() {
        let bash = script(Shell::Bash, Path::new(ODD)).unwrap();
        let zsh = script(Shell::Zsh, Path::new(ODD)).unwrap();
        let fish = script(Shell::Fish, Path::new(ODD)).unwrap();
        let sh_quoted = r#"'/nonexistent/px it'\''s "$HOME" [a]*\x/bin'"#;
        assert!(bash.contains(&format!("    local s=$? d={sh_quoted} rest entry kept=\n")));
        assert!(zsh.contains(&format!("    local s=$? d={sh_quoted}\n")));
        let fish_quoted = r#"'/nonexistent/px it\'s "$HOME" [a]*\\x/bin'"#;
        assert!(fish.contains(&format!("    set -l d {fish_quoted}\n")));
        for text in [&bash, &zsh, &fish] {
            assert!(!text.contains(DIR) && text.ends_with('\n'));
        }

        for (dir, problem) in [
            ("/a\nb", "contains a control character"),
            ("/a\u{1b}[2J", "contains a control character"),
            ("/a:b", "contains `:`, which separates the entries of PATH"),
        ] {
            for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
                let error = script(shell, Path::new(dir)).unwrap_err().to_string();
                assert!(error.contains(problem), "{error}");
                assert!(!error.contains(char::is_control), "{error:?}");
            }
        }
        let odd = PathBuf::from(OsString::from_vec(b"/a\xff/bin".to_vec()));
        let error = script(Shell::Fish, &odd).unwrap_err().to_string();
        assert!(error.contains("not valid UTF-8"), "{error}");
    }

    /// Deduplicated paths to installed `name` binaries, system paths first.
    fn installed(name: &str) -> Vec<PathBuf> {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut dirs: Vec<PathBuf> = ["/bin", "/usr/bin", "/opt/homebrew/bin", "/usr/local/bin"]
            .map(PathBuf::from)
            .into();
        dirs.extend(std::env::split_paths(&path));
        let mut seen = BTreeSet::new();
        dirs.into_iter()
            .map(|dir| dir.join(name))
            .filter(|shell| util::is_executable(shell))
            .filter(|shell| shell.canonicalize().is_ok_and(|real| seen.insert(real)))
            .collect()
    }

    /// Run `shell` on `input` with `$INIT` pointing to `script` and `PATH` set to
    /// `/start/a:/start/b`, returning parsed `key=value` stdout lines and stderr.
    fn session(
        shell: &Path,
        args: &[&str],
        script: &str,
        input: &str,
    ) -> (BTreeMap<String, String>, Vec<String>) {
        let home = TempDir::new().unwrap();
        home.write("init", script.as_bytes()).unwrap();
        let mut child = Command::new(shell)
            .args(args)
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join("config"))
            .env("XDG_DATA_HOME", home.path().join("data"))
            .env("XDG_CACHE_HOME", home.path().join("cache"))
            .env("PATH", "/start/a:/start/b")
            .env("PS1", "")
            .env("PS2", "")
            .env("BASH_SILENCE_DEPRECATION_WARNING", "1")
            .env("INIT", home.path().join("init"))
            .current_dir(home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Drop stdin so the shell sees EOF.
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let values = stdout
            .lines()
            .map(|line| line.split_once('=').unwrap_or((line, "")))
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        let stderr = String::from_utf8_lossy(&output.stderr);
        (values, stderr.lines().map(String::from).collect())
    }

    fn expected(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.replace("D", ODD)))
            .collect()
    }

    #[test]
    fn the_bash_hook_keeps_the_directory_first() {
        let script = script(Shell::Bash, Path::new(ODD)).unwrap();
        // Each line ends with a prompt, before which bash runs the hook.
        let input = format!(
            r#"PROMPT_COMMAND='_seen=$?'
. "$INIT"
. "$INIT"
printf 'sourced=%s\n' "$PATH"
PATH=/stolen:$PATH:{odd}:{decoy}; fail() {{ return 7; }}; fail
printf 'hooked=%s\nseen=%s\n' "$PATH" "$_seen"
fail; _px_hook; printf 'first=%s\n' "$?"
PATH=/other:$PATH; fail; _px_hook; printf 'moved=%s %s\n' "$?" "$PATH"
x=${{PROMPT_COMMAND[*]}}; y=${{x//_px_hook/}}; printf 'hooks=%s\n' $(( (${{#x}} - ${{#y}}) / 8 ))
PATH=; _px_hook; printf 'empty=%s\n' "$PATH"
unset PATH; _px_hook; printf 'unset=%s\n' "$PATH"
PATH=/x::/y:; _px_hook; printf 'gaps=%s\n' "$PATH"
set -u; unset PATH PROMPT_COMMAND; . "$INIT"; printf 'nounset=%s\n' "$PATH"
"#,
            odd = sh_quote(ODD),
            decoy = sh_quote(DECOY),
        );
        let shells = installed("bash");
        if shells.is_empty() {
            eprintln!("SKIPPED: no bash");
        }
        for bash in shells {
            let args = ["--norc", "--noprofile", "--noediting", "-i"];
            let (values, errors) = session(&bash, &args, &script, &input);
            let hooked = format!("D:/stolen:/start/a:/start/b:{DECOY}");
            let moved = format!("7 D:/other:/stolen:/start/a:/start/b:{DECOY}");
            assert_eq!(
                values,
                expected(&[
                    ("sourced", "D:/start/a:/start/b"),
                    ("hooked", &hooked),
                    ("seen", "7"),
                    ("first", "7"),
                    ("moved", &moved),
                    ("hooks", "1"),
                    ("empty", "D"),
                    ("unset", "D"),
                    ("gaps", "D:/x::/y:"),
                    ("nounset", "D"),
                ]),
                "{}: {errors:?}",
                bash.display()
            );
            // Ignore standard warnings from interactive bash without a tty.
            let noise = |line: &String| {
                line == "exit" || line.contains("job control") || line.contains("process group")
            };
            let errors: Vec<_> = errors.into_iter().filter(|line| !noise(line)).collect();
            assert_eq!(errors, Vec::<String>::new(), "{}", bash.display());
        }
    }

    #[test]
    fn the_zsh_hook_keeps_the_directory_first() {
        let Some(zsh) = installed("zsh").into_iter().next() else {
            eprintln!("SKIPPED: no zsh");
            return;
        };
        let script = script(Shell::Zsh, Path::new(ODD)).unwrap();
        // The user's options must not leak into the hook.
        let input = format!(
            r#"_seen() {{ _seen=$? }}
precmd_functions=(_seen)
. "$INIT"
. "$INIT"
printf 'sourced=%s\n' "$PATH"
setopt globsubst ksharrays shwordsplit nounset
PATH=/stolen:$PATH:{odd}:{decoy}; fail() {{ return 7 }}; fail
printf 'hooked=%s\nseen=%s\n' "$PATH" "$_seen"
fail; _px_hook; printf 'first=%s\n' "$?"
PATH=/other:$PATH; fail; _px_hook; printf 'moved=%s %s\n' "$?" "$PATH"
n=0; for f in "${{precmd_functions[@]}}"; do [[ $f == _px_hook ]] && n=$((n + 1)); done
printf 'hooks=%s\n' $n
PATH=; _px_hook; printf 'empty=%s\n' "$PATH"
unset PATH; _px_hook; printf 'unset=%s\n' "$PATH"
PATH=/x::/y:; _px_hook; printf 'gaps=%s\n' "$PATH"
"#,
            odd = sh_quote(ODD),
            decoy = sh_quote(DECOY),
        );
        let args = ["-f", "+o", "PROMPT_SP", "+o", "PROMPT_CR", "-i"];
        let (values, errors) = session(&zsh, &args, &script, &input);
        let hooked = format!("D:/stolen:/start/a:/start/b:{DECOY}");
        let moved = format!("7 D:/other:/stolen:/start/a:/start/b:{DECOY}");
        assert_eq!(
            values,
            expected(&[
                ("sourced", "D:/start/a:/start/b"),
                ("hooked", &hooked),
                ("seen", "7"),
                ("first", "7"),
                ("moved", &moved),
                ("hooks", "1"),
                ("empty", "D"),
                ("unset", "D"),
                ("gaps", "D:/x::/y:"),
            ]),
            "{errors:?}"
        );
        assert_eq!(errors, Vec::<String>::new());
    }

    #[test]
    fn the_fish_hook_keeps_the_directory_first() {
        let Some(fish) = installed("fish").into_iter().next() else {
            eprintln!("SKIPPED: no fish");
            return;
        };
        let script = script(Shell::Fish, Path::new(ODD)).unwrap();
        // Fish skips prompt events without a tty, so trigger `fish_prompt` via `emit`.
        let input = format!(
            r#"function _seen --on-event fish_prompt; set -g _seen $status; end
source $INIT
source $INIT
printf 'sourced=%s\n' "$PATH"
function fail; return 7; end
set -gx PATH /stolen $PATH {odd} {decoy}; fail; emit fish_prompt; printf 'hooked=%s\nseen=%s\n' "$PATH" "$_seen"
fail; _px_hook; printf 'first=%s\n' $status
set -gx PATH /other $PATH; fail; _px_hook; printf 'moved=%s %s\n' $status "$PATH"
printf 'hooks=%s\n' (functions --handlers-type generic | string match -- '*_px_hook' | count)
set -gx PATH; _px_hook; printf 'empty=%s\n' "$PATH"
set -e PATH; _px_hook; printf 'unset=%s\n' "$PATH"
"#,
            odd = fish_quote(ODD),
            decoy = fish_quote(DECOY),
        );
        let (values, errors) = session(&fish, &["--no-config"], &script, &input);
        let hooked = format!("D:/stolen:/start/a:/start/b:{DECOY}");
        let moved = format!("7 D:/other:/stolen:/start/a:/start/b:{DECOY}");
        assert_eq!(
            values,
            expected(&[
                ("sourced", "D:/start/a:/start/b"),
                ("hooked", &hooked),
                ("seen", "7"),
                ("first", "7"),
                ("moved", &moved),
                ("hooks", "1"),
                ("empty", "D"),
                ("unset", "D"),
            ]),
            "{errors:?}"
        );
        assert_eq!(errors, Vec::<String>::new());
    }
}
