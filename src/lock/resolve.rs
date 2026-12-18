//! Resolves a target's `bin` through symlinks and version-manager shims to
//! the underlying executable file, and checks whether px may lock it.

use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use super::Status;
use super::probe::{self, Answer};
use super::stub::{self, Id, Names, Orig, id};
use crate::node::hide_link;
use crate::paths;

/// Maximum version-manager hops when a shim delegates to another shim.
const HOPS: usize = 3;
/// Interpreters ignored when scanning shim `exec` lines for version managers.
const NOT_MANAGERS: [&str; 2] = ["/bin/sh", "/usr/bin/env"];

pub struct Resolver<'a> {
    /// `PATH` used for bare command lookup and passed (cleaned) to version managers.
    pub path: &'a OsStr,
    /// Per-invocation timeout for `<manager> which <name>`.
    pub limit: Duration,
}

#[derive(Debug)]
pub struct Resolved {
    pub real: PathBuf,
    pub status: Status,
    /// File identity `(dev, ino)` of `real` at resolution time.
    pub id: Id,
    /// Command string of a version manager killed on timeout, if any.
    pub stopped: Option<String>,
}

/// Why an executable is shared across multiple commands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Sharing {
    SameFile(OsString),
    SameScript(OsString),
}

impl std::fmt::Display for Sharing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SameFile(name) => write!(f, "`{}` is the same file", name.display()),
            Self::SameScript(name) => write!(f, "`{}` is the same script", name.display()),
        }
    }
}

impl Resolver<'_> {
    /// Return `bin` as-is if it contains `/`, or look up the first non-px
    /// match in `PATH` (matching `cli::resolve_program`).
    pub fn entry(&self, bin: &Path) -> Result<PathBuf, String> {
        if bin.as_os_str().as_bytes().contains(&b'/') {
            return Ok(bin.to_owned());
        }
        paths::programs(bin.as_os_str(), self.path)
            .next()
            .ok_or_else(|| format!("command not found: {}", hide_link(&bin.to_string_lossy())))
    }

    /// Follow symlinks and version-manager shims from `entry` to the target file.
    pub fn resolve(&self, entry: &Path) -> Result<Resolved, String> {
        let (mut real, mut meta) = program(entry)?;
        let mut entry = entry.to_owned();
        let mut stopped = None;
        let mut hops = 0;
        let status = loop {
            match self.step(&entry, &real, &meta, hops, &mut stopped) {
                Step::Done(status) => break status,
                Step::Next(next, next_real, next_meta) => {
                    (entry, real, meta) = (next, next_real, next_meta);
                }
            }
            hops += 1;
        };
        Ok(Resolved {
            id: id(&meta),
            real,
            status,
            stopped,
        })
    }

    /// Classify `real` or advance one hop through its version manager.
    fn step(
        &self,
        entry: &Path,
        real: &Path,
        meta: &Metadata,
        hops: usize,
        stopped: &mut Option<String>,
    ) -> Step {
        let skipped = |reason| Step::Done(Status::Skipped(reason));
        // A canonical regular-file path always has a parent and filename.
        let Some(names) = Names::of(real) else {
            return skipped("it has no file name".into());
        };
        if let Some(status) = stub_status(&names, meta) {
            return Step::Done(status);
        }
        let script = match stub::script(real, meta) {
            Ok(script) => script,
            Err(error) => return skipped(format!("cannot read it: {error}")),
        };
        let shared = match sharing(entry, &names, meta, script.as_deref()) {
            Ok(None) => return Step::Done(zones(real, meta)),
            Ok(Some(sharing)) => format!("shared by several commands ({sharing})"),
            Err(reason) => return skipped(reason),
        };
        let behind = match hops < HOPS {
            true => self.behind(entry, real, meta, script.as_deref(), stopped),
            false => Err(None),
        };
        match behind {
            Ok((next, next_real, next_meta)) => Step::Next(next, next_real, next_meta),
            Err(Some(why)) => skipped(format!("{shared}; {why}")),
            Err(None) => skipped(format!(
                "{shared} and no single program was found behind it"
            )),
        }
    }

    /// Query candidate version managers behind shim `real` via `<manager> which <name>`.
    /// `Err(Some(_))` gives a specific reason why probing was skipped or timed out.
    fn behind(
        &self,
        entry: &Path,
        real: &Path,
        meta: &Metadata,
        script: Option<&[u8]>,
        stopped: &mut Option<String>,
    ) -> Result<(PathBuf, PathBuf, Metadata), Option<String>> {
        let name = entry.file_name().ok_or(None)?;
        let managers = managers(entry, real, meta, script);
        if managers.is_empty() {
            return Err(None);
        }
        // Skip probing if `./which` or `./which.*` exists: an interpreter could run it as a script.
        match fs::read_dir(".") {
            Ok(entries) => {
                let which =
                    |name: &OsStr| name == "which" || name.as_bytes().starts_with(b"which.");
                if entries.flatten().any(|entry| which(&entry.file_name())) {
                    let why =
                        "its version manager was not asked: the current directory has a `which`";
                    return Err(Some(why.into()));
                }
            }
            Err(error) => {
                let why = format!(
                    "its version manager was not asked: cannot list the current directory: {error}"
                );
                return Err(Some(why));
            }
        }
        let path = clean_path(self.path, name);
        let mut late = None;
        for manager in managers {
            let answer = match probe::ask(&manager, name, &path, self.limit) {
                Answer::Said(answer) => answer,
                Answer::Failed => continue,
                Answer::Stopped => {
                    let command = format!("{} which {}", manager.display(), name.display());
                    late.get_or_insert(command);
                    continue;
                }
                // Do not try remaining candidates after an interrupt.
                Answer::Interrupted => {
                    return Err(Some(
                        "its version manager was stopped: px was interrupted".into(),
                    ));
                }
            };
            let line = answer.split(|byte| *byte == b'\n').next();
            let next = Path::new(OsStr::from_bytes(line.unwrap_or_default()));
            if !next.is_absolute() {
                continue;
            }
            if let Ok((next_real, next_meta)) = program(next)
                && id(&next_meta) != id(meta)
            {
                // Still report any earlier candidate that timed out.
                if let Some(command) = late {
                    stopped.get_or_insert(command);
                }
                return Ok((next.to_owned(), next_real, next_meta));
            }
        }
        if let Some(command) = &late {
            stopped.get_or_insert_with(|| command.clone());
        }
        Err(late.map(|command| {
            format!(
                "`{command}` did not answer within {:?} and was stopped",
                self.limit
            )
        }))
    }
}

enum Step {
    Done(Status),
    Next(PathBuf, PathBuf, Metadata),
}

/// Canonicalize `path` and verify it is an executable regular file other than
/// px or an entry in px's shadow directory.
fn program(path: &Path) -> Result<(PathBuf, Metadata), String> {
    let cannot = |error: io::Error| format!("cannot execute {}: {error}", path.display());
    let real = path.canonicalize().map_err(cannot)?;
    let meta = fs::metadata(&real).map_err(cannot)?;
    if !meta.is_file() || meta.mode() & 0o111 == 0 {
        return Err(format!("{} is not an executable file", path.display()));
    }
    if paths::is_this_binary(&real) {
        return Err(format!(
            "target binary {} is px itself; set `bin` to the real program",
            path.display()
        ));
    }
    // Reject links in px's shadow directory even if they point to another px binary.
    if paths::in_shadow_dir(path) {
        return Err(format!(
            "{} is in px's shadow directory; set `bin` to the real program",
            path.display()
        ));
    }
    Ok((real, meta))
}

/// Return `Some(Status)` if `names.real` is a stub (or bind-mounted over one inside a px sandbox).
fn stub_status(names: &Names, meta: &Metadata) -> Option<Status> {
    match stub::is_stub(&names.real) {
        Ok(true) if !stub::holds_program(&names.orig) => Some(Status::Damaged),
        Ok(true) if stub::is_current(names) => Some(Status::Locked),
        Ok(true) => Some(Status::Outdated),
        Ok(false) => matches!(stub::orig(names, meta), Ok(Orig::Covered)).then_some(Status::Locked),
        Err(error) => Some(Status::Skipped(format!("cannot read it: {error}"))),
    }
}

/// Check whether `names.real` is shared with another command in `entry`'s or
/// `real`'s directory via hard links, symlinks under a different name, or
/// identical small `#!` scripts.
fn sharing(
    entry: &Path,
    names: &Names,
    meta: &Metadata,
    script: Option<&[u8]>,
) -> Result<Option<Sharing>, String> {
    // Entries matching `entry`'s or `real`'s own filename belong to the same command,
    // and dotfiles (including `.px-orig.<name>`) are ignored.
    let own = [entry.file_name(), names.real.file_name()];
    let mut dirs = vec![names.dir.clone()];
    if let Some(dir) = entry.parent().and_then(|dir| dir.canonicalize().ok())
        && dir != names.dir
    {
        dirs.push(dir);
    }
    for dir in dirs {
        let cannot = |error: io::Error| format!("cannot list {}: {error}", dir.display());
        for found in fs::read_dir(&dir).map_err(cannot)? {
            let found = found.map_err(cannot)?;
            let name = found.file_name();
            if name.as_bytes().starts_with(b".") || own.contains(&Some(name.as_os_str())) {
                continue;
            }
            let Ok(kind) = found.file_type() else {
                continue;
            };
            if !kind.is_symlink() && !kind.is_file() {
                continue;
            }
            let path = dir.join(&name);
            let Ok(other) = fs::metadata(&path) else {
                continue;
            };
            if !executable(&other) {
                continue;
            }
            if id(&other) == id(meta) {
                return Ok(Some(Sharing::SameFile(name)));
            }
            if let Some(script) = script
                && kind.is_file()
                && other.len() == meta.len()
                && stub::script(&path, &other).ok().flatten().as_deref() == Some(script)
            {
                return Ok(Some(Sharing::SameScript(name)));
            }
        }
    }
    Ok(None)
}

fn executable(meta: &Metadata) -> bool {
    meta.is_file() && meta.mode() & 0o111 != 0
}

/// Check ownership, directory writability, app-bundle signature, and UTF-8
/// path constraints on `real`.
pub fn zones(real: &Path, meta: &Metadata) -> Status {
    // SAFETY: `geteuid` cannot fail or touch memory.
    let euid = unsafe { libc::geteuid() };
    let reason = if in_app_bundle(real) {
        "it is part of a macOS app bundle, which its signature covers".into()
    } else if meta.uid() != euid {
        "it belongs to another user".into()
    } else if let Some(why) = real.parent().and_then(unwritable) {
        why
    } else if real.to_str().is_none() {
        "its path is not valid UTF-8".into()
    } else {
        return Status::Unlocked;
    };
    Status::Skipped(reason)
}

/// Return a skip reason if `dir` does not permit creating and renaming files.
fn unwritable(dir: &Path) -> Option<String> {
    let path = CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: `path` is a live, NUL-terminated C string.
    if unsafe { libc::access(path.as_ptr(), libc::W_OK | libc::X_OK) } == 0 {
        return None;
    }
    let error = io::Error::last_os_error();
    Some(match error.raw_os_error() {
        Some(libc::EROFS) => "it is on a read-only file system".into(),
        Some(libc::EACCES) => format!("its directory {} is not writable", dir.display()),
        _ => format!("cannot write to its directory {}: {error}", dir.display()),
    })
}

/// Whether `path` lies inside a macOS `<Name>.app/Contents` bundle.
pub fn in_app_bundle(path: &Path) -> bool {
    let names: Vec<&[u8]> = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.as_bytes()),
            _ => None,
        })
        .collect();
    names.windows(2).any(|pair| {
        let [bundle, inside] = pair else {
            return false;
        };
        let suffix = bundle.len().checked_sub(4).map(|start| &bundle[start..]);
        suffix.is_some_and(|suffix| suffix.eq_ignore_ascii_case(b".app"))
            && inside.eq_ignore_ascii_case(b"Contents")
    })
}

/// Candidate version managers for shim `real`: literal `exec` targets if
/// `real` is a script; otherwise `<stem>` beside `<stem>-shim`,
/// `<home>/bin/<base>` for `<home>/<dir>/<cmd>` (stripping a leading dot from
/// `<base>`), or `real` itself when invoked under a different command stem
/// (multi-call binary).
fn managers(entry: &Path, real: &Path, meta: &Metadata, script: Option<&[u8]>) -> Vec<PathBuf> {
    let command = entry.file_name();
    let same_stem = real.file_name() == command || real.file_stem() == entry.file_stem();
    let mut found = Vec::new();
    match script {
        Some(script) => found.extend(exec_targets(script)),
        None => {
            let name = real.file_name().map(OsStr::as_bytes).unwrap_or_default();
            if let (Some(stem), Some(dir)) = (name.strip_suffix(b"-shim"), real.parent()) {
                found.push(dir.join(OsStr::from_bytes(stem)));
            }
            if let Some(home) = entry.parent().and_then(Path::parent)
                && let Some(base) = home.file_name()
            {
                let base = base.as_bytes();
                let base = base.strip_prefix(b".").unwrap_or(base);
                if !base.is_empty() {
                    found.push(home.join("bin").join(OsStr::from_bytes(base)));
                }
            }
            if !same_stem {
                found.push(real.to_owned());
            }
        }
    }
    let excluded: Vec<Id> = NOT_MANAGERS
        .iter()
        .filter_map(|path| fs::metadata(path).ok())
        .map(|meta| id(&meta))
        .collect();
    let mut seen = excluded;
    found.retain(|candidate| {
        let Ok(found) = fs::metadata(candidate) else {
            return false;
        };
        // Only treat `real` itself as a manager when invoked under a different
        // command name and stem; `bin/mytool -> .../mytool.exe` and `entry`
        // itself (`argv[0] == command`) would run the target command.
        let itself = id(&found) == id(meta) && (same_stem || candidate.file_name() == command);
        let take = candidate.is_absolute()
            && executable(&found)
            && !itself
            && !seen.contains(&id(&found))
            && !paths::is_this_binary(candidate);
        if take {
            seen.push(id(&found));
        }
        take
    });
    found
}

/// Extract literal absolute paths from `exec "<path>"` and `exec <path>` commands in `script`.
fn exec_targets(script: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = script[from..].windows(4).position(|word| word == b"exec") {
        let start = from + at;
        from = start + 4;
        let starts_word = start == 0 || b" \t\n;&|(".contains(&script[start - 1]);
        if !starts_word || !matches!(script.get(from), Some(b' ' | b'\t')) {
            continue;
        }
        let rest = script[from..].trim_ascii_start();
        let word = match rest.strip_prefix(b"\"") {
            Some(quoted) => match quoted.iter().position(|byte| *byte == b'"') {
                Some(end) => &quoted[..end],
                None => continue,
            },
            None => {
                let end = rest
                    .iter()
                    .position(|byte| byte.is_ascii_whitespace() || b";&|)".contains(byte));
                &rest[..end.unwrap_or(rest.len())]
            }
        };
        // Skip words containing shell expansions, quotes, or escapes.
        if word.starts_with(b"/") && !word.iter().any(|byte| b"$`\\'\"".contains(byte)) {
            found.push(PathBuf::from(OsStr::from_bytes(word)));
        }
    }
    found
}

/// Filter `path` to exclude px's shadow directory and any directory where
/// `name` resolves to px, so version managers resolve the real binary.
fn clean_path(path: &OsStr, name: &OsStr) -> OsString {
    let dirs = std::env::split_paths(path).filter(|dir| {
        let entry = dir.join(name);
        !paths::in_shadow_dir(&entry) && !paths::is_this_binary(&entry)
    });
    // `split_paths` yields entries without `PATH` separators, so `join_paths` cannot fail.
    std::env::join_paths(dirs).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::lock::testing::write_program;
    use crate::tempdir::TempDir;

    /// Write an executable fixture that is never exec'd in tests.
    fn write_file(path: &Path, content: &str) {
        fs::write(path, content).unwrap();
        let mut permissions = fs::metadata(path).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
        fs::set_permissions(path, permissions).unwrap();
    }

    struct Tree {
        _dir: TempDir,
        root: PathBuf,
    }

    impl Tree {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            // macOS: /tmp is a symlink itself.
            let root = dir.path().canonicalize().unwrap();
            Self { _dir: dir, root }
        }

        fn at(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        fn dir(&self, name: &str) -> PathBuf {
            fs::create_dir_all(self.at(name)).unwrap();
            self.at(name)
        }

        fn resolve(&self, entry: &str) -> Result<(PathBuf, Status), String> {
            let path = std::env::join_paths([self.at("bin")]).unwrap();
            let resolver = Resolver {
                path: &path,
                limit: Duration::from_secs(5),
            };
            resolver
                .resolve(&self.at(entry))
                .map(|resolved| (resolved.real, resolved.status))
        }

        /// Write identical shim scripts under `dir` that `exec` `manager`.
        fn shims(&self, dir: &str, names: &[&str], manager: &Path) {
            self.dir(dir);
            let shim = format!(
                "#!/bin/sh\nset -e\nexec \"{}\" exec \"${{0##*/}}\" \"$@\"\n",
                manager.display()
            );
            for name in names {
                write_file(&self.at(&format!("{dir}/{name}")), &shim);
            }
        }

        /// Write a fake version manager whose `which` subcommand prints `answer` and exits with `code`.
        fn manager(&self, path: &str, answer: &str, code: i32) -> PathBuf {
            let path = self.at(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let script = format!(
                "#!/bin/sh\n[ \"$1\" = which ] || exit 9\nprintf '%s\\n' \"{answer}\"\nexit {code}\n"
            );
            write_program(&path, &script);
            path
        }
    }

    fn skipped(result: Result<(PathBuf, Status), String>) -> String {
        match result {
            Ok((_, Status::Skipped(reason))) => reason,
            other => panic!("not skipped: {other:?}"),
        }
    }

    #[test]
    fn a_symlink_in_bin_leads_to_the_file_it_names() {
        let tree = Tree::new();
        tree.dir("bin");
        tree.dir("opt/tool/bin");
        write_file(&tree.at("opt/tool/bin/tool"), "#!/bin/sh\n");
        write_file(&tree.at("opt/tool/bin/helper"), "#!/bin/sh\necho\n");
        symlink("../opt/tool/bin/tool", tree.at("bin/tool")).unwrap();
        symlink("../opt/tool/bin/helper", tree.at("bin/helper")).unwrap();
        assert_eq!(
            tree.resolve("bin/tool").unwrap(),
            (tree.at("opt/tool/bin/tool"), Status::Unlocked)
        );
        assert!(
            tree.resolve("bin/missing")
                .unwrap_err()
                .contains("bin/missing")
        );
        fs::write(tree.at("bin/data"), "").unwrap();
        assert!(
            tree.resolve("bin/data")
                .unwrap_err()
                .contains("not an executable file")
        );
        symlink(std::env::current_exe().unwrap(), tree.at("bin/px")).unwrap();
        assert!(tree.resolve("bin/px").unwrap_err().contains("px itself"));
    }

    #[test]
    fn a_name_is_looked_up_in_path() {
        let tree = Tree::new();
        tree.dir("bin");
        write_file(&tree.at("bin/tool"), "#!/bin/sh\n");
        let path = std::env::join_paths([tree.at("empty"), tree.at("bin")]).unwrap();
        let resolver = Resolver {
            path: &path,
            limit: Duration::from_secs(1),
        };
        assert_eq!(
            resolver.entry(Path::new("tool")).unwrap(),
            tree.at("bin/tool")
        );
        assert_eq!(resolver.entry(Path::new("./x")).unwrap(), Path::new("./x"));
        assert_eq!(
            resolver.entry(Path::new("none")).unwrap_err(),
            "command not found: none"
        );
    }

    #[test]
    fn sibling_hard_links_are_shared_while_store_hard_links_are_not() {
        let tree = Tree::new();
        tree.dir("bin");
        tree.dir("store");
        write_file(&tree.at("bin/tool"), "#!/bin/sh\n");
        fs::hard_link(tree.at("bin/tool"), tree.at("bin/.px-orig.tool")).unwrap();
        assert_eq!(tree.resolve("bin/tool").unwrap().1, Status::Unlocked);
        // Cross-directory cache/store hard links belong to no sibling command.
        fs::hard_link(tree.at("bin/tool"), tree.at("store/blob")).unwrap();
        assert_eq!(tree.resolve("bin/tool").unwrap().1, Status::Unlocked);
        fs::remove_file(tree.at("bin/.px-orig.tool")).unwrap();
        assert_eq!(tree.resolve("bin/tool").unwrap().1, Status::Unlocked);

        // Sibling executable hard links under another command name are shared.
        fs::hard_link(tree.at("bin/tool"), tree.at("bin/alias")).unwrap();
        assert_eq!(
            skipped(tree.resolve("bin/tool")),
            "shared by several commands (`alias` is the same file) and no single program \
             was found behind it"
        );

        // Multi-command hard-linked toolchain layout (`cargo` + `rustc`).
        tree.dir("cargo/bin");
        write_file(&tree.at("cargo/bin/cargo"), "binary");
        fs::hard_link(tree.at("cargo/bin/cargo"), tree.at("cargo/bin/rustc")).unwrap();
        assert_eq!(
            skipped(tree.resolve("cargo/bin/cargo")),
            "shared by several commands (`rustc` is the same file) and no single program \
             was found behind it"
        );

        // Platform-package hard link (`vendor/mytool-linux-x64/mytool` -> `pkg/bin/mytool.exe`)
        // exposed via `bin/mytool`.
        tree.dir("vendor/mytool-linux-x64");
        tree.dir("pkg/bin");
        write_file(&tree.at("vendor/mytool-linux-x64/mytool"), "binary");
        fs::hard_link(
            tree.at("vendor/mytool-linux-x64/mytool"),
            tree.at("pkg/bin/mytool.exe"),
        )
        .unwrap();
        symlink("../pkg/bin/mytool.exe", tree.at("bin/mytool")).unwrap();
        assert_eq!(
            tree.resolve("bin/mytool").unwrap(),
            (tree.at("pkg/bin/mytool.exe"), Status::Unlocked)
        );
        // A sibling hard link in either `pkg/bin` or `bin` still marks it shared.
        fs::hard_link(tree.at("pkg/bin/mytool.exe"), tree.at("pkg/bin/other")).unwrap();
        assert!(skipped(tree.resolve("bin/mytool")).contains("(`other` is the same file)"));
        fs::remove_file(tree.at("pkg/bin/other")).unwrap();
        fs::hard_link(tree.at("pkg/bin/mytool.exe"), tree.at("bin/other")).unwrap();
        assert!(skipped(tree.resolve("bin/mytool")).contains("(`other` is the same file)"));
    }

    #[test]
    fn other_names_for_the_same_file_are_shared() {
        let tree = Tree::new();
        tree.dir("bin");
        tree.dir("lib");
        write_file(&tree.at("lib/multi"), "binary");
        symlink("../lib/multi", tree.at("bin/tool")).unwrap();
        assert_eq!(tree.resolve("bin/tool").unwrap().1, Status::Unlocked);
        // Hidden names do not count, in either directory.
        symlink("multi", tree.at("lib/.hidden")).unwrap();
        symlink("../lib/multi", tree.at("bin/.hidden")).unwrap();
        assert_eq!(tree.resolve("bin/tool").unwrap().1, Status::Unlocked);
        symlink("../lib/multi", tree.at("bin/other")).unwrap();
        assert!(skipped(tree.resolve("bin/tool")).contains("(`other` is the same file)"));
        fs::remove_file(tree.at("bin/other")).unwrap();
        symlink("multi", tree.at("lib/alias")).unwrap();
        assert!(skipped(tree.resolve("bin/tool")).contains("(`alias` is the same file)"));
    }

    /// Homebrew layout: `bin/python3 -> Cellar/.../bin/python3 -> python3.12`
    /// alongside `bin/python3.12`.
    #[test]
    fn links_under_the_names_of_the_command_or_the_file_are_no_other_command() {
        let tree = Tree::new();
        tree.dir("bin");
        let cellar = tree.dir("Cellar/python/3.12.1/bin");
        write_file(&cellar.join("python3.12"), "binary");
        symlink("python3.12", cellar.join("python3")).unwrap();
        symlink(
            "../Cellar/python/3.12.1/bin/python3",
            tree.at("bin/python3"),
        )
        .unwrap();
        symlink(
            "../Cellar/python/3.12.1/bin/python3.12",
            tree.at("bin/python3.12"),
        )
        .unwrap();
        let real = cellar.join("python3.12");
        assert_eq!(
            tree.resolve("bin/python3").unwrap(),
            (real, Status::Unlocked)
        );
        // A differently named symlink (`python`) still counts as another command.
        symlink("python3.12", cellar.join("python")).unwrap();
        assert!(skipped(tree.resolve("bin/python3")).contains("(`python` is the same file)"));
    }

    #[test]
    fn identical_small_scripts_are_shared() {
        let tree = Tree::new();
        tree.dir("bin");
        let shim = "#!/bin/sh\nexec /nonexistent/manager exec \"$0\" \"$@\"\n";
        write_file(&tree.at("bin/tool"), shim);
        write_file(&tree.at("bin/longer"), &format!("{shim}#"));
        write_file(&tree.at("bin/differs"), &shim.replace("manager", "managex"));
        write_file(&tree.at("bin/.hidden"), shim);
        fs::write(tree.at("bin/data"), shim).unwrap();
        symlink("tool", tree.at("bin/link")).unwrap();
        assert!(skipped(tree.resolve("bin/tool")).contains("(`link` is the same file)"));
        fs::remove_file(tree.at("bin/link")).unwrap();
        assert_eq!(tree.resolve("bin/tool").unwrap().1, Status::Unlocked);
        write_file(&tree.at("bin/other"), shim);
        assert!(skipped(tree.resolve("bin/tool")).contains("(`other` is the same script)"));

        // ELF binaries are never treated as template shims even if byte-identical.
        write_file(&tree.at("bin/one"), "\x7fELF same");
        write_file(&tree.at("bin/two"), "\x7fELF same");
        assert_eq!(tree.resolve("bin/one").unwrap().1, Status::Unlocked);
    }

    #[test]
    fn a_template_shim_is_followed_through_its_manager() {
        let tree = Tree::new();
        tree.dir("bin");
        tree.dir("versions/1.0/bin");
        write_file(&tree.at("versions/1.0/bin/tool"), "binary");
        let real = tree.at("versions/1.0/bin/tool");
        let manager = tree.manager("mgr/libexec/mgr", &real.display().to_string(), 0);
        tree.shims("shims", &["tool", "other"], &manager);
        assert_eq!(
            tree.resolve("shims/tool").unwrap(),
            (real.clone(), Status::Unlocked)
        );
        // Through a symlink to the shim, as in `bin/`.
        symlink("../shims/tool", tree.at("bin/tool")).unwrap();
        assert_eq!(tree.resolve("bin/tool").unwrap(), (real, Status::Unlocked));
    }

    #[test]
    fn a_manager_that_does_not_answer_well_is_no_way_through() {
        let tree = Tree::new();
        tree.dir("bin");
        write_file(&tree.at("real"), "binary");
        let px = std::env::current_exe().unwrap();
        let answers = [
            ("rubbish", "not a path".to_string(), 0),
            ("failing", tree.at("real").display().to_string(), 1),
            ("px", px.display().to_string(), 0),
            ("itself", tree.at("shims/tool").display().to_string(), 0),
            ("missing", tree.at("missing").display().to_string(), 0),
        ];
        for (name, answer, code) in answers {
            let manager = tree.manager(&format!("{name}/mgr"), &answer, code);
            tree.shims(&format!("{name}/shims"), &["tool", "other"], &manager);
            let reason = skipped(tree.resolve(&format!("{name}/shims/tool")));
            assert_eq!(
                reason,
                "shared by several commands (`other` is the same script) and no single \
                 program was found behind it",
                "{name}"
            );
        }
    }

    #[test]
    fn a_manager_stopped_at_the_limit_is_named() {
        let tree = Tree::new();
        tree.dir("bin");
        let manager = tree.at("mgr/mgr");
        fs::create_dir_all(tree.at("mgr")).unwrap();
        // Use `/bin/sleep` by absolute path since the manager runs with the target's `PATH`.
        write_program(&manager, "#!/bin/sh\nexec /bin/sleep 30\n");
        tree.shims("shims", &["tool", "other"], &manager);
        let path = std::env::join_paths([tree.at("bin")]).unwrap();
        let resolver = Resolver {
            path: &path,
            limit: Duration::from_millis(200),
        };
        let resolved = resolver.resolve(&tree.at("shims/tool")).unwrap();
        let command = format!("{} which tool", manager.display());
        assert_eq!(resolved.stopped.as_ref(), Some(&command));
        let reason = format!(
            "shared by several commands (`other` is the same script); `{command}` did not \
             answer within 200ms and was stopped"
        );
        assert_eq!(resolved.status, Status::Skipped(reason));
    }

    #[test]
    fn no_more_than_three_managers_are_asked_in_a_row() {
        let tree = Tree::new();
        tree.dir("bin");
        tree.dir("final");
        write_file(&tree.at("final/tool"), "binary");
        // shims1 -> mgr1 -> shims2 -> ... -> final/tool
        let chain = |length: usize| {
            let mut next = tree.at("final/tool");
            for level in (1..=length).rev() {
                let manager = tree.manager(
                    &format!("{length}/mgr{level}"),
                    &next.display().to_string(),
                    0,
                );
                let shims = format!("{length}/shims{level}");
                tree.shims(&shims, &["tool", "other"], &manager);
                next = tree.at(&format!("{shims}/tool"));
            }
            tree.resolve(&format!("{length}/shims1/tool"))
        };
        assert_eq!(chain(3).unwrap(), (tree.at("final/tool"), Status::Unlocked));
        let (real, status) = chain(4).unwrap();
        assert_eq!(real, tree.at("4/shims4/tool"));
        assert!(matches!(status, Status::Skipped(_)), "{status:?}");
    }

    #[test]
    fn binaries_name_their_managers_by_convention() {
        let tree = Tree::new();
        let meta = |path: &Path| fs::metadata(path).unwrap();
        tree.dir(".volta/bin");
        write_file(&tree.at(".volta/bin/volta-shim"), "binary");
        write_file(&tree.at(".volta/bin/volta"), "binary 2");
        symlink("volta-shim", tree.at(".volta/bin/node")).unwrap();
        let real = tree.at(".volta/bin/volta-shim");
        let entry = tree.at(".volta/bin/node");
        assert_eq!(
            managers(&entry, &real, &meta(&real), None),
            [tree.at(".volta/bin/volta"), real.clone()]
        );

        // A multi-call binary is its own manager when invoked via a different
        // command stem (`node` -> `mise`, `cargo` -> `rustup`), never when
        // invoked under its own name or with an extension (`mytool` -> `mytool.exe`).
        tree.dir("mise/bin");
        write_file(&tree.at("mise/bin/mise"), "binary 3");
        let mise = tree.at("mise/bin/mise");
        assert_eq!(
            managers(&tree.at("shims/node"), &mise, &meta(&mise), None),
            std::slice::from_ref(&mise)
        );
        assert!(managers(&mise, &mise, &meta(&mise), None).is_empty());

        tree.dir("cargo/bin");
        write_file(&tree.at("cargo/bin/rustup"), "binary 4");
        let rustup = tree.at("cargo/bin/rustup");
        symlink("rustup", tree.at("cargo/bin/cargo")).unwrap();
        assert_eq!(
            managers(&tree.at("cargo/bin/cargo"), &rustup, &meta(&rustup), None),
            std::slice::from_ref(&rustup)
        );

        tree.dir(".mytool/bin");
        tree.dir("pkg/bin");
        write_file(&tree.at("pkg/bin/mytool.exe"), "binary 5");
        let exe = tree.at("pkg/bin/mytool.exe");
        symlink("../../pkg/bin/mytool.exe", tree.at(".mytool/bin/mytool")).unwrap();
        assert!(managers(&tree.at(".mytool/bin/mytool"), &exe, &meta(&exe), None).is_empty());

        assert_eq!(
            exec_targets(
                b"#!/usr/bin/env bash\nexec \"/a b/mgr\" exec \"$program\" \"$@\"\n\
                  [ x ] && exec /usr/bin/env node; exec\t/c/d|x\nnoexec /e\nexecute /f\n\
                  exec \"$HOME/g\"\nexec /h/$i\nexec \"/open"
            ),
            [
                PathBuf::from("/a b/mgr"),
                "/usr/bin/env".into(),
                "/c/d".into(),
            ]
        );
        // `/usr/bin/env` and nonexistent paths are filtered out.
        let script = b"#!/bin/sh\nexec /usr/bin/env x\nexec /nonexistent/y\n";
        assert!(managers(&entry, &real, &meta(&real), Some(script)).is_empty());
    }

    #[test]
    fn app_bundles_are_recognised_by_their_path() {
        for inside in [
            "/Applications/Tool.app/Contents/MacOS/tool",
            "/Applications/Tool.app/Contents/Resources/bin/tool",
            "/Users/me/Applications/A B.APP/contents/MacOS/x",
            "relative/X.app/Contents/x",
        ] {
            assert!(in_app_bundle(Path::new(inside)), "{inside}");
        }
        for outside in [
            "/Applications/Tool.app",
            "/Applications/Tool.app/tool",
            "/opt/app/Contents/tool",
            "/opt/Tool.apps/Contents/tool",
            "/opt/Tool.app.d/Contents/tool",
            "/usr/local/bin/tool",
        ] {
            assert!(!in_app_bundle(Path::new(outside)), "{outside}");
        }
    }

    #[test]
    fn foreign_and_read_only_files_are_skipped() {
        // SAFETY: `geteuid` cannot fail or touch memory.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("SKIPPED: root owns the system's files and may write anywhere");
            return;
        }
        // Owned by root (or `nobody` inside an unprivileged user namespace).
        let system = Path::new("/usr/bin/false").canonicalize().unwrap();
        let status = zones(&system, &fs::metadata(&system).unwrap());
        assert_eq!(status, Status::Skipped("it belongs to another user".into()));

        let tree = Tree::new();
        let dir = tree.dir("ro");
        write_file(&tree.at("ro/tool"), "binary");
        let set_mode = |mode| {
            let mut permissions = fs::metadata(&dir).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, mode);
            fs::set_permissions(&dir, permissions).unwrap();
        };
        set_mode(0o555);
        let status = tree.resolve("ro/tool").map(|(_, status)| status);
        set_mode(0o755);
        let expected = format!("its directory {} is not writable", dir.display());
        assert_eq!(status, Ok(Status::Skipped(expected)));
        assert_eq!(tree.resolve("ro/tool").unwrap().1, Status::Unlocked);
    }
}
