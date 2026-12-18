//! Second layer against running a target outside px: moves the target binary
//! to `.px-orig.<name>` in the same directory and replaces it with a stub that
//! execs the original only when the kernel reports active sandboxing. Direct
//! execution by absolute path (scripts, timers, desktop entries) still goes
//! through the check.

mod disk;
mod probe;
mod record;
mod resolve;
mod stub;

use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::fmt::Arguments;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::bail;

use crate::node::hide_link;
use crate::types::{Config, ExitError, Invocation, Outcome, Result};
use crate::{paths, sandbox, shadow, util};
use disk::{Changed, Done, Session, Tidied, Undone};
use record::Record;
use resolve::{Resolved, Resolver};
use stub::Names;

/// Timeout for `<manager> which <name>` when resolving a version-manager shim.
const MANAGER_LIMIT: Duration = Duration::from_secs(5);

/// Read-only lock and `PATH` state for one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    /// Resolved target binary, or why resolution failed.
    pub found: std::result::Result<Found, String>,
    /// Other executables of the same name further down `PATH` (distinct inodes).
    pub others: Vec<Other>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// `bin` itself when it contains `/`, or the first non-px, non-shadow hit in `PATH`.
    pub entry: PathBuf,
    /// Canonical regular file a lock replaces, after following symlinks and
    /// version-manager shims.
    pub real: PathBuf,
    pub status: Status,
}

/// Lock state at `Found::real`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Current stub in place with `.px-orig.<name>` beside it.
    Locked,
    /// Stub and `.px-orig.<name>` in place, but the stub points to a missing
    /// or different `px` binary.
    Outdated,
    /// Stub in place, but `.px-orig.<name>` is missing.
    Damaged,
    /// Unlocked binary ready to be locked.
    Unlocked,
    /// Unlocked binary that px leaves alone, with the reason.
    Skipped(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Other {
    pub entry: PathBuf,
    pub locked: bool,
}

/// `px __locked <locked path> <original> <args...>`: exec `<original>` with
/// `<locked path>` as `argv[0]` if the kernel confines this process
/// (`sandbox::in_kernel_sandbox`); otherwise exit 126. Environment variables
/// are ignored. Returns only on error.
pub fn locked(args: &[OsString]) -> Result<Infallible> {
    let [locked, orig, args @ ..] = args else {
        bail!("internal command, not meant to be run by hand");
    };
    let (locked, orig) = (Path::new(locked), Path::new(orig));
    if !sandbox::in_kernel_sandbox() {
        return Err(util::exit_error(
            126,
            format!(
                "refusing to run {} outside a px sandbox; run it through px, or use \
                 `px unlock` to put the original file back",
                locked.display()
            ),
        ));
    }
    let error = Command::new(orig).arg0(locked).args(args).exec();
    Err(util::exec_error(orig, &error))
}

/// `px lock [target...]`: run `shadow::sync`, then lock the named targets (or
/// all targets with `lock = true` when none are named). Targets that must be
/// skipped warn on stderr without failing the command.
pub fn lock_targets(config: &Config, names: &[String]) -> Result<Outcome> {
    let mut failed = false;
    if let Err(error) = shadow::sync(config) {
        util::error_line(format_args!("{}", shown(&error)));
        failed = true;
    }
    let names: Vec<&str> = match names.is_empty() {
        true => config
            .targets
            .iter()
            .filter(|(_, target)| target.lock)
            .map(|(name, _)| name.as_str())
            .collect(),
        false => names.iter().map(String::as_str).collect(),
    };
    if names.is_empty() {
        util::error_line(format_args!("no target has `lock = true`, nothing to lock"));
        return Ok(Outcome::Exited(failed.into()));
    }
    let (px, locks) = match paths::px().and_then(|px| Ok((px, paths::locks_dir()?))) {
        Ok(setup) => setup,
        Err(error) => {
            util::error_line(format_args!("cannot lock anything: {}", shown(&error)));
            return Ok(Outcome::Exited(1));
        }
    };
    let path = std::env::var_os("PATH").unwrap_or_default();
    let resolver = Resolver {
        path: &path,
        limit: MANAGER_LIMIT,
    };
    for name in names {
        let Some(target) = config.targets.get(name) else {
            let name = hide_link(name);
            util::error_line(format_args!(
                "cannot lock `{name}`: there is no such target"
            ));
            failed = true;
            continue;
        };
        failed |= !lock_target(&resolver, name, &target.bin, &px, &locks);
    }
    Ok(Outcome::Exited(failed.into()))
}

/// Format an error with any share link redacted (`bin` may be misconfigured as one).
fn shown(error: &anyhow::Error) -> String {
    hide_link(&format!("{error:#}")).to_owned()
}

/// Lock one target and report the outcome on stderr. Returns `false` on error.
fn lock_target(resolver: &Resolver, name: &str, bin: &Path, px: &Path, locks: &Path) -> bool {
    let mut ok = true;
    let shown_name = hide_link(name);
    // An interrupted fallback lock may have moved the binary to `.px-orig.<name>`,
    // leaving nothing at the target path for resolution to find.
    let record = Record::read(&locks.join(record::FILE));
    if record
        .files_of(name)
        .any(|path| fs::symlink_metadata(path).is_err())
    {
        match Session::open(locks) {
            Ok(mut session) => {
                let mut resumed = session.resume(name);
                resumed.extend(session.given_back());
                ok &= report_undone(resumed, util::error_line);
            }
            Err(error) => {
                let error = shown(&error);
                util::error_line(format_args!("cannot lock `{shown_name}`: {error}"));
                return false;
            }
        }
    }
    // Retry once if a package manager replaces the file mid-lock.
    let mut retried = false;
    loop {
        let resolved = match resolver
            .entry(bin)
            .and_then(|entry| resolver.resolve(&entry))
        {
            Ok(resolved) => resolved,
            Err(reason) => {
                let reason = hide_link(&reason);
                let moved = moved(name, bin).map(|moved| format!("; {moved}"));
                let moved = moved.unwrap_or_default();
                util::error_line(format_args!("cannot lock `{shown_name}`: {reason}{moved}"));
                return false;
            }
        };
        if let Status::Skipped(reason) = &resolved.status {
            let reason = hide_link(reason);
            util::error_line(format_args!(
                "warning: `{shown_name}` is not locked: {reason}"
            ));
            return ok;
        }
        let (done, tidied) = lock_one(locks, &resolved, px, name);
        match done {
            Ok(done) => {
                let line = done_line(&done, shown_name, &resolved.real);
                util::error_line(format_args!("{line}"));
                return ok & report_undone(tidied, util::error_line);
            }
            Err(error) => {
                ok &= report_undone(tidied, util::error_line);
                if !retried && error.is::<Changed>() {
                    retried = true;
                    continue;
                }
                let error = shown(&error);
                util::error_line(format_args!("cannot lock `{shown_name}`: {error}"));
                return false;
            }
        }
    }
}

/// Lock `resolved.real` under the session lock, then clean up stale backups
/// from earlier paths of `target` and collect any outdated backups removed
/// along the way.
fn lock_one(locks: &Path, resolved: &Resolved, px: &Path, target: &str) -> (Result<Done>, Tidied) {
    let mut session = match Session::open(locks) {
        Ok(session) => session,
        Err(error) => return (Err(error), Vec::new()),
    };
    let done = session.lock_file(&resolved.real, resolved.id, px, target);
    let mut tidied = session.given_back();
    if done.is_ok() {
        tidied.extend(session.tidy(target, &resolved.real));
    }
    (done, tidied)
}

fn done_line(done: &Done, name: &str, real: &Path) -> String {
    let real = real.display();
    match done {
        Done::Locked => format!("locked `{name}`: {real}"),
        Done::Relocked => {
            format!("locked `{name}` again, a new version had replaced its stub: {real}")
        }
        Done::Renewed => format!("renewed the stub of `{name}`: {real}"),
        Done::Finished => {
            format!("locked `{name}`, finishing a lock that had stopped halfway: {real}")
        }
        Done::Already => format!("`{name}` is already locked: {real}"),
    }
}

/// Report each unlock or cleanup action; removed stale binaries are always
/// logged to stderr. Paths here are canonical, so they cannot contain share
/// links. Returns `false` on any error.
fn report_undone(results: Tidied, say: fn(Arguments<'_>)) -> bool {
    let mut ok = true;
    for (real, result) in results {
        let orig = Names::of(&real).map(|names| names.orig).unwrap_or_default();
        let (real, orig) = (real.display(), orig.display());
        match result {
            Ok(Undone::Unlocked) => say(format_args!("unlocked {real}")),
            Ok(Undone::Restored) => say(format_args!("put {real} back from {orig}")),
            Ok(Undone::Unlinked) => say(format_args!(
                "removed {orig}, left over from a lock that stopped halfway"
            )),
            Ok(Undone::Outdated) => util::error_line(format_args!(
                "removed {orig}: {real} has been updated since it was locked"
            )),
            Ok(Undone::Vanished) => {
                util::error_line(format_args!("removed {orig}: {real} is gone"))
            }
            Ok(Undone::NotLocked | Undone::Gone) => {}
            Err(error) => {
                ok = false;
                say(format_args!("cannot unlock {real}: {}", shown(&error)));
            }
        }
    }
    ok
}

/// `px unlock [target...]`: restore the named targets, or every locked binary
/// in the config and lock record when none are named.
pub fn unlock_targets(config: &Config, names: &[String]) -> Result<Outcome> {
    let locks = match paths::locks_dir() {
        Ok(locks) => locks,
        Err(error) => {
            let error = shown(&error);
            util::error_line(format_args!("cannot unlock anything: {error}"));
            return Ok(Outcome::Exited(1));
        }
    };
    let path = std::env::var_os("PATH").unwrap_or_default();
    let resolver = Resolver {
        path: &path,
        limit: MANAGER_LIMIT,
    };
    let targets: Vec<(&str, &Path)> = config
        .targets
        .iter()
        .filter(|(name, _)| names.is_empty() || names.contains(name))
        .map(|(name, target)| (name.as_str(), target.bin.as_path()))
        .collect();
    let failed = unlock_in(&resolver, &locks, &targets, !names.is_empty());
    Ok(Outcome::Exited(failed.into()))
}

/// Unlock resolved paths for `targets` plus recorded paths (for those targets
/// when `named`, or all recorded paths otherwise). Returns `true` on any error.
fn unlock_in(resolver: &Resolver, locks: &Path, targets: &[(&str, &Path)], named: bool) -> bool {
    let record = Record::read(&locks.join(record::FILE));
    let mut files: Vec<(PathBuf, Option<&str>)> = Vec::new();
    for &(name, bin) in targets {
        if let Ok(resolved) = resolver
            .entry(bin)
            .and_then(|entry| resolver.resolve(&entry))
        {
            files.push((resolved.real, Some(name)));
        }
        // Include older recorded paths in case a version manager switched versions.
        if named {
            files.extend(
                record
                    .files_of(name)
                    .map(|path| (path.to_owned(), Some(name))),
            );
        }
    }
    if !named {
        files.extend(record.files.keys().map(|path| (path.clone(), None)));
    }
    let mut known = Vec::new();
    files.retain(|(path, _)| {
        // Skip untouched paths so unlocking an unlocked setup creates no data directory.
        let touched = record.files.contains_key(path) || has_traces(path);
        let new = touched && !known.contains(path);
        known.push(path.clone());
        new
    });

    let mut said: Vec<Option<&str>> = Vec::new();
    let mut failed = false;
    if !files.is_empty() {
        let mut session = match Session::open(locks) {
            Ok(session) => session,
            Err(error) => {
                let error = shown(&error);
                util::error_line(format_args!("cannot unlock anything: {error}"));
                return true;
            }
        };
        for (real, name) in files {
            let undone = session.unlock_file(&real);
            let quiet = matches!(undone, Ok(Undone::NotLocked | Undone::Gone));
            let mut lines = vec![(real, undone)];
            lines.extend(session.given_back());
            let quiet = quiet && lines.len() == 1;
            failed |= !report_undone(lines, util::error_line);
            if !quiet {
                said.push(name);
            }
        }
    }
    if named {
        for &(name, _) in targets
            .iter()
            .filter(|(name, _)| !said.contains(&Some(name)))
        {
            let name = hide_link(name);
            util::error_line(format_args!("`{name}` is not locked"));
        }
    } else if said.is_empty() {
        util::error_line(format_args!("nothing is locked"));
    }
    failed
}

/// Whether `real` has a stub or any `.px-*` sibling files.
fn has_traces(real: &Path) -> bool {
    Names::of(real).is_some_and(|names| {
        let left =
            |found: std::io::Result<Vec<PathBuf>>| found.is_ok_and(|found| !found.is_empty());
        matches!(stub::is_stub(real), Ok(true))
            || fs::symlink_metadata(&names.orig).is_ok()
            || left(names.temps())
            || left(names.drafts())
    })
}

/// If resolving `invocation` failed because a target's stub was deleted while
/// `.px-orig.<name>` remains, append a recovery hint to `error` while keeping
/// its exit code.
pub fn explain(error: anyhow::Error, invocation: &Invocation) -> anyhow::Error {
    let Some(moved) = invocation
        .target
        .as_deref()
        .and_then(|name| moved(name, Path::new(&invocation.program)))
    else {
        return error;
    };
    let code = error
        .downcast_ref::<ExitError>()
        .map_or(1, |exit| exit.code);
    util::exit_error(code, format!("{error:#}; {moved}"))
}

/// Follow symlinks from `bin` (when it contains `/`); if the final target is
/// missing while `.px-orig.<name>` holds a binary beside it, return a recovery hint.
fn moved(name: &str, bin: &Path) -> Option<String> {
    if !bin.as_os_str().as_bytes().contains(&b'/') {
        return None;
    }
    let mut path = std::path::absolute(bin).ok()?;
    // Follow up to 40 symlinks, matching the kernel's MAXSYMLINKS limit.
    for _ in 0..40 {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_symlink() => {
                let target = fs::read_link(&path).ok()?;
                path = path.parent()?.join(target);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let dir = path.parent()?.canonicalize().ok()?;
                let orig = Names::of(&dir.join(path.file_name()?))?.orig;
                let name = hide_link(name);
                return stub::holds_program(&orig).then(|| {
                    format!(
                        "its program is at {}, `px unlock {name}` puts it back",
                        orig.display()
                    )
                });
            }
            _ => return None,
        }
    }
    None
}

/// Prepare `program` in the supervisor before spawning threads. When
/// `invocation.lock` is set, locks or re-locks the target (e.g. after a package
/// upgrade), logging warnings instead of failing. Returns `(orig, real)` for
/// `Plan::restore_mounts` if the target is locked.
pub fn prepare(invocation: &Invocation, program: &Path) -> Vec<(PathBuf, PathBuf)> {
    let as_it_is = || {
        program
            .canonicalize()
            .map(|real| restore_pair(&real))
            .unwrap_or_default()
    };
    if !invocation.lock {
        return as_it_is();
    }
    let target = invocation.target.as_deref().unwrap_or_default();
    let (px, locks) = match paths::px().and_then(|px| Ok((px, paths::locks_dir()?))) {
        Ok(setup) => setup,
        Err(error) => {
            let (target, error) = (hide_link(target), shown(&error));
            util::error_line(format_args!(
                "warning: cannot renew the lock of `{target}`: {error}"
            ));
            return as_it_is();
        }
    };
    let path = std::env::var_os("PATH").unwrap_or_default();
    let resolver = Resolver {
        path: &path,
        limit: MANAGER_LIMIT,
    };
    renew(&resolver, program, target, &px, &locks)
}

fn renew(
    resolver: &Resolver,
    program: &Path,
    target: &str,
    px: &Path,
    locks: &Path,
) -> Vec<(PathBuf, PathBuf)> {
    let shown_target = hide_link(target);
    // Retry once if the file is replaced mid-lock.
    let mut retried = false;
    loop {
        let resolved = match resolver.resolve(program) {
            Ok(resolved) => resolved,
            Err(reason) => {
                let reason = hide_link(&reason);
                util::verbose(format_args!("`{shown_target}` is not locked: {reason}"));
                return Vec::new();
            }
        };
        if let Some(command) = &resolved.stopped
            && !retried
        {
            let (command, target) = (hide_link(command), shown_target);
            util::error_line(format_args!(
                "warning: `{command}` did not answer within {:?} and was stopped; with \
                 `lock = false` for `{target}`, a start does not ask it",
                resolver.limit
            ));
        }
        let real = &resolved.real;
        match &resolved.status {
            // Fast path: already locked by this px; do not touch the data directory.
            Status::Locked => {}
            Status::Skipped(reason) => {
                let reason = hide_link(reason);
                util::verbose(format_args!("`{shown_target}` is not locked: {reason}"));
            }
            // Include `Damaged`: an interrupted lock can look damaged until `Session::open` settles temp files.
            Status::Outdated | Status::Unlocked | Status::Damaged => {
                let (done, tidied) = lock_one(locks, &resolved, px, target);
                report_undone(tidied, util::verbose);
                match done {
                    Ok(done) => {
                        let line = done_line(&done, shown_target, real);
                        util::verbose(format_args!("{line}"));
                    }
                    Err(error) if !retried && error.is::<Changed>() => {
                        retried = true;
                        continue;
                    }
                    Err(error) => {
                        let error = shown(&error);
                        util::error_line(format_args!(
                            "warning: cannot lock `{shown_target}`: {error}"
                        ));
                    }
                }
            }
        }
        return restore_pair(real);
    }
}

/// [`locked_pair`] when both paths are valid UTF-8 (required by `Plan` JSON).
fn restore_pair(real: &Path) -> Vec<(PathBuf, PathBuf)> {
    locked_pair(real)
        .filter(|(orig, real)| orig.to_str().is_some() && real.to_str().is_some())
        .into_iter()
        .collect()
}

/// Inspect `bin` against `PATH = path` without modifying the filesystem (for `px doctor`).
pub fn inspect(bin: &Path, path: &OsStr) -> Inspection {
    inspect_with(
        &Resolver {
            path,
            limit: MANAGER_LIMIT,
        },
        bin,
    )
}

fn inspect_with(resolver: &Resolver, bin: &Path) -> Inspection {
    let main = resolver.entry(bin);
    let found = main.clone().and_then(|entry| {
        let resolved = resolver.resolve(&entry)?;
        Ok(Found {
            entry,
            real: resolved.real,
            status: resolved.status,
        })
    });
    let identity = |path: &Path| fs::metadata(path).ok().map(|meta| stub::id(&meta));
    let mut seen: Vec<_> = match &found {
        Ok(found) => [&found.entry, &found.real]
            .into_iter()
            .filter_map(|path| identity(path))
            .collect(),
        Err(_) => Vec::new(),
    };
    let mut others = Vec::new();
    for entry in bin
        .file_name()
        .into_iter()
        .flat_map(|name| paths::programs(name, resolver.path))
    {
        if main.as_ref().is_ok_and(|main| *main == entry) {
            continue;
        }
        let Ok(real) = entry.canonicalize() else {
            continue;
        };
        let Some(id) = identity(&real).filter(|id| !seen.contains(id)) else {
            continue;
        };
        seen.push(id);
        let locked = locked_pair(&real).is_some();
        others.push(Other { entry, locked });
    }
    Inspection { found, others }
}

/// Return `(orig, real)` if canonical path `real` is a lock stub with its
/// original binary beside it.
pub fn locked_pair(real: &Path) -> Option<(PathBuf, PathBuf)> {
    let names = Names::of(real)?;
    let locked = stub::is_stub(real).ok()? && stub::holds_program(&names.orig);
    locked.then_some((names.orig, names.real))
}

#[cfg(test)]
mod testing {
    use std::io::Write;
    use std::path::Path;
    use std::process::{Command, Stdio};

    /// Write an executable in a child process to avoid `ETXTBSY` on exec (see
    /// `tests/common/mod.rs::write_program`).
    pub fn write_program(path: &Path, content: &str) {
        let mut writer = Command::new("/bin/sh")
            .args(["-c", r#"cat > "$0" && chmod 755 "$0""#])
            .arg(path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        writer
            .stdin
            .take()
            .unwrap()
            .write_all(content.as_bytes())
            .unwrap();
        assert!(writer.wait().unwrap().success());
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use super::*;
    use crate::tempdir::TempDir;

    struct Tree {
        _dir: TempDir,
        root: PathBuf,
        path: OsString,
        /// Symlink named `px` pointing to this test binary, accepted by `stub::is_current`.
        px: PathBuf,
    }

    impl Tree {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            // macOS: /tmp is a symlink itself.
            let root = dir.path().canonicalize().unwrap();
            for name in ["a", "b", "c", "bin"] {
                fs::create_dir(root.join(name)).unwrap();
            }
            let path = std::env::join_paths(["a", "b", "c"].map(|dir| root.join(dir))).unwrap();
            let px = root.join("bin/px");
            symlink(std::env::current_exe().unwrap(), &px).unwrap();
            Self {
                _dir: dir,
                root,
                path,
                px,
            }
        }

        fn at(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        /// Write an executable fixture that is never exec'd (safe to write in-process).
        fn program(&self, name: &str, content: &str) -> PathBuf {
            let path = self.at(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, content).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        }

        fn resolver(&self) -> Resolver<'_> {
            Resolver {
                path: &self.path,
                limit: Duration::from_secs(5),
            }
        }

        fn locks(&self) -> PathBuf {
            self.at("data/locks")
        }

        fn lock(&self, name: &str, bin: &Path) -> bool {
            lock_target(&self.resolver(), name, bin, &self.px, &self.locks())
        }
    }

    fn is_stub(path: &Path) -> bool {
        stub::is_stub(path).unwrap()
    }

    #[test]
    fn starting_a_target_renews_its_lock_and_touches_nothing_else() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "v1");
        symlink("../opt/tool", tree.at("bin/tool")).unwrap();
        let entry = tree.at("bin/tool");
        let (px, locks) = (tree.px.as_path(), tree.locks());
        let renew = |px: &Path, entry: &Path| renew(&tree.resolver(), entry, "tool", px, &locks);
        let orig = tree.at("opt/.px-orig.tool");
        let pair = vec![(orig.clone(), real.clone())];
        let names = Names::of(&real).unwrap();

        assert_eq!(renew(px, &entry), pair);
        assert!(stub::is_current(&names));
        assert!(fs::symlink_metadata(&entry).unwrap().is_symlink());
        // Already current: neither creates the data directory nor rewrites the
        // stub when given a different px path.
        fs::remove_dir_all(tree.at("data")).unwrap();
        assert_eq!(renew(Path::new("/usr/local/bin/px"), &entry), pair);
        assert!(!tree.at("data").exists());
        // With `lock = false`, `prepare` only inspects existing stubs.
        assert_eq!(prepare(&Invocation::default(), &entry), pair);

        // A stub pointing to another px binary is renewed on the next start.
        fs::write(&real, stub::text(Path::new("/old/px"), &real, &orig)).unwrap();
        let found = inspect_with(&tree.resolver(), &entry).found.unwrap();
        assert_eq!(found.status, Status::Outdated);
        assert_eq!(locked_pair(&real), Some((orig.clone(), real.clone())));
        assert_eq!(renew(px, &entry), pair);
        assert!(stub::is_current(&names));

        // A replaced binary is re-locked on the next start.
        let v2 = tree.program("opt/tool.new", "v2");
        fs::rename(v2, &real).unwrap();
        assert_eq!(renew(px, &entry), pair);
        assert!(is_stub(&real));
        assert_eq!(fs::read_to_string(&orig).unwrap(), "v2");

        // Skipped binaries (e.g. sibling hard links) are left unlocked.
        let shared = tree.program("opt/shared", "binary");
        fs::hard_link(&shared, tree.at("opt/alias")).unwrap();
        fs::remove_dir_all(tree.at("data")).unwrap();
        assert_eq!(renew(px, &shared), []);
        assert_eq!(prepare(&Invocation::default(), &shared), []);
        assert!(!tree.at("data").exists());

        // Cross-directory store hard links are locked while leaving the store entry untouched.
        let store = tree.program("vendor/mytool-linux-x64/mytool", "store-v1");
        fs::create_dir_all(tree.at("pkg/bin")).unwrap();
        let pkg_exe = tree.at("pkg/bin/mytool.exe");
        fs::hard_link(&store, &pkg_exe).unwrap();
        let pkg_entry = tree.at("bin/mytool-pkg");
        symlink("../pkg/bin/mytool.exe", &pkg_entry).unwrap();
        let pkg_orig = tree.at("pkg/bin/.px-orig.mytool.exe");
        assert_eq!(
            super::renew(&tree.resolver(), &pkg_entry, "mytool-pkg", px, &locks),
            vec![(pkg_orig.clone(), pkg_exe.clone())]
        );
        assert!(is_stub(&pkg_exe));
        assert_eq!(fs::read_to_string(&store).unwrap(), "store-v1");
        assert_eq!(fs::read_to_string(&pkg_orig).unwrap(), "store-v1");
    }

    #[test]
    fn doctor_learns_where_a_name_leads_and_what_else_has_it() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program");
        symlink("../opt/tool", tree.at("a/tool")).unwrap();
        symlink("../opt/tool", tree.at("b/tool")).unwrap();
        let copy = tree.program("c/tool", "copy");
        assert!(tree.lock("copy", &copy));
        let found = Found {
            entry: tree.at("a/tool"),
            real: real.clone(),
            status: Status::Unlocked,
        };
        let others = vec![Other {
            entry: copy.clone(),
            locked: true,
        }];
        assert_eq!(
            inspect_with(&tree.resolver(), Path::new("tool")),
            Inspection {
                found: Ok(found.clone()),
                others: others.clone(),
            }
        );
        let found = Found {
            entry: real.clone(),
            ..found
        };
        assert_eq!(
            inspect_with(&tree.resolver(), &real),
            Inspection {
                found: Ok(found),
                others,
            }
        );
        assert_eq!(
            inspect_with(&tree.resolver(), Path::new("none")),
            Inspection {
                found: Err("command not found: none".into()),
                others: Vec::new(),
            }
        );
    }

    #[test]
    fn unlocking_a_target_finds_every_file_it_had() {
        let tree = Tree::new();
        let v1 = tree.program("v1/tool", "v1");
        let v2 = tree.program("v2/tool", "v2");
        let bin = tree.at("bin/tool");
        symlink("../v1/tool", &bin).unwrap();
        assert!(tree.lock("tool", &bin));
        // A version manager switches to v2.
        fs::remove_file(&bin).unwrap();
        symlink("../v2/tool", &bin).unwrap();
        assert!(tree.lock("tool", &bin));
        assert!(is_stub(&v1) && is_stub(&v2));

        let failed = unlock_in(&tree.resolver(), &tree.locks(), &[("tool", &bin)], true);
        assert!(!failed);
        assert_eq!(fs::read_to_string(&v1).unwrap(), "v1");
        assert_eq!(fs::read_to_string(&v2).unwrap(), "v2");
        for dir in ["v1", "v2"] {
            assert_eq!(fs::read_dir(tree.at(dir)).unwrap().count(), 1);
        }
        // Unlocking an already-unlocked target succeeds without creating the data directory.
        fs::remove_dir_all(tree.at("data")).unwrap();
        assert!(!unlock_in(
            &tree.resolver(),
            &tree.locks(),
            &[("tool", &bin)],
            true
        ));
        assert!(!tree.at("data").exists());
    }

    #[test]
    fn unlocking_without_names_walks_the_record() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program");
        assert!(tree.lock("removed-from-the-config", &real));
        assert!(!unlock_in(&tree.resolver(), &tree.locks(), &[], false));
        assert!(!is_stub(&real));
        // When nothing is locked, unlocking all targets creates no data directory.
        fs::remove_dir_all(tree.at("data")).unwrap();
        assert!(!unlock_in(
            &tree.resolver(),
            &tree.locks(),
            &[("tool", &real)],
            false
        ));
        assert!(!tree.at("data").exists());
    }

    #[test]
    fn what_cannot_be_locked_is_a_warning_and_a_damaged_lock_an_error() {
        let tree = Tree::new();
        assert!(!tree.lock("tool", &tree.at("bin/missing")));
        assert!(!tree.lock("tool", Path::new("missing")));
        let shared = tree.program("opt/shared", "binary");
        fs::hard_link(&shared, tree.at("opt/alias")).unwrap();
        assert!(tree.lock("shared", &shared));
        assert!(!is_stub(&shared));

        let real = tree.program("opt/tool", "program");
        assert!(tree.lock("tool", &real));
        fs::remove_file(tree.at("opt/.px-orig.tool")).unwrap();
        let stub = fs::read(&real).unwrap();
        assert!(!tree.lock("tool", &real));
        assert!(unlock_in(
            &tree.resolver(),
            &tree.locks(),
            &[("tool", &real)],
            true
        ));
        assert!(unlock_in(&tree.resolver(), &tree.locks(), &[], false));
        assert_eq!(fs::read(&real).unwrap(), stub);
    }

    #[test]
    fn a_lock_that_stopped_out_of_sight_is_found_by_the_record() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program");
        let program = fs::metadata(&real).unwrap().ino();
        let mut record = Record::default();
        record.files.insert(real.clone(), "tool".into());
        fs::create_dir_all(tree.locks()).unwrap();
        record.write(&tree.locks().join(record::FILE)).unwrap();
        // Simulate an interrupted fallback lock after moving `real` to `.px-orig.tool`,
        // with `.px-stub.*` marking the unfinished operation.
        let stub = stub::text(&tree.px, &real, &tree.at("opt/.px-orig.tool"));
        fs::write(tree.at("opt/.px-stub.tool.4000000"), stub).unwrap();
        fs::rename(&real, tree.at("opt/.px-orig.tool")).unwrap();

        assert!(tree.lock("tool", &real));
        assert!(is_stub(&real));
        assert_eq!(
            fs::metadata(tree.at("opt/.px-orig.tool")).unwrap().ino(),
            program
        );
        assert_eq!(fs::read_dir(tree.at("opt")).unwrap().count(), 2);
    }

    /// Without a `.px-stub.*` marker, a missing target path with `.px-orig`
    /// beside it (e.g. after package removal) is left alone by `px lock` and
    /// restored by `px unlock`.
    #[test]
    fn a_lock_leaves_a_program_whose_stub_has_gone() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program");
        assert!(tree.lock("tool", &real));
        fs::remove_file(&real).unwrap();
        assert!(!tree.lock("tool", &real));
        assert_eq!(fs::read_dir(tree.at("opt")).unwrap().count(), 1);
        assert!(!unlock_in(&tree.resolver(), &tree.locks(), &[], false));
        assert_eq!(fs::read_to_string(&real).unwrap(), "program");
    }

    #[test]
    fn where_the_stub_is_gone_px_says_where_the_program_is() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program");
        assert!(tree.lock("tool", &real));
        fs::remove_file(&real).unwrap();
        symlink("../opt/tool", tree.at("bin/tool")).unwrap();
        let orig = tree.at("opt/.px-orig.tool");
        for program in [real.clone(), tree.at("bin/tool")] {
            let invocation = Invocation {
                program: program.clone().into(),
                is_target: true,
                target: Some("tool".into()),
                ..Invocation::default()
            };
            let error = crate::cli::resolve_program(&invocation).unwrap_err();
            let error = explain(error, &invocation);
            assert_eq!(error.downcast_ref::<ExitError>().unwrap().code, 127);
            assert_eq!(
                format!("{error:#}"),
                format!(
                    "cannot execute {}: No such file or directory (os error 2); its program \
                     is at {}, `px unlock tool` puts it back",
                    program.display(),
                    orig.display()
                )
            );
        }
        // Bare command names and missing `.px-orig` backups produce no hint.
        assert_eq!(moved("tool", Path::new("tool")), None);
        fs::remove_file(&orig).unwrap();
        assert_eq!(moved("tool", &real), None);
    }

    #[test]
    fn only_a_stub_with_its_program_is_a_locked_pair() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program");
        assert_eq!(locked_pair(&real), None);
        assert!(tree.lock("tool", &real));
        let orig = tree.at("opt/.px-orig.tool");
        assert_eq!(locked_pair(&real), Some((orig.clone(), real.clone())));
        assert_eq!(locked_pair(&orig), None);
        fs::rename(&orig, tree.at("opt/elsewhere")).unwrap();
        assert_eq!(locked_pair(&real), None);
        // A stub copied over `.px-orig` does not count as an original binary.
        fs::copy(&real, &orig).unwrap();
        assert_eq!(locked_pair(&real), None);
    }

    #[test]
    fn the_hidden_command_needs_both_paths() {
        let error = locked(&["/x".into()]).unwrap_err();
        assert!(error.to_string().contains("internal command"), "{error}");
    }
}
