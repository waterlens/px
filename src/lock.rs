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
use crate::{paths, sandbox, shadow, stamp, util};
use disk::{Changed, Done, Session, Tidied, Undone};
use record::Record;
use resolve::{Resolved, Resolver};
use stub::Names;

/// Total time budget for all `<manager> which <name>` probes in one
/// resolution, and in all of a pass that only looks for the programs of
/// several targets ([`program_files_in`]).
const MANAGER_LIMIT: Duration = Duration::from_secs(5);

/// Read-only lock and `PATH` state for one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    /// Resolved target binary, or why resolution failed.
    pub found: std::result::Result<Found, String>,
    /// Other `PATH` entries of the same name that lead to another file.
    pub others: Vec<Other>,
    /// `.px-orig.<name>` still holding the program of a lock whose stub is
    /// gone, when `found` is an error for that reason; `px unlock` puts it back.
    pub stranded: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// `bin` itself when it contains `/`, or the first non-px, non-shadow hit in `PATH`.
    pub entry: PathBuf,
    /// Canonical regular file a lock replaces, after following symlinks and
    /// version-manager shims.
    pub real: PathBuf,
    pub status: Status,
    /// Extra hard links to `.px-orig.<name>` (e.g. in a package store), which
    /// run the program without the stub; 0 unless `status` is `Locked` or
    /// `Outdated`.
    pub other_links: u64,
}

/// Lock state at `Found::real`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Current stub in place with `.px-orig.<name>` beside it (or, inside px's
    /// mount sandbox, the original mounted over it).
    Locked,
    /// Stub and `.px-orig.<name>` in place, but the stub does not run this px
    /// for this path (px gone or another, or the file moved).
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
/// (`sandbox::in_kernel_sandbox`); otherwise exit 126. No environment
/// variable affects the check. Returns only on error.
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
/// all targets with `lock = true` when none are named), then let px's mtime
/// follow the programs of all targets (`stamp`). Targets that must be skipped
/// warn on stderr without failing the command.
pub fn lock_targets(config: &Config, names: &[String]) -> Result<Outcome> {
    let mut failed = false;
    if let Err(error) = shadow::sync(config) {
        util::error_line(format_args!("{}", shown(&error)));
        failed = true;
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let resolver = Resolver {
        path: &path,
        limit: MANAGER_LIMIT,
    };
    let setup = || Ok((paths::px()?, paths::locks_dir()?));
    let (locked, files) = lock_in(&resolver, config, names, &setup);
    stamp::follow(&files);
    Ok(Outcome::Exited((failed || !locked).into()))
}

/// Testable core of [`lock_targets`] after the links, with `setup` giving px's
/// path and the locks directory. Returns `false` on any error, and the program
/// files px's mtime is to follow: those of the targets the lock loop found,
/// looked at after locking so that a new `.px-orig.<name>` counts, and those
/// of the targets whose program it did not look for, whose version managers
/// share one `resolver.limit`. No version manager is asked twice for one
/// target. One the loop looked for in vain is not looked for again: that
/// fails before any version manager is asked, and would fail again.
fn lock_in(
    resolver: &Resolver,
    config: &Config,
    names: &[String],
    setup: &dyn Fn() -> Result<(PathBuf, PathBuf)>,
) -> (bool, Vec<PathBuf>) {
    let mut looked = Vec::new();
    let ok = lock_each(resolver, config, names, setup, &mut looked);
    let others: Vec<(&str, &Path)> = config
        .targets
        .iter()
        .filter(|(name, _)| !looked.iter().any(|(looked, _)| looked == name))
        .map(|(name, target)| (name.as_str(), target.bin.as_path()))
        .collect();
    let mut files: Vec<PathBuf> = looked
        .iter()
        .filter_map(|(_, real)| program_file(real.as_deref()?))
        .collect();
    files.extend(program_files_in(resolver, &others));
    files.sort();
    files.dedup();
    (ok, files)
}

/// The lock loop of [`lock_in`]: lock `names`, or all targets with `lock =
/// true` when there are none. Adds each target whose program it looked for to
/// `looked`, with the canonical file it found, if any. Returns `false` on any
/// error.
fn lock_each<'a>(
    resolver: &Resolver,
    config: &'a Config,
    names: &'a [String],
    setup: &dyn Fn() -> Result<(PathBuf, PathBuf)>,
    looked: &mut Vec<(&'a str, Option<PathBuf>)>,
) -> bool {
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
        return true;
    }
    let (px, locks) = match setup() {
        Ok(setup) => setup,
        Err(error) => {
            util::error_line(format_args!("cannot lock anything: {}", shown(&error)));
            return false;
        }
    };
    let mut ok = true;
    for name in names {
        let Some(target) = config.targets.get(name) else {
            let name = hide_link(name);
            util::error_line(format_args!(
                "cannot lock `{name}`: there is no such target"
            ));
            ok = false;
            continue;
        };
        let (locked, reached) = lock_target(resolver, name, &target.bin, &px, &locks);
        ok &= locked;
        if let Reached::Looked(real) = reached {
            looked.push((name, real));
        }
    }
    ok
}

/// Format an error with any share link redacted (`bin` may be misconfigured as one).
fn shown(error: &anyhow::Error) -> String {
    hide_link(&format!("{error:#}")).to_owned()
}

/// How far [`lock_target`] got towards the program of a target.
enum Reached {
    /// It stopped before looking for the program.
    Nowhere,
    /// It looked for the program: the canonical file `bin` led to, if any.
    Looked(Option<PathBuf>),
}

/// Lock one target and report the outcome on stderr. Returns `false` on
/// error, and how far it got towards the program.
fn lock_target(
    resolver: &Resolver,
    name: &str,
    bin: &Path,
    px: &Path,
    locks: &Path,
) -> (bool, Reached) {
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
                ok &= report_undone(resumed, false);
            }
            Err(error) => {
                let error = shown(&error);
                util::error_line(format_args!("cannot lock `{shown_name}`: {error}"));
                return (false, Reached::Nowhere);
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
                let moved = moved(name, bin, resolver.path).map(|moved| format!("; {moved}"));
                let moved = moved.unwrap_or_default();
                util::error_line(format_args!("cannot lock `{shown_name}`: {reason}{moved}"));
                return (false, Reached::Looked(None));
            }
        };
        if let Status::Skipped(reason) = &resolved.status {
            let reason = hide_link(reason);
            util::error_line(format_args!(
                "warning: `{shown_name}` is not locked: {reason}"
            ));
            return (ok, Reached::Looked(Some(resolved.real)));
        }
        let (done, tidied) = lock_one(locks, &resolved, px, name);
        match done {
            Ok(done) => {
                let line = done_line(&done, shown_name, &resolved.real);
                util::error_line(format_args!("{line}"));
                let ok = ok & report_undone(tidied, false);
                return (ok, Reached::Looked(Some(resolved.real)));
            }
            Err(error) => {
                ok &= report_undone(tidied, false);
                if !retried && error.is::<Changed>() {
                    retried = true;
                    continue;
                }
                let error = shown(&error);
                util::error_line(format_args!("cannot lock `{shown_name}`: {error}"));
                return (false, Reached::Looked(Some(resolved.real)));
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

/// The line for a locked `real`, with the hard links elsewhere that the lock
/// does not cover.
fn done_line(done: &Done, name: &str, real: &Path) -> String {
    let others = Names::of(real).map_or(0, |names| stub::other_links(&names));
    let line = {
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
    };
    match others {
        0 => line,
        1 => format!("{line}; 1 other hard link to the file still runs it without px"),
        others => format!("{line}; {others} other hard links to the file still run it without px"),
    }
}

/// Report each unlock or cleanup action on stderr. During target startup
/// (`start`), routine restores and unlinks log only under `PX_VERBOSE`, while
/// deleted stale backups always log and errors are prefixed with `warning: `.
/// Paths here are canonical, so they cannot contain share links. Returns
/// `false` on any error.
fn report_undone(results: Tidied, start: bool) -> bool {
    let say: fn(Arguments<'_>) = match start {
        true => util::verbose,
        false => util::error_line,
    };
    let mut ok = true;
    for (real, result) in results {
        let orig = Names::of(&real).map(|names| names.orig).unwrap_or_default();
        let (real, orig) = (real.display(), orig.display());
        match result {
            Ok(Undone::Unlocked) => say(format_args!("unlocked {real}")),
            Ok(Undone::Restored) => say(format_args!("put {real} back from {orig}")),
            Ok(Undone::Unlinked) => say(format_args!(
                "removed {orig}, a second link to the program at {real}"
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
                let warning = if start { "warning: " } else { "" };
                let error = shown(&error);
                util::error_line(format_args!("{warning}cannot unlock {real}: {error}"));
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
    let mut found: Vec<(PathBuf, Option<&str>)> = Vec::new();
    for &(name, bin) in targets {
        match resolver
            .entry(bin)
            .and_then(|entry| resolver.resolve(&entry))
        {
            Ok(resolved) => found.push((resolved.real, Some(name))),
            // If the stub was deleted, resolution fails; check disk for a stranded `.px-orig`.
            Err(_) => found.extend(stranded(bin, resolver.path).map(|real| (real, Some(name)))),
        }
        // Include older recorded paths in case a version manager switched versions.
        if named {
            found.extend(
                record
                    .files_of(name)
                    .map(|path| (path.to_owned(), Some(name))),
            );
        }
    }
    if !named {
        found.extend(record.files.keys().map(|path| (path.clone(), None)));
    }
    // Each file once, with every target that leads to it.
    let mut files: Vec<(PathBuf, Vec<&str>)> = Vec::new();
    for (path, name) in found {
        match files.iter_mut().find(|(known, _)| *known == path) {
            Some((_, names)) => names.extend(name),
            // Skip untouched paths so unlocking an unlocked setup creates no data directory.
            None if !record.files.contains_key(&path) && !has_traces(&path) => {}
            None => files.push((path, name.into_iter().collect())),
        }
    }

    let (mut said, mut spoke) = (Vec::new(), false);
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
        for (real, names) in files {
            let undone = session.unlock_file(&real);
            let quiet = matches!(undone, Ok(Undone::NotLocked | Undone::Gone));
            let mut lines = vec![(real, undone)];
            lines.extend(session.given_back());
            let quiet = quiet && lines.len() == 1;
            failed |= !report_undone(lines, false);
            if !quiet {
                spoke = true;
                said.extend(names);
            }
        }
    }
    if named {
        for &(name, _) in targets.iter().filter(|(name, _)| !said.contains(name)) {
            let name = hide_link(name);
            util::error_line(format_args!("`{name}` is not locked"));
        }
    } else if !spoke {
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
    let path = std::env::var_os("PATH").unwrap_or_default();
    let Some(moved) = invocation
        .target
        .as_deref()
        .and_then(|name| moved(name, Path::new(&invocation.program), &path))
    else {
        return error;
    };
    let code = error
        .downcast_ref::<ExitError>()
        .map_or(1, |exit| exit.code);
    util::exit_error(code, format!("{error:#}; {moved}"))
}

/// Recovery hint for a target whose stub is gone while its program is not.
fn moved(name: &str, bin: &Path, path: &OsStr) -> Option<String> {
    let orig = Names::of(&stranded(bin, path)?)?.orig;
    let name = hide_link(name);
    Some(format!(
        "its program is at {}, `px unlock {name}` puts it back",
        orig.display()
    ))
}

/// The missing file whose `.px-orig.<name>` still holds the program of `bin`:
/// where `bin` leads when it contains `/`, else where `<dir>/<bin>` first
/// leads for a directory of `PATH = path` (`programs` skips dangling links).
fn stranded(bin: &Path, path: &OsStr) -> Option<PathBuf> {
    if bin.as_os_str().as_bytes().contains(&b'/') {
        return stranded_at(std::path::absolute(bin).ok()?);
    }
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .find_map(|dir| stranded_at(dir.join(bin)))
}

/// Follow symlinks from `path` to a missing file whose `.px-orig.<name>` still
/// holds a program, and return the missing path.
fn stranded_at(mut path: PathBuf) -> Option<PathBuf> {
    // Follow up to 40 symlinks, matching Linux's MAXSYMLINKS limit.
    for _ in 0..40 {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_symlink() => {
                let target = fs::read_link(&path).ok()?;
                path = path.parent()?.join(target);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let real = path.parent()?.canonicalize().ok()?.join(path.file_name()?);
                return stub::holds_program(&Names::of(&real)?.orig).then_some(real);
            }
            _ => return None,
        }
    }
    None
}

/// What [`prepare`] found out before px starts a program.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Prepared {
    /// `(orig, real)` pairs for `Plan::restore_mounts`.
    pub restore_mounts: Vec<(PathBuf, PathBuf)>,
    /// For a configured target, the file that holds its program after
    /// symlinks and version-manager shims (`.px-orig.<name>` when locked),
    /// whose times px's own mtime follows (`stamp::follow`). `None` for
    /// `px -- <command>`, and when no such file was found.
    pub program: Option<PathBuf>,
}

/// Prepare `program` in the supervisor before spawning threads: a version
/// manager may be asked for the program behind a shim. For a configured
/// target, finds the file that holds its program; with `invocation.lock` set,
/// after locking or re-locking it (e.g. after a package upgrade), logging
/// warnings instead of failing; without, changing nothing and creating no data
/// directory, while a lock made by hand still counts. `px -- <command>` asks
/// no version manager and gives no program file. `restore_mounts` has `(orig,
/// real)` for `Plan::restore_mounts` if the program is locked.
pub fn prepare(invocation: &Invocation, program: &Path) -> Prepared {
    if !invocation.is_target {
        return Prepared {
            restore_mounts: restore_pair_at(program),
            program: None,
        };
    }
    let target = invocation.target.as_deref().unwrap_or_default();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let resolver = Resolver {
        path: &path,
        limit: MANAGER_LIMIT,
    };
    if invocation.lock {
        return renew(&resolver, program, target, &|| {
            Ok((paths::px()?, paths::locks_dir()?))
        });
    }
    match resolver.resolve(program) {
        Ok(resolved) => {
            warn_stopped(&resolved, resolver.limit);
            prepared(&resolved.real)
        }
        Err(reason) => {
            let (target, reason) = (hide_link(target), hide_link(&reason));
            util::verbose(format_args!(
                "px's mtime does not follow `{target}`: {reason}"
            ));
            Prepared {
                restore_mounts: restore_pair_at(program),
                program: None,
            }
        }
    }
}

/// For `px sync`: the files that hold the programs of all `[targets.*]`
/// (see [`Prepared::program`]), every version manager asked within one
/// `MANAGER_LIMIT` in all. A target that cannot be resolved is left out
/// without a word outside `PX_VERBOSE`.
pub fn program_files(config: &Config) -> Vec<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let resolver = Resolver {
        path: &path,
        limit: MANAGER_LIMIT,
    };
    let targets: Vec<(&str, &Path)> = config
        .targets
        .iter()
        .map(|(name, target)| (name.as_str(), target.bin.as_path()))
        .collect();
    program_files_in(&resolver, &targets)
}

/// The program files ([`program_file`]) of `targets`, given as `(name, bin)`,
/// their version managers asked within one `resolver.limit` in all: a pass
/// that changes nothing must not wait the whole limit for each. Targets that
/// cannot be resolved are left out; only `PX_VERBOSE` tells of them and of
/// those followed through a shim, not the program behind it.
fn program_files_in(resolver: &Resolver, targets: &[(&str, &Path)]) -> Vec<PathBuf> {
    let mut left = resolver.limit;
    let mut files = Vec::new();
    for &(name, bin) in targets {
        let resolved = resolver
            .entry(bin)
            .and_then(|entry| resolver.resolve_within(&entry, &mut left));
        match resolved {
            Ok(resolved) => {
                if resolved.shared {
                    say_shared(name, &resolved, resolver.limit);
                }
                files.extend(program_file(&resolved.real));
            }
            Err(reason) => {
                let (name, reason) = (hide_link(name), hide_link(&reason));
                util::verbose(format_args!(
                    "px's mtime does not follow `{name}`: {reason}"
                ));
            }
        }
    }
    files.sort();
    files.dedup();
    files
}

/// Under `PX_VERBOSE`: px's mtime follows the shim or multi-call binary of
/// target `name` itself, and why. A version manager stopped there may have
/// had only what other targets left of the shared `limit`, so its `Skipped`
/// reason, which says it had all of it, is not repeated.
fn say_shared(name: &str, resolved: &Resolved, limit: Duration) {
    let (name, real) = (hide_link(name), resolved.real.display());
    match (&resolved.stopped, &resolved.status) {
        (Some(command), _) => util::verbose(format_args!(
            "`{}` was stopped when the {limit:?} for version managers ran out, so px's mtime \
             follows {real} itself for `{name}`",
            hide_link(command)
        )),
        (None, Status::Skipped(reason)) => util::verbose(format_args!(
            "px's mtime follows {real} itself for `{name}`: {}",
            hide_link(reason)
        )),
        (None, _) => {}
    }
}

/// The file that holds the program at the canonical path `real`, whose times
/// px's mtime follows: `.px-orig.<name>` beside a lock stub, nothing for a
/// stub without its program, else `real` itself.
fn program_file(real: &Path) -> Option<PathBuf> {
    if let Some((orig, _)) = locked_pair(real) {
        return Some(orig);
    }
    match stub::is_stub(real) {
        Ok(true) => None,
        _ => Some(real.to_owned()),
    }
}

/// `prepare` with a lock: `setup` gives px's path and the locks directory,
/// asked only when a stub has to be written. The program file is looked for
/// after locking.
fn renew(
    resolver: &Resolver,
    program: &Path,
    target: &str,
    setup: &dyn Fn() -> Result<(PathBuf, PathBuf)>,
) -> Prepared {
    let shown_target = hide_link(target);
    // Retry once if the file is replaced mid-lock.
    let mut retried = false;
    loop {
        let resolved = match resolver.resolve(program) {
            Ok(resolved) => resolved,
            Err(reason) => {
                let reason = hide_link(&reason);
                util::verbose(format_args!("`{shown_target}` is not locked: {reason}"));
                return Prepared::default();
            }
        };
        if !retried {
            warn_stopped(&resolved, resolver.limit);
        }
        let real = &resolved.real;
        match &resolved.status {
            // Fast path: already locked by this px; do not touch the data directory.
            Status::Locked => {}
            Status::Skipped(reason) => {
                let reason = hide_link(reason);
                util::verbose(format_args!("`{shown_target}` is not locked: {reason}"));
            }
            // `Damaged` too: an interrupted lock looks damaged until `lock_file` settles its temp files.
            Status::Outdated | Status::Unlocked | Status::Damaged => {
                let (done, tidied) = match setup() {
                    Ok((px, locks)) => lock_one(&locks, &resolved, &px, target),
                    Err(error) => (Err(error), Vec::new()),
                };
                report_undone(tidied, true);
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
        return prepared(real);
    }
}

/// Warn at a start of a version manager that did not answer in time: the
/// start waited that long for it.
fn warn_stopped(resolved: &Resolved, limit: Duration) {
    if let Some(command) = &resolved.stopped {
        let command = hide_link(command);
        util::error_line(format_args!(
            "warning: `{command}` did not answer within {limit:?} and was stopped"
        ));
    }
}

/// What a start needs to know of the program at the canonical path `real`.
fn prepared(real: &Path) -> Prepared {
    Prepared {
        restore_mounts: restore_pair(real),
        program: program_file(real),
    }
}

/// [`locked_pair`] when both paths are valid UTF-8 (required by `Plan` JSON).
fn restore_pair(real: &Path) -> Vec<(PathBuf, PathBuf)> {
    locked_pair(real)
        .filter(|(orig, real)| orig.to_str().is_some() && real.to_str().is_some())
        .into_iter()
        .collect()
}

/// [`restore_pair`] of where `program` leads through symlinks alone, without
/// asking any version manager.
fn restore_pair_at(program: &Path) -> Vec<(PathBuf, PathBuf)> {
    program
        .canonicalize()
        .map(|real| restore_pair(&real))
        .unwrap_or_default()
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
        let locked = matches!(resolved.status, Status::Locked | Status::Outdated);
        let other_links = match Names::of(&resolved.real) {
            Some(names) if locked => stub::other_links(&names),
            _ => 0,
        };
        Ok(Found {
            entry,
            real: resolved.real,
            status: resolved.status,
            other_links,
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
        // Resolve shims too so a shim for the same underlying binary is not listed as a duplicate.
        let Ok(resolved) = resolver.resolve(&entry) else {
            continue;
        };
        if seen.contains(&resolved.id) {
            continue;
        }
        seen.push(resolved.id);
        let locked = matches!(resolved.status, Status::Locked | Status::Outdated);
        others.push(Other { entry, locked });
    }
    let stranded = match &found {
        Ok(_) => None,
        Err(_) => stranded(bin, resolver.path)
            .and_then(|real| Names::of(&real))
            .map(|names| names.orig),
    };
    Inspection {
        found,
        others,
        stranded,
    }
}

/// Return `(orig, real)` if canonical path `real` is a lock stub with its
/// original binary beside it.
pub fn locked_pair(real: &Path) -> Option<(PathBuf, PathBuf)> {
    let names = Names::of(real)?;
    let locked = stub::is_stub(real).ok()? && stub::holds_program(&names.orig);
    locked.then_some((names.orig, names.real))
}

/// Whether `path` is a regular file that begins like a lock stub.
pub fn is_stub(path: &Path) -> std::io::Result<bool> {
    stub::is_stub(path)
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
    use std::cell::Cell;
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
            // macOS: the temp directory lies under a symlink.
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
            lock_target(&self.resolver(), name, bin, &self.px, &self.locks()).0
        }

        /// `setup` for `renew` and `lock_in`: this tree's px and data directory.
        fn setup(&self) -> impl Fn() -> Result<(PathBuf, PathBuf)> {
            || Ok((self.px.clone(), self.locks()))
        }

        /// Identical shims `<dir>/<name>` for every name of `programs`, and
        /// `<dir>/other`, run by the version manager `mgr/mgr`, which names
        /// the program of each for `which <name>` and notes every call in
        /// `asked`. Returns the shims in the order of `programs`.
        fn shims(&self, dir: &str, programs: &[(&str, &Path)]) -> Vec<PathBuf> {
            let manager = self.at("mgr/mgr");
            fs::create_dir_all(manager.parent().unwrap()).unwrap();
            let answers: String = programs
                .iter()
                .map(|(name, real)| format!("{name}) echo '{}' ;;\n", real.display()))
                .collect();
            let script = format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\n[ \"$1\" = which ] || exit 9\n\
                 case $2 in\n{answers}*) exit 1 ;;\nesac\n",
                self.at("asked").display()
            );
            testing::write_program(&manager, &script);
            let shim = format!(
                "#!/bin/sh\nexec \"{}\" exec \"${{0##*/}}\" \"$@\"\n",
                manager.display()
            );
            self.program(&format!("{dir}/other"), &shim);
            programs
                .iter()
                .map(|(name, _)| self.program(&format!("{dir}/{name}"), &shim))
                .collect()
        }

        /// The calls of the version manager of [`Tree::shims`] since the last look.
        fn asked(&self) -> String {
            let asked = fs::read_to_string(self.at("asked")).unwrap_or_default();
            let _ = fs::remove_file(self.at("asked"));
            asked
        }
    }

    /// A configured target, started with `lock` as given.
    fn target(name: &str, bin: &Path, lock: bool) -> Invocation {
        Invocation {
            program: bin.into(),
            is_target: true,
            target: Some(name.into()),
            lock,
            ..Invocation::default()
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
        let asked = Cell::new(0);
        let renew = |px: &Path, entry: &Path| {
            let setup = || {
                asked.set(asked.get() + 1);
                Ok((px.to_owned(), locks.clone()))
            };
            renew(&tree.resolver(), entry, "tool", &setup)
        };
        let orig = tree.at("opt/.px-orig.tool");
        let pair = vec![(orig.clone(), real.clone())];
        // The program is restored in the sandbox, and px follows `.px-orig.tool`.
        let locked = Prepared {
            restore_mounts: pair.clone(),
            program: Some(orig.clone()),
        };
        let unlocked = |real: &Path| Prepared {
            restore_mounts: Vec::new(),
            program: Some(real.to_owned()),
        };
        let names = Names::of(&real).unwrap();

        assert_eq!(renew(px, &entry), locked);
        assert!(stub::is_current(&names));
        assert!(fs::symlink_metadata(&entry).unwrap().is_symlink());
        // Already current: asks for neither px nor the data directory, and
        // keeps the stub when given a different px path.
        fs::remove_dir_all(tree.at("data")).unwrap();
        let before = asked.get();
        assert_eq!(renew(Path::new("/usr/local/bin/px"), &entry), locked);
        assert_eq!(asked.get(), before);
        // With `lock = false`, `prepare` only looks at the stub, and
        // `px -- <command>` has no program to follow.
        assert_eq!(prepare(&target("tool", &entry, false), &entry), locked);
        let explicit = Prepared {
            restore_mounts: pair.clone(),
            program: None,
        };
        assert_eq!(prepare(&Invocation::default(), &entry), explicit);
        assert!(!tree.at("data").exists());

        // A stub pointing to another px binary is renewed on the next start.
        fs::write(&real, stub::text(Path::new("/old/px"), &real, &orig)).unwrap();
        let found = inspect_with(&tree.resolver(), &entry).found.unwrap();
        assert_eq!(found.status, Status::Outdated);
        assert_eq!(locked_pair(&real), Some((orig.clone(), real.clone())));
        assert_eq!(renew(px, &entry), locked);
        assert!(stub::is_current(&names));

        // A replaced binary is re-locked on the next start.
        let v2 = tree.program("opt/tool.new", "v2");
        fs::rename(v2, &real).unwrap();
        assert_eq!(renew(px, &entry), locked);
        assert!(is_stub(&real));
        assert_eq!(fs::read_to_string(&orig).unwrap(), "v2");

        // Skipped binaries (e.g. sibling hard links) are left unlocked.
        let shared = tree.program("opt/shared", "binary");
        fs::hard_link(&shared, tree.at("opt/alias")).unwrap();
        fs::remove_dir_all(tree.at("data")).unwrap();
        let before = asked.get();
        assert_eq!(renew(px, &shared), unlocked(&shared));
        assert_eq!(asked.get(), before);
        let started = prepare(&target("shared", &shared, false), &shared);
        assert_eq!(started, unlocked(&shared));
        assert!(!tree.at("data").exists());

        // Without px's path, a start leaves the program as it is.
        let fresh = tree.program("opt/fresh", "fresh");
        let lost = || -> Result<(PathBuf, PathBuf)> { bail!("cannot locate px itself") };
        let started = super::renew(&tree.resolver(), &fresh, "fresh", &lost);
        assert_eq!(started, unlocked(&fresh));
        assert!(!is_stub(&fresh));

        // Cross-directory store hard links are locked while leaving the store entry untouched.
        let store = tree.program("vendor/mytool-linux-x64/mytool", "store-v1");
        fs::create_dir_all(tree.at("pkg/bin")).unwrap();
        let pkg_exe = tree.at("pkg/bin/mytool.exe");
        fs::hard_link(&store, &pkg_exe).unwrap();
        let pkg_entry = tree.at("bin/mytool-pkg");
        symlink("../pkg/bin/mytool.exe", &pkg_entry).unwrap();
        let pkg_orig = tree.at("pkg/bin/.px-orig.mytool.exe");
        let pkg_locked = Prepared {
            restore_mounts: vec![(pkg_orig.clone(), pkg_exe.clone())],
            program: Some(pkg_orig.clone()),
        };
        assert_eq!(renew(px, &pkg_entry), pkg_locked);
        assert!(is_stub(&pkg_exe));
        assert_eq!(fs::read_to_string(&store).unwrap(), "store-v1");
        assert_eq!(fs::read_to_string(&pkg_orig).unwrap(), "store-v1");
        // `px lock` and `px doctor` report the extra hard links.
        let line = done_line(&Done::Already, "mytool", &pkg_exe);
        assert!(line.ends_with("; 1 other hard link to the file still runs it without px"));
        fs::hard_link(&store, tree.at("vendor/second")).unwrap();
        let line = done_line(&Done::Locked, "mytool", &pkg_exe);
        assert!(line.ends_with("; 2 other hard links to the file still run it without px"));
        let found = inspect_with(&tree.resolver(), &pkg_entry).found.unwrap();
        assert_eq!((found.status, found.other_links), (Status::Locked, 2));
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
            other_links: 0,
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
                stranded: None,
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
                stranded: None,
            }
        );
        assert_eq!(
            inspect_with(&tree.resolver(), Path::new("none")),
            Inspection {
                found: Err("command not found: none".into()),
                others: Vec::new(),
                stranded: None,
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

    /// Install `version` the way Homebrew does: `bin/mytool` leads into the
    /// Cellar. Returns the program.
    fn brew(tree: &Tree, version: &str) -> PathBuf {
        let real = tree.program(&format!("Cellar/mytool/{version}/bin/mytool"), version);
        let link = tree.at("bin/mytool");
        let _ = fs::remove_file(&link);
        symlink(format!("../Cellar/mytool/{version}/bin/mytool"), &link).unwrap();
        real
    }

    /// The recorded files, sorted.
    fn recorded(tree: &Tree) -> Vec<PathBuf> {
        let record = Record::read(&tree.locks().join(record::FILE));
        record.files.into_keys().collect()
    }

    #[test]
    fn an_old_version_removed_by_an_upgrade_is_forgotten_without_a_word() {
        let bin = |tree: &Tree| tree.at("bin/mytool");
        let upgraded = || {
            let tree = Tree::new();
            let old = brew(&tree, "1.0.0");
            assert!(tree.lock("mytool", &bin(&tree)));
            let new = brew(&tree, "1.1.0");
            fs::remove_dir_all(tree.at("Cellar/mytool/1.0.0")).unwrap();
            (tree, old, new)
        };

        // `px lock`: the cleanup after the lock finds nothing to say.
        let (tree, old, new) = upgraded();
        let resolved = tree.resolver().resolve(&bin(&tree)).unwrap();
        let (done, tidied) = lock_one(&tree.locks(), &resolved, &tree.px, "mytool");
        assert_eq!(done.unwrap(), Done::Locked);
        let tidied: Vec<_> = tidied
            .into_iter()
            .map(|(path, done)| (path, done.unwrap()))
            .collect();
        assert_eq!(tidied, [(old, Undone::Gone)]);
        assert_eq!(recorded(&tree), std::slice::from_ref(&new));
        assert!(tree.lock("mytool", &bin(&tree)));
        assert_eq!(recorded(&tree), [new]);

        // A start that locks the new version.
        let (tree, _, new) = upgraded();
        let orig = tree.at("Cellar/mytool/1.1.0/bin/.px-orig.mytool");
        let locked = Prepared {
            restore_mounts: vec![(orig.clone(), new.clone())],
            program: Some(orig),
        };
        let started = renew(&tree.resolver(), &bin(&tree), "mytool", &tree.setup());
        assert_eq!(started, locked);
        assert_eq!(recorded(&tree), [new]);

        // `px unlock` without names, before and after the new version is locked.
        for locked in [false, true] {
            let (tree, _, new) = upgraded();
            if locked {
                assert!(tree.lock("mytool", &bin(&tree)));
            }
            assert!(!unlock_in(&tree.resolver(), &tree.locks(), &[], false));
            assert!(recorded(&tree).is_empty());
            assert_eq!(fs::read_to_string(&new).unwrap(), "1.1.0");
        }

        // `px unlock mytool` with the old path in the record.
        let (tree, _, new) = upgraded();
        let target = [("mytool", bin(&tree))];
        let targets: Vec<_> = target
            .iter()
            .map(|(name, bin)| (*name, bin.as_path()))
            .collect();
        assert!(!unlock_in(&tree.resolver(), &tree.locks(), &targets, true));
        assert!(recorded(&tree).is_empty());
        assert!(!tree.at("Cellar/mytool/1.0.0").exists());
        assert_eq!(fs::read_to_string(&new).unwrap(), "1.1.0");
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
            let inspection = inspect_with(&tree.resolver(), &program);
            assert!(inspection.found.is_err());
            assert_eq!(inspection.stranded.as_ref(), Some(&orig));
        }
        // A bare name is looked for in `PATH` only; a missing `.px-orig` gives no hint.
        assert_eq!(moved("tool", Path::new("tool"), &tree.path), None);
        fs::remove_file(&orig).unwrap();
        assert_eq!(moved("tool", &real, &tree.path), None);
        assert_eq!(inspect_with(&tree.resolver(), &real).stranded, None);
    }

    #[test]
    fn unlock_finds_a_program_whose_stub_is_gone_without_the_record() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program");
        let unlock = |name| unlock_in(&tree.resolver(), &tree.locks(), &[(name, &real)], true);
        assert!(tree.lock("a", &real));
        // A second target of the same file takes over its record entry.
        assert!(tree.lock("b", &real));
        fs::remove_file(&real).unwrap();
        assert!(!unlock("a"));
        assert_eq!(fs::read_to_string(&real).unwrap(), "program");
        // Works even when `locks.json` is corrupt.
        assert!(tree.lock("a", &real));
        fs::remove_file(&real).unwrap();
        fs::write(tree.locks().join(record::FILE), "garbage").unwrap();
        assert!(!unlock("a"));
        assert_eq!(fs::read_to_string(&real).unwrap(), "program");
        assert_eq!(fs::read_dir(tree.at("opt")).unwrap().count(), 1);
    }

    #[test]
    fn a_program_found_by_name_whose_stub_is_gone_is_found_without_the_record() {
        // Directly in a `PATH` directory, and behind a symlink in one.
        for linked in [false, true] {
            let tree = Tree::new();
            let real = match linked {
                false => tree.program("c/tool", "program"),
                true => {
                    symlink("../opt/tool.exe", tree.at("c/tool")).unwrap();
                    tree.program("opt/tool.exe", "program")
                }
            };
            // Earlier in `PATH`: a link to px, as in the shadow directory, and
            // a dangling link with nothing of px's beside its end.
            symlink(&tree.px, tree.at("a/tool")).unwrap();
            symlink("../nowhere/tool", tree.at("b/tool")).unwrap();
            let tool = Path::new("tool");
            let unlock = |name| unlock_in(&tree.resolver(), &tree.locks(), &[(name, tool)], true);
            let orig = Names::of(&real).unwrap().orig;
            let lock_and_lose = || {
                assert!(tree.lock("a", tool) && tree.lock("b", tool));
                fs::remove_file(&real).unwrap();
            };

            lock_and_lose();
            assert_eq!(stranded(tool, &tree.path), Some(real.clone()));
            let inspection = inspect_with(&tree.resolver(), tool);
            assert!(inspection.found.is_err());
            assert_eq!(inspection.stranded.as_ref(), Some(&orig));
            let hint = format!(
                "its program is at {}, `px unlock a` puts it back",
                orig.display()
            );
            assert_eq!(moved("a", tool, &tree.path), Some(hint));
            // The record names `b`.
            assert!(!unlock("a"));
            assert_eq!(fs::read_to_string(&real).unwrap(), "program");
            assert_eq!(stranded(tool, &tree.path), None);

            lock_and_lose();
            fs::write(tree.locks().join(record::FILE), "garbage").unwrap();
            assert!(!unlock("b"));
            assert_eq!(fs::read_to_string(&real).unwrap(), "program");
            assert!(fs::symlink_metadata(&orig).is_err());
        }
    }

    #[test]
    fn a_shim_that_leads_to_the_program_is_no_other_copy_of_it() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program");
        symlink("../opt/tool", tree.at("a/tool")).unwrap();
        // Identical shims in `b`; their manager names `opt/tool`.
        tree.shims("b", &[("tool", &real)]);
        let copy = tree.program("c/tool", "copy");
        assert!(tree.lock("tool", Path::new("tool")));
        let others = |bin: &Path| inspect_with(&tree.resolver(), bin).others;
        let other = |entry: &Path, locked| Other {
            entry: entry.to_owned(),
            locked,
        };
        assert_eq!(others(Path::new("tool")), [other(&copy, false)]);
        // From the copy, the shim adds nothing to the locked `a/tool`.
        assert_eq!(others(&copy), [other(&tree.at("a/tool"), true)]);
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
    fn the_program_file_of_a_lock_is_the_original_beside_its_stub() {
        let tree = Tree::new();
        let status = |real: &Path| tree.resolver().resolve(real).unwrap().status;
        let real = tree.program("opt/tool", "program");
        let orig = tree.at("opt/.px-orig.tool");
        assert_eq!(status(&real), Status::Unlocked);
        assert_eq!(program_file(&real), Some(real.clone()));
        assert!(tree.lock("tool", &real));
        assert_eq!(status(&real), Status::Locked);
        assert_eq!(program_file(&real), Some(orig.clone()));
        fs::write(&real, stub::text(Path::new("/old/px"), &real, &orig)).unwrap();
        assert_eq!(status(&real), Status::Outdated);
        assert_eq!(program_file(&real), Some(orig.clone()));
        // A stub without its program has no times worth following.
        fs::remove_file(&orig).unwrap();
        assert_eq!(status(&real), Status::Damaged);
        assert_eq!(program_file(&real), None);
        // What px does not lock is a program all the same.
        let shared = tree.program("opt/shared", "binary");
        fs::hard_link(&shared, tree.at("opt/alias")).unwrap();
        assert!(matches!(status(&shared), Status::Skipped(_)));
        assert_eq!(program_file(&shared), Some(shared.clone()));
    }

    #[test]
    fn a_start_finds_the_program_behind_a_shim_and_locks_it_only_with_lock_true() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program");
        let shim = tree.shims("b", &[("tool", &real)]).remove(0);
        let unlocked = Prepared {
            restore_mounts: Vec::new(),
            program: Some(real.clone()),
        };
        let orig = tree.at("opt/.px-orig.tool");
        let locked = Prepared {
            restore_mounts: vec![(orig.clone(), real.clone())],
            program: Some(orig.clone()),
        };
        let listed = || fs::read_dir(tree.at("opt")).unwrap().count();

        // `px -- <command>` asks no version manager and follows nothing.
        assert_eq!(prepare(&Invocation::default(), &shim), Prepared::default());
        assert_eq!(tree.asked(), "");
        // `lock = false`: the program behind the shim, left as it is.
        assert_eq!(prepare(&target("tool", &shim, false), &shim), unlocked);
        assert_eq!(tree.asked(), "which tool\n");
        assert_eq!(fs::read_to_string(&real).unwrap(), "program");
        assert_eq!(listed(), 1);
        assert!(!tree.at("data").exists());
        // `lock = true`: locked, then followed through `.px-orig.tool`.
        let started = renew(&tree.resolver(), &shim, "tool", &tree.setup());
        assert_eq!(started, locked);
        assert_eq!(tree.asked(), "which tool\n");
        assert!(is_stub(&real));
        // A lock made by hand is found behind the shim without `lock = true`
        // too, but not by `px -- <command>`, which looks behind no shim.
        assert_eq!(prepare(&target("tool", &shim, false), &shim), locked);
        assert_eq!(tree.asked(), "which tool\n");
        assert_eq!(prepare(&Invocation::default(), &shim), Prepared::default());
        assert_eq!(tree.asked(), "");
    }

    #[test]
    fn managers_of_several_targets_that_do_not_answer_share_one_limit() {
        let tree = Tree::new();
        let names = ["one", "two", "three"];
        let mut shims = Vec::new();
        for name in names {
            // A manager that never answers, and notes that it was asked.
            let manager = tree.at(&format!("{name}/mgr"));
            fs::create_dir_all(manager.parent().unwrap()).unwrap();
            let asked = tree.at(&format!("{name}/asked"));
            let script = format!("#!/bin/sh\n: > '{}'\nexec /bin/sleep 30\n", asked.display());
            testing::write_program(&manager, &script);
            let shim = format!(
                "#!/bin/sh\nexec \"{}\" exec \"${{0##*/}}\" \"$@\"\n",
                manager.display()
            );
            tree.program(&format!("{name}/shims/other"), &shim);
            shims.push(tree.program(&format!("{name}/shims/tool"), &shim));
        }
        let targets: Vec<(&str, &Path)> = names
            .into_iter()
            .zip(shims.iter().map(PathBuf::as_path))
            .collect();
        let limit = Duration::from_secs(1);
        let resolver = Resolver {
            path: &tree.path,
            limit,
        };
        let started = std::time::Instant::now();
        let files = program_files_in(&resolver, &targets);
        let took = started.elapsed();
        assert!(took < limit * 2, "{took:?}");
        // The first took all the time, so the others were not asked, and px
        // follows the shims themselves.
        assert!(tree.at("one/asked").exists());
        for name in ["two", "three"] {
            assert!(!tree.at(&format!("{name}/asked")).exists(), "{name}");
        }
        shims.sort();
        assert_eq!(files, shims);
    }

    #[test]
    fn px_lock_and_px_sync_ask_the_manager_of_each_target_once() {
        let tree = Tree::new();
        let tool = tree.program("opt/tool", "tool");
        let spare = tree.program("opt/spare", "spare");
        let shims = tree.shims("b", &[("tool", &tool), ("spare", &spare)]);
        let text = format!(
            "[targets.tool]\nbin = '{}'\nlock = true\n\
             [targets.spare]\nbin = '{}'\nshadow = false\n",
            shims[0].display(),
            shims[1].display()
        );
        let config: Config = toml::from_str(&text).unwrap();
        let (resolver, setup) = (tree.resolver(), tree.setup());
        let orig = |name: &str| tree.at(&format!("opt/.px-orig.{name}"));

        // The loop locks `tool`, and only then is `spare` looked at.
        let files = vec![orig("tool"), spare.clone()];
        assert_eq!(lock_in(&resolver, &config, &[], &setup), (true, files));
        assert_eq!(tree.asked(), "which tool\nwhich spare\n");
        assert!(is_stub(&tool) && !is_stub(&spare));
        // Named, `spare` is locked, and `tool` looked at.
        let files = vec![orig("spare"), orig("tool")];
        let named = ["spare".to_owned()];
        let locked = lock_in(&resolver, &config, &named, &setup);
        assert_eq!(locked, (true, files.clone()));
        assert_eq!(tree.asked(), "which spare\nwhich tool\n");
        // When nothing can be locked, or nothing is to be, all are looked at.
        let lost = || -> Result<(PathBuf, PathBuf)> { bail!("cannot locate px itself") };
        let locked = lock_in(&resolver, &config, &[], &lost);
        assert_eq!(locked, (false, files.clone()));
        assert_eq!(tree.asked(), "which spare\nwhich tool\n");
        let spared: Config = toml::from_str(&text.replace("lock = true", "")).unwrap();
        let locked = lock_in(&resolver, &spared, &[], &setup);
        assert_eq!(locked, (true, files.clone()));
        assert_eq!(tree.asked(), "which spare\nwhich tool\n");
        // `px sync`: every target, whatever its `lock` and `shadow`.
        assert_eq!(program_files(&config), files);
        assert_eq!(tree.asked(), "which spare\nwhich tool\n");
    }

    #[test]
    fn a_target_the_lock_loop_gives_up_on_before_looking_is_looked_at_after_it() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "tool");
        let shim = tree.shims("b", &[("tool", &real)]).remove(0);
        let text = format!("[targets.tool]\nbin = '{}'\nlock = true\n", shim.display());
        let config: Config = toml::from_str(&text).unwrap();
        // A file of `tool` in the record is gone, as after an interrupted
        // lock, and the session that would finish it cannot be opened.
        let mut record = Record::default();
        record.files.insert(tree.at("gone/tool"), "tool".into());
        fs::create_dir_all(tree.locks().join("lock")).unwrap();
        record.write(&tree.locks().join(record::FILE)).unwrap();
        let locked = lock_in(&tree.resolver(), &config, &[], &tree.setup());
        assert_eq!(locked, (false, vec![real.clone()]));
        assert_eq!(tree.asked(), "which tool\n");
        assert!(!is_stub(&real));
    }

    #[test]
    fn the_hidden_command_needs_both_paths() {
        let error = locked(&["/x".into()]).unwrap_err();
        assert!(error.to_string().contains("internal command"), "{error}");
    }
}
