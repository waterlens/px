//! Atomic per-file lock and unlock operations serialized by an `flock` session.
//! Swaps files into place with `RENAME_EXCHANGE` / `RENAME_SWAP` when supported
//! so concurrent package upgrades are never lost, and recovers cleanly from
//! interrupted runs.

use std::ffi::CString;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};

use super::record::{self, Record};
use super::stub::{self, Id, Names, Orig, id};
use crate::types::Result;
use crate::util;

/// Maximum wait for another px process holding the lock session.
const WAIT: Duration = Duration::from_secs(10);

/// Outcome of `Session::lock_file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Done {
    Locked,
    /// Re-locked a binary replaced since it was locked.
    Relocked,
    /// Replaced an outdated stub (pointing to a missing/different px or path).
    Renewed,
    /// Completed a lock left unfinished by an interrupted run.
    Finished,
    Already,
}

/// Outcome of `Session::unlock_file` and `Session::tidy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Undone {
    Unlocked,
    /// The stub was missing; moved `.px-orig.<name>` back to the target path.
    Restored,
    /// `.px-orig.<name>` was a second link to the program at the target path
    /// (a lock that stopped halfway, or a reinstall of the same file); removed it.
    Unlinked,
    NotLocked,
    /// A newer binary or symlink replaced the stub; removed the stale `.px-orig.<name>`.
    Outdated,
    /// The target path is gone; removed the orphaned `.px-orig.<name>`.
    Vanished,
    /// Nothing of px's at the target path or beside it, if its directory is there at all.
    Gone,
}

/// Per-file outcomes from unlock or cleanup operations.
pub type Tidied = Vec<(PathBuf, Result<Undone>)>;

/// The target path changed mid-operation (typically from a concurrent package
/// upgrade); callers may re-resolve and retry once.
#[derive(Debug)]
pub struct Changed(String);

impl Changed {
    fn at(real: &Path, when: &str) -> anyhow::Error {
        Self(format!(
            "{} has changed while px was {when}; try again",
            real.display()
        ))
        .into()
    }
}

impl std::fmt::Display for Changed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Changed {}

/// On-disk state of a target path and its `.px-orig.<name>` sibling.
#[derive(Debug)]
enum State {
    /// Not a stub; with `Orig::Covered` inside px's mount sandbox.
    Program(Metadata, Orig),
    /// Lock stub with its original binary beside it: `(is_current, stub_id)`.
    Stub(bool, Id),
    /// Lock stub whose `.px-orig.<name>` binary is missing.
    Damaged,
    /// Target path is missing while `.px-orig.<name>` holds a binary; the bool
    /// is true when a leftover `.px-stub.*` marks an interrupted fallback lock.
    Moved(bool),
    /// Target path is no longer a regular file (e.g. replaced by a symlink)
    /// while `.px-orig.<name>` still holds the old binary.
    Replaced,
    /// Target path is missing or not a regular file, and no `.px-orig.<name>`
    /// binary exists.
    Nothing,
}

fn state(names: &Names) -> Result<State> {
    let real = &names.real;
    let found = stub::look(real).with_context(|| format!("cannot look at {}", real.display()))?;
    let meta = match found {
        Some(meta) if meta.is_file() => meta,
        found => {
            return Ok(match (stub::holds_program(&names.orig), found) {
                (false, _) => State::Nothing,
                (true, Some(_)) => State::Replaced,
                (true, None) => State::Moved(marked(names)?),
            });
        }
    };
    if stub::is_stub(real).with_context(|| format!("cannot read {}", real.display()))? {
        return Ok(match stub::holds_program(&names.orig) {
            true => State::Stub(stub::is_current(names), id(&meta)),
            false => State::Damaged,
        });
    }
    let orig = stub::orig(names, &meta)
        .with_context(|| format!("cannot look at {}", names.orig.display()))?;
    Ok(State::Program(meta, orig))
}

/// Whether a complete `.px-stub.*` file sits beside a missing `names.real`.
fn marked(names: &Names) -> Result<bool> {
    let temps = names
        .temps()
        .with_context(|| format!("cannot list {}", names.dir.display()))?;
    Ok(temps
        .iter()
        .any(|temp| matches!(stub::is_stub(temp), Ok(true))))
}

/// Recover from a lock without hard links that crashed right after exchanging
/// `real` with `.px-stub.*`, if the stub at `real` was later deleted: move the
/// binary from `.px-stub.*` to `.px-orig.<name>` so `unlock` can restore it.
fn reclaim(names: &Names) -> Result<()> {
    let missing = |path: &Path| matches!(stub::look(path), Ok(None));
    if !missing(&names.real) || !missing(&names.orig) {
        return Ok(());
    }
    let temps = names
        .temps()
        .with_context(|| format!("cannot list {}", names.dir.display()))?;
    for temp in temps {
        let program = fs::symlink_metadata(&temp).is_ok_and(|meta| meta.is_file())
            && matches!(stub::is_stub(&temp), Ok(false));
        if program {
            return rename(&temp, &names.orig);
        }
    }
    Ok(())
}

fn names(real: &Path) -> Result<Names> {
    Names::of(real).with_context(|| format!("{} is not a file", real.display()))
}

/// Exclusive `flock` session over `locks.json` and on-disk lock mutations.
/// Loads `locks.json` after acquiring the lock and writes it back on each update.
pub struct Session {
    _lock: File,
    record_path: PathBuf,
    record: Record,
    /// Overridable `hard_link` and [`exchange`] hooks so tests can simulate
    /// filesystems without them or concurrent package-manager updates.
    link: fn(&Path, &Path) -> io::Result<()>,
    swap: fn(&Path, &Path) -> io::Result<bool>,
    /// Paths whose stale `.px-orig.<name>` backup was deleted during recovery,
    /// queued for caller reporting.
    removed: Vec<PathBuf>,
}

impl Session {
    /// Acquire the exclusive lock in `dir`, waiting up to [`WAIT`].
    pub fn open(dir: &Path) -> Result<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("cannot create {}", dir.display()))?;
        let path = dir.join("lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        // Lock mutations finish in milliseconds unless the holder was stopped.
        let deadline = Instant::now() + WAIT;
        loop {
            // SAFETY: `lock` is a valid open file descriptor.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                ErrorKind::WouldBlock if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                ErrorKind::WouldBlock => {
                    bail!(
                        "cannot lock {}: another px has held it too long",
                        path.display()
                    )
                }
                ErrorKind::Interrupted => {}
                _ => return Err(error).with_context(|| format!("cannot lock {}", path.display())),
            }
        }
        let record_path = dir.join(record::FILE);
        Ok(Self {
            _lock: lock,
            record: Record::read(&record_path),
            record_path,
            link: |from, to| fs::hard_link(from, to),
            swap: exchange,
            removed: Vec::new(),
        })
    }

    /// Lock `real` for `target`, or renew an existing stub. Fails with
    /// [`Changed`] if `real` no longer has file identity `seen`.
    pub fn lock_file(&mut self, real: &Path, seen: Id, px: &Path, target: &str) -> Result<Done> {
        let names = names(real)?;
        let text = stub::text(px, real, &names.orig);
        match self.settled(&names, "lock")? {
            State::Nothing | State::Moved(false) if fs::symlink_metadata(real).is_err() => {
                bail!("{} does not exist any more", real.display())
            }
            State::Nothing | State::Moved(false) | State::Replaced => {
                let text = format!("{} is not a regular file any more", real.display());
                Err(Changed(text).into())
            }
            State::Program(_, Orig::Covered) => bail!(covered(real, "lock")),
            State::Damaged => bail!(damaged(&names)),
            State::Stub(true, _) => {
                self.note(real, target)?;
                Ok(Done::Already)
            }
            State::Stub(false, stub) => {
                self.note(real, target)?;
                let temp = write(&names, &text, mode(&names.orig)?)?;
                let newer = self.put(&names, &temp, stub)?;
                Ok(if newer { Done::Relocked } else { Done::Renewed })
            }
            State::Moved(true) => {
                self.note(real, target)?;
                let temp = write(&names, &text, mode(&names.orig)?)?;
                // Keep existing `.px-stub.*` markers until the new stub is in place.
                rename_new(&temp, real)
                    .with_context(|| format!("cannot put a stub at {}", real.display()))?;
                self.settle(&names)?;
                Ok(Done::Finished)
            }
            State::Program(meta, orig) => {
                if id(&meta) != seen {
                    return Err(Changed::at(real, "looking at it"));
                }
                ensure!(orig != Orig::Strange, strange(&names));
                self.note(real, target)?;
                // `real` already holds a newer binary; discard the stale backup.
                if orig == Orig::Other {
                    remove_file(&names.orig)?;
                }
                let temp = write(&names, &text, meta.mode())?;
                let linked = match orig {
                    Orig::Link => true,
                    _ => self.link(&names).inspect_err(|_| remove(&temp))?,
                };
                let newer = match linked {
                    true => self.put(&names, &temp, seen)?,
                    false => self.move_aside(&names, &temp, seen)?,
                };
                Ok(match orig == Orig::Other || newer {
                    true => Done::Relocked,
                    false => Done::Locked,
                })
            }
        }
    }

    /// Restore the original binary at `real`, or clean up px files beside it.
    pub fn unlock_file(&mut self, real: &Path) -> Result<Undone> {
        let names = names(real)?;
        let undone = match self.settled(&names, "unlock")? {
            State::Nothing => Undone::Gone,
            // Restore the original binary even if the stub was externally deleted.
            State::Moved(_) => {
                rename_new(&names.orig, real)
                    .with_context(|| format!("cannot put {} back", real.display()))?;
                self.settle(&names)?;
                Undone::Restored
            }
            State::Program(_, Orig::Covered) => bail!(covered(real, "unlock")),
            State::Damaged => bail!(damaged(&names)),
            State::Stub(_, stub) => match (self.swap)(&names.orig, real) {
                Ok(true) => {
                    // `orig` now holds whatever was at `real`: the stub or a newly installed file.
                    let orig = &names.orig;
                    let out = fs::symlink_metadata(orig)
                        .with_context(|| format!("cannot look at {}", orig.display()))?;
                    if !out.is_file() {
                        self.give_back(&names, orig)?;
                        Undone::Outdated
                    } else if stub::is_stub(orig)
                        .with_context(|| format!("cannot read {}", orig.display()))?
                    {
                        remove_file(orig)?;
                        Undone::Unlocked
                    } else {
                        rename(orig, real)?;
                        Undone::Outdated
                    }
                }
                Ok(false) => {
                    if !still(real, stub) {
                        return Err(changed(real));
                    }
                    rename(&names.orig, real)?;
                    Undone::Unlocked
                }
                Err(error) => return Err(cannot_swap(error, &names.orig, real)),
            },
            // Nothing of px's is at `orig`; drop any stale record entry instead of failing.
            State::Program(_, Orig::Absent | Orig::Strange) => Undone::NotLocked,
            State::Program(_, Orig::Link) => {
                remove_file(&names.orig)?;
                Undone::Unlinked
            }
            // Never overwrite a newer version at `real` with an older backup.
            State::Program(_, Orig::Other) | State::Replaced => {
                remove_file(&names.orig)?;
                Undone::Outdated
            }
        };
        self.forget(real);
        Ok(undone)
    }

    /// Before resolving `target`, restore any recorded paths where an
    /// interrupted fallback lock left the binary at `.px-orig.<name>` with
    /// nothing at `real`.
    pub fn resume(&mut self, target: &str) -> Tidied {
        let interrupted = |path: &Path| {
            names(path)
                .and_then(|names| state(&names))
                .is_ok_and(|state| matches!(state, State::Moved(true)))
        };
        let files: Vec<PathBuf> = self.gone(target, None);
        let files: Vec<PathBuf> = files.into_iter().filter(|path| interrupted(path)).collect();
        files
            .into_iter()
            .map(|path| {
                let undone = self.unlock_file(&path);
                (path, undone)
            })
            .collect()
    }

    /// After locking `target` at `except`, clean up older recorded paths for
    /// `target` whose binary was removed or replaced (e.g. versioned directories).
    pub fn tidy(&mut self, target: &str, except: &Path) -> Tidied {
        let files = self.gone(target, Some(except));
        files
            .into_iter()
            .map(|path| {
                let undone = self.vanish(&path);
                (path, undone)
            })
            .collect()
    }

    fn vanish(&mut self, real: &Path) -> Result<Undone> {
        let names = names(real)?;
        reclaim(&names)?;
        Ok(match state(&names)? {
            State::Moved(false) => {
                remove_file(&names.orig)?;
                self.forget(real);
                Undone::Vanished
            }
            State::Moved(true) | State::Replaced => return self.unlock_file(real),
            State::Nothing => {
                self.forget(real);
                Undone::Gone
            }
            _ => Undone::NotLocked,
        })
    }

    /// Recorded paths for `target` (other than `except`) that are no longer regular files.
    fn gone(&self, target: &str, except: Option<&Path>) -> Vec<PathBuf> {
        let files = self.record.files_of(target);
        files
            .filter(|path| {
                Some(*path) != except
                    && !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
            })
            .map(Path::to_path_buf)
            .collect()
    }

    /// Clean up leftover temp files around `names` and return its current [`State`].
    /// Refuses to run inside a px mount sandbox where bind mounts obscure the stub.
    fn settled(&mut self, names: &Names, verb: &str) -> Result<State> {
        reclaim(names)?;
        match state(names)? {
            State::Program(_, Orig::Covered) => bail!(covered(&names.real, verb)),
            // Preserve `.px-stub.*` markers while `real` is missing so `Moved(true)` stays visible.
            state @ State::Moved(_) => Ok(state),
            _ => {
                self.settle(names)?;
                state(names)
            }
        }
    }

    /// Clean up leftover files from an interrupted run:
    /// remove drafts, duplicate backups, and finished stubs; move any binary
    /// swapped into `.px-stub.*` to `.px-orig.<name>` (returning `true`), or
    /// swap non-files back to `real`; remove a stub left at `.px-orig.<name>`
    /// by an interrupted unlock.
    fn settle(&mut self, names: &Names) -> Result<bool> {
        let cannot = || format!("cannot list {}", names.dir.display());
        for draft in names.drafts().with_context(cannot)? {
            if fs::symlink_metadata(&draft).is_ok_and(|meta| meta.is_file()) {
                remove_file(&draft)?;
            }
        }
        let mut moved = false;
        for temp in names.temps().with_context(cannot)? {
            let Ok(meta) = fs::symlink_metadata(&temp) else {
                continue;
            };
            let stubbed = matches!(stub::is_stub(&names.real), Ok(true));
            if !meta.is_file() {
                // Non-regular entry swapped out of `real`: put it back if a stub still occupies `real`.
                match (stubbed, meta.is_symlink()) {
                    (true, _) => self.give_back_saying(names, &temp)?,
                    (false, true) => remove_file(&temp)?,
                    (false, false) => {}
                }
                continue;
            }
            let copy = fs::symlink_metadata(&names.orig).is_ok_and(|orig| id(&orig) == id(&meta));
            let complete =
                stub::is_stub(&temp).with_context(|| format!("cannot read {}", temp.display()))?;
            if complete || copy {
                remove_file(&temp)?;
            } else {
                // Either a newer binary swapped out during upgrade or the sole copy (no hard links).
                rename(&temp, &names.orig)?;
                moved = true;
            }
        }
        let unlocked = !matches!(stub::is_stub(&names.real), Ok(true));
        if unlocked && matches!(stub::is_stub(&names.orig), Ok(true)) {
            remove_file(&names.orig)?;
        }
        Ok(moved)
    }

    /// Drain paths whose stale `.px-orig.<name>` backup was deleted during recovery.
    pub fn given_back(&mut self) -> Tidied {
        let removed = self.removed.drain(..);
        removed.map(|real| (real, Ok(Undone::Outdated))).collect()
    }

    /// Call `give_back` and queue `names.real` for [`Undone::Outdated`] reporting.
    fn give_back_saying(&mut self, names: &Names, out: &Path) -> Result<()> {
        if self.give_back(names, out)? {
            self.removed.push(names.real.clone());
        }
        Ok(())
    }

    /// Swap a non-regular entry `out` (such as a newly installed symlink) back
    /// to `names.real`, remove px's stub and any now-outdated `.px-orig.<name>`,
    /// and drop the record entry. Returns `true` if an old backup was removed.
    fn give_back(&mut self, names: &Names, out: &Path) -> Result<bool> {
        let real = &names.real;
        match (self.swap)(out, real) {
            Ok(true) => {}
            Ok(false) => bail!("cannot put {} back to {}", out.display(), real.display()),
            Err(error) => return Err(cannot_swap(error, out, real)),
        }
        // `out` now holds px's stub (or, during unlock, the outdated binary).
        if fs::symlink_metadata(out).is_ok_and(|meta| meta.is_file()) {
            remove_file(out)?;
        }
        let kept = stub::holds_program(&names.orig);
        if kept {
            remove_file(&names.orig)?;
        }
        self.forget(real);
        Ok(kept)
    }

    /// Hard-link `names.real` to `names.orig`; returns `Ok(false)` if the
    /// filesystem does not support hard links.
    fn link(&self, names: &Names) -> Result<bool> {
        match (self.link)(&names.real, &names.orig) {
            Ok(()) => {
                // Persist the backup link in the directory before replacing `real`.
                sync_dir(&names.dir);
                Ok(true)
            }
            Err(error) if no_hard_links(&error) => Ok(false),
            // `real` was removed after `seen` was checked.
            Err(error) if error.kind() == ErrorKind::NotFound => Err(changed(&names.real)),
            Err(error) => Err(error).with_context(|| {
                format!(
                    "cannot link {} to {}",
                    names.real.display(),
                    names.orig.display()
                )
            }),
        }
    }

    /// Place stub `temp` at `names.real` once `.px-orig.<name>` holds a link to
    /// `seen`. Returns `true` if an atomic swap pulled out a newer binary.
    fn put(&mut self, names: &Names, temp: &Path, seen: Id) -> Result<bool> {
        let real = &names.real;
        match (self.swap)(temp, real) {
            Ok(true) => self.took_out(names, temp),
            Ok(false) => {
                if !still(real, seen) {
                    remove(temp);
                    return Err(changed(real));
                }
                rename(temp, real).inspect_err(|_| remove(temp))?;
                Ok(false)
            }
            Err(error) => {
                remove(temp);
                Err(cannot_swap(error, temp, real))
            }
        }
    }

    /// Inspect `temp` after swapping the stub into `names.real`: if `temp` is
    /// not a regular file, swap it back and report [`Changed`]; otherwise settle
    /// it into `.px-orig.<name>`.
    fn took_out(&mut self, names: &Names, temp: &Path) -> Result<bool> {
        let out = fs::symlink_metadata(temp)
            .with_context(|| format!("cannot look at {}", temp.display()))?;
        if !out.is_file() {
            self.give_back_saying(names, temp)?;
            return Err(changed(&names.real));
        }
        self.settle(names)
    }

    /// Fallback `put` when hard links are unavailable: tries atomic exchange
    /// first, otherwise renames `real` to `orig` and moves `temp` into `real`
    /// (briefly leaving `real` absent, where `temp` marks an interrupted lock).
    fn move_aside(&mut self, names: &Names, temp: &Path, seen: Id) -> Result<bool> {
        let real = &names.real;
        match (self.swap)(temp, real) {
            // `temp` now holds the original binary; `took_out` moves it to `.px-orig.<name>`.
            Ok(true) => return self.took_out(names, temp).map(|_| false),
            Ok(false) => {}
            Err(error) => {
                remove(temp);
                return Err(cannot_swap(error, temp, real));
            }
        }
        if !still(real, seen) {
            remove(temp);
            return Err(changed(real));
        }
        if let Err(error) = fs::rename(real, &names.orig) {
            remove(temp);
            return Err(error).with_context(|| format!("cannot move {} aside", real.display()));
        }
        if let Err(error) = rename_new(temp, real) {
            // Roll back unless another process already placed a new file at `real`.
            return match rename_new(&names.orig, real) {
                Ok(()) => {
                    remove(temp);
                    Err(error).with_context(|| format!("cannot replace {}", real.display()))
                }
                Err(_) => Err(error).with_context(|| {
                    format!(
                        "cannot replace {}; its program is at {}, `px unlock` puts it back",
                        real.display(),
                        names.orig.display()
                    )
                }),
            };
        }
        Ok(false)
    }

    /// Record `real` under `target` before mutating disk state so crash recovery can find it.
    fn note(&mut self, real: &Path, target: &str) -> Result<()> {
        if self.record.files.get(real).map(String::as_str) != Some(target) {
            self.record.files.insert(real.to_owned(), target.into());
            self.record.write(&self.record_path)?;
        }
        Ok(())
    }

    /// Best-effort removal from `locks.json` once on-disk cleanup is complete.
    fn forget(&mut self, real: &Path) {
        if self.record.files.remove(real).is_some()
            && let Err(error) = self.record.write(&self.record_path)
        {
            util::verbose(format_args!("{error:#}"));
        }
    }
}

/// Whether `real` still has file identity `seen`.
fn still(real: &Path, seen: Id) -> bool {
    fs::symlink_metadata(real).is_ok_and(|meta| id(&meta) == seen)
}

/// Whether `hard_link` failed because the filesystem forbids hard links
/// (as opposed to errors like `EXDEV` across mount points).
fn no_hard_links(error: &io::Error) -> bool {
    // EPERM: Linux on FAT and similar filesystems (`protected_hardlinks` also
    // returns EPERM, but px skips files owned by other users).
    // ENOTSUP / EOPNOTSUPP: macOS and FUSE. ENOSYS: FUSE.
    let codes = [libc::EPERM, libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS];
    error
        .raw_os_error()
        .is_some_and(|code| codes.contains(&code))
}

/// Atomically swap two paths; returns `Ok(false)` if unsupported by the kernel or filesystem.
fn exchange(one: &Path, other: &Path) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    let flags = libc::RENAME_EXCHANGE;
    #[cfg(target_os = "macos")]
    let flags = libc::RENAME_SWAP;
    renamex(one, other, flags)
}

/// Rename `from` to `to` without overwriting an existing destination (`EEXIST`).
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let flags = libc::RENAME_NOREPLACE;
    #[cfg(target_os = "macos")]
    let flags = libc::RENAME_EXCL;
    if !renamex(from, to, flags)? {
        if fs::symlink_metadata(to).is_ok() {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        fs::rename(from, to)?;
    }
    Ok(())
}

/// `renameat2` on Linux, `renamex_np` on macOS. Returns `Ok(false)` when the
/// kernel or filesystem does not support `flags` (`EINVAL` on Linux, `ENOTSUP`
/// on macOS, `ENOSYS` on older kernels or FUSE).
fn renamex(from: &Path, to: &Path, flags: libc::c_uint) -> io::Result<bool> {
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    #[cfg(target_os = "linux")]
    // SAFETY: `from` and `to` are live, NUL-terminated C strings.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            flags,
        )
    };
    #[cfg(target_os = "macos")]
    // SAFETY: `from` and `to` are live, NUL-terminated C strings.
    let result = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), flags) };
    if result == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    let codes = [libc::EINVAL, libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS];
    match error.raw_os_error() {
        Some(code) if codes.contains(&code) => Ok(false),
        _ => Err(error),
    }
}

/// Write and fsync a stub to [`Names::draft`], then move it to [`Names::temp`]
/// so any file found at [`Names::temp`] is either a complete stub or an entry
/// swapped out of `real`.
fn write(names: &Names, text: &[u8], mode: u32) -> Result<PathBuf> {
    let (draft, temp) = (names.draft(), names.temp());
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&draft)
        .and_then(|mut file| {
            file.write_all(text)?;
            file.set_permissions(Permissions::from_mode((mode & 0o777) | 0o111))?;
            file.sync_all()
        })
        // Do not overwrite an existing `.px-stub.*`: if PID reuse hit an
        // unfinished run, that file may still mark `State::Moved(true)`.
        .and_then(|()| rename_new(&draft, &temp))
        .inspect_err(|_| remove(&draft))
        .with_context(|| format!("cannot write {}", temp.display()))?;
    Ok(temp)
}

fn mode(path: &Path) -> Result<u32> {
    let meta = fs::metadata(path).with_context(|| format!("cannot look at {}", path.display()))?;
    Ok(meta.mode())
}

fn rename(from: &Path, to: &Path) -> Result<()> {
    let what = || format!("cannot rename {} to {}", from.display(), to.display());
    fs::rename(from, to).map_err(|error| failed(error, what()))
}

fn cannot_swap(error: io::Error, one: &Path, other: &Path) -> anyhow::Error {
    failed(
        error,
        format!("cannot exchange {} and {}", one.display(), other.display()),
    )
}

fn remove_file(path: &Path) -> Result<()> {
    let what = || format!("cannot remove {}", path.display());
    fs::remove_file(path).map_err(|error| failed(error, what()))
}

/// Wrap `error` with `what`, appending a sandbox hint on `EBUSY`.
fn failed(error: io::Error, what: String) -> anyhow::Error {
    let advice = match error.raw_os_error() {
        // A mount point, such as px's sandbox puts over a locked program.
        Some(libc::EBUSY) => "; run px outside its sandbox for this",
        _ => "",
    };
    anyhow::Error::new(error).context(format!("{what}{advice}"))
}

/// Best-effort cleanup of a temporary stub on error.
fn remove(temp: &Path) {
    let _ = fs::remove_file(temp);
}

fn sync_dir(dir: &Path) {
    if let Err(error) = File::open(dir).and_then(|dir| dir.sync_all()) {
        util::verbose(format_args!("cannot sync {}: {error}", dir.display()));
    }
}

fn changed(real: &Path) -> anyhow::Error {
    Changed::at(real, "at work")
}

fn damaged(names: &Names) -> String {
    format!(
        "{} is a lock stub, but its program {} is missing; reinstall the program",
        names.real.display(),
        names.orig.display()
    )
}

fn covered(real: &Path, verb: &str) -> String {
    format!(
        "px's sandbox shows the program at {}; run `px {verb}` outside of it",
        real.display()
    )
}

fn strange(names: &Names) -> String {
    format!(
        "{} is in the way and was not made by px; move it elsewhere",
        names.orig.display()
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::lock::Status;
    use crate::lock::resolve::Resolver;
    use crate::tempdir::TempDir;

    struct Tree {
        _dir: TempDir,
        root: PathBuf,
        /// Symlink named `px` pointing to this test binary, accepted by `stub::is_current`.
        px: PathBuf,
    }

    impl Tree {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            // macOS: /tmp is a symlink itself.
            let root = dir.path().canonicalize().unwrap();
            let px = root.join("px/px");
            fs::create_dir(root.join("px")).unwrap();
            symlink(std::env::current_exe().unwrap(), &px).unwrap();
            Self {
                _dir: dir,
                root,
                px,
            }
        }

        fn at(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        /// Write an executable fixture that is never exec'd (safe to write in-process).
        fn program(&self, name: &str, content: &str, mode: u32) -> PathBuf {
            let path = self.at(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, content).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            path
        }

        fn session(&self) -> Session {
            Session::open(&self.at("data/locks")).unwrap()
        }

        fn lock(&self, session: &mut Session, real: &Path) -> Result<Done> {
            let seen = fs::metadata(real).map(|meta| id(&meta)).unwrap_or_default();
            session.lock_file(real, seen, &self.px, "tool")
        }

        fn stub(&self, real: &Path) -> Vec<u8> {
            stub::text(&self.px, real, &orig(real))
        }

        fn names(&self, dir: &str) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(self.at(dir))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }

        fn record(&self) -> Record {
            Record::read(&self.at("data/locks/locks.json"))
        }

        fn status(&self, entry: &Path) -> std::result::Result<Status, String> {
            let path = std::ffi::OsString::new();
            let resolver = Resolver {
                path: &path,
                limit: Duration::from_secs(5),
            };
            resolver.resolve(entry).map(|resolved| resolved.status)
        }
    }

    fn ino(path: &Path) -> u64 {
        fs::symlink_metadata(path).unwrap().ino()
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn seen(path: &Path) -> Id {
        id(&fs::metadata(path).unwrap())
    }

    fn orig(real: &Path) -> PathBuf {
        Names::of(real).unwrap().orig
    }

    fn read(path: &Path) -> String {
        String::from_utf8_lossy(&fs::read(path).unwrap()).into_owned()
    }

    /// Simulate a package upgrade: write v3 to a sibling file and rename it over `real`.
    fn upgrade(real: &Path) {
        let new = real.with_extension("new-v3");
        fs::write(&new, "v3").unwrap();
        fs::set_permissions(&new, Permissions::from_mode(0o755)).unwrap();
        fs::rename(new, real).unwrap();
    }

    #[test]
    fn a_lock_moves_the_program_aside_and_an_unlock_puts_it_back() {
        let tree = Tree::new();
        let real = tree.program("opt/tool-1.0", "program", 0o750);
        fs::create_dir(tree.at("bin")).unwrap();
        symlink("../opt/tool-1.0", tree.at("bin/tool")).unwrap();
        let program = ino(&real);
        let mut session = tree.session();
        assert_eq!(mode(&tree.at("data/locks")), 0o700);

        assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Locked);
        let orig = orig(&real);
        assert_eq!(fs::read(&real).unwrap(), tree.stub(&real));
        assert_eq!(mode(&real), 0o751);
        assert_eq!((ino(&orig), mode(&orig)), (program, 0o750));
        assert_eq!(read(&orig), "program");
        let link = fs::read_link(tree.at("bin/tool")).unwrap();
        assert_eq!(link, Path::new("../opt/tool-1.0"));
        assert_eq!(tree.names("opt"), [".px-orig.tool-1.0", "tool-1.0"]);
        let record = tree.record();
        assert_eq!(
            record.files_of("tool").collect::<Vec<_>>(),
            [real.as_path()]
        );

        let stub = ino(&real);
        assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Already);
        assert_eq!(ino(&real), stub);

        // A stub that runs another px is renewed.
        let other = Path::new("/usr/local/bin/px");
        fs::write(&real, stub::text(other, &real, &orig)).unwrap();
        assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Renewed);
        assert_eq!(fs::read(&real).unwrap(), tree.stub(&real));
        assert_eq!((mode(&real), ino(&orig)), (0o751, program));

        assert_eq!(session.unlock_file(&real).unwrap(), Undone::Unlocked);
        assert_eq!((ino(&real), mode(&real)), (program, 0o750));
        assert_eq!(tree.names("opt"), ["tool-1.0"]);
        assert_eq!(tree.record(), Record::default());
        assert_eq!(session.unlock_file(&real).unwrap(), Undone::NotLocked);
    }

    #[test]
    fn a_stub_is_current_whichever_path_of_this_px_it_names() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program", 0o755);
        let mut session = tree.session();
        tree.lock(&mut session, &real).unwrap();
        // Another symlink to the same `px` binary (e.g. under a different `PATH` in cron).
        let elsewhere = tree.at("elsewhere/px");
        fs::create_dir(tree.at("elsewhere")).unwrap();
        symlink(&tree.px, &elsewhere).unwrap();
        let done = session.lock_file(&real, seen(&real), &elsewhere, "tool");
        assert_eq!(done.unwrap(), Done::Already);
        assert_eq!(fs::read(&real).unwrap(), tree.stub(&real));
    }

    #[test]
    fn an_update_after_the_lock_is_never_undone() {
        for relock in [false, true] {
            let tree = Tree::new();
            let real = tree.program("opt/tool", "v1", 0o755);
            let mut session = tree.session();
            tree.lock(&mut session, &real).unwrap();
            upgrade(&real);
            let new = ino(&real);
            if relock {
                assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Relocked);
                assert_eq!((ino(&orig(&real)), read(&orig(&real))), (new, "v3".into()));
                assert_eq!(fs::read(&real).unwrap(), tree.stub(&real));
            } else {
                assert_eq!(session.unlock_file(&real).unwrap(), Undone::Outdated);
                assert_eq!(ino(&real), new);
                assert_eq!(tree.names("opt"), ["tool"]);
            }
        }
    }

    #[test]
    fn a_stub_without_its_program_is_left_alone() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program", 0o755);
        let mut session = tree.session();
        tree.lock(&mut session, &real).unwrap();
        fs::remove_file(orig(&real)).unwrap();
        let stub = (ino(&real), fs::read(&real).unwrap());
        let error = tree.lock(&mut session, &real).unwrap_err().to_string();
        assert!(
            error.contains("its program") && error.contains("missing"),
            "{error}"
        );
        let error = session.unlock_file(&real).unwrap_err().to_string();
        assert!(error.contains("missing"), "{error}");
        assert_eq!((ino(&real), fs::read(&real).unwrap()), stub);
        assert_eq!(tree.names("opt"), ["tool"]);
        // Keep the record entry so reinstalling the binary allows recovery.
        assert_eq!(tree.record().files_of("tool").count(), 1);
    }

    #[test]
    fn what_px_refuses_to_touch_gets_no_record() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program", 0o755);
        let mut session = tree.session();
        let error = session
            .lock_file(&real, (0, 0), &tree.px, "tool")
            .unwrap_err();
        assert!(error.to_string().contains("has changed"), "{error}");
        fs::create_dir(orig(&real)).unwrap();
        let error = tree.lock(&mut session, &real).unwrap_err();
        assert!(error.to_string().contains("not made by px"), "{error}");
        assert_eq!(tree.names("opt"), [".px-orig.tool", "tool"]);
        assert!(!tree.at("data/locks/locks.json").exists());

        // Unlocking drops a stale record entry when no px files exist on disk.
        session.note(&real, "tool").unwrap();
        assert_eq!(session.unlock_file(&real).unwrap(), Undone::NotLocked);
        assert_eq!(tree.record(), Record::default());
        assert!(tree.at("opt/.px-orig.tool").is_dir());
    }

    type Setup = fn(&Tree, &Path) -> &'static str;

    /// Crash states after individual filesystem steps of lock, renewal, or unlock:
    /// `(label, resolved_status, setup_returning_expected_program)`.
    const STOPPED: [(&str, Option<Status>, Setup); 13] = [
        // File mode bits are ignored (some filesystems report 0755 for every file).
        ("stub half written", Some(Status::Unlocked), |_, real| {
            fs::write(draft(real), "").unwrap();
            fs::set_permissions(draft(real), Permissions::from_mode(0o755)).unwrap();
            "v1"
        }),
        ("stub written", Some(Status::Unlocked), |tree, real| {
            stub_at(tree, &draft(real), real);
            "v1"
        }),
        (
            "stub renamed for the exchange",
            Some(Status::Unlocked),
            |tree, real| {
                stub_at(tree, &temp(real), real);
                "v1"
            },
        ),
        ("program linked", Some(Status::Unlocked), |tree, real| {
            stub_at(tree, &temp(real), real);
            fs::hard_link(real, orig(real)).unwrap();
            "v1"
        }),
        ("exchanged", Some(Status::Locked), |tree, real| {
            fs::hard_link(real, orig(real)).unwrap();
            fs::rename(real, temp(real)).unwrap();
            stub_at(tree, real, real);
            "v1"
        }),
        (
            "exchanged while v3 came",
            Some(Status::Locked),
            |tree, real| {
                fs::hard_link(real, orig(real)).unwrap();
                upgrade(real);
                fs::rename(real, temp(real)).unwrap();
                stub_at(tree, real, real);
                "v3"
            },
        ),
        (
            "exchanged without hard links",
            Some(Status::Damaged),
            |tree, real| {
                fs::rename(real, temp(real)).unwrap();
                stub_at(tree, real, real);
                "v1"
            },
        ),
        (
            "moved aside without hard links nor exchange",
            None,
            |tree, real| {
                stub_at(tree, &temp(real), real);
                fs::rename(real, orig(real)).unwrap();
                "v1"
            },
        ),
        ("renewal half written", Some(Status::Outdated), |_, real| {
            fs::rename(real, orig(real)).unwrap();
            fs::write(real, "").unwrap();
            old_stub(real);
            fs::write(draft(real), "#!/bin/sh\n# px-l").unwrap();
            "v1"
        }),
        (
            "renewal renamed for the exchange",
            Some(Status::Outdated),
            |tree, real| {
                fs::rename(real, orig(real)).unwrap();
                fs::write(real, "").unwrap();
                old_stub(real);
                stub_at(tree, &temp(real), real);
                "v1"
            },
        ),
        ("renewal exchanged", Some(Status::Locked), |tree, real| {
            fs::rename(real, orig(real)).unwrap();
            fs::write(
                temp(real),
                stub::text(Path::new("/old/px"), real, &orig(real)),
            )
            .unwrap();
            stub_at(tree, real, real);
            "v1"
        }),
        ("unlock exchanged", Some(Status::Unlocked), |tree, real| {
            stub_at(tree, &orig(real), real);
            "v1"
        }),
        ("old version removed", Some(Status::Unlocked), |_, _| "v1"),
    ];

    /// Overwrite `real` with a stub pointing to a nonexistent `/old/px`.
    fn old_stub(real: &Path) {
        fs::write(real, stub::text(Path::new("/old/px"), real, &orig(real))).unwrap();
        fs::set_permissions(real, Permissions::from_mode(0o755)).unwrap();
    }

    fn temp(real: &Path) -> PathBuf {
        let name = real.file_name().unwrap().to_str().unwrap();
        real.with_file_name(format!(".px-stub.{name}.4000000"))
    }

    fn draft(real: &Path) -> PathBuf {
        let name = real.file_name().unwrap().to_str().unwrap();
        real.with_file_name(format!(".px-new.{name}.4000000"))
    }

    fn stub_at(tree: &Tree, at: &Path, real: &Path) {
        fs::write(at, tree.stub(real)).unwrap();
        fs::set_permissions(at, Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn the_next_run_takes_up_whatever_a_run_that_stopped_left() {
        for (name, status, setup) in STOPPED {
            for unlock in [false, true] {
                let tree = Tree::new();
                let real = tree.program("opt/tool", "v1", 0o750);
                let program = setup(&tree, &real);
                assert_eq!(tree.status(&real).ok(), status, "{name}");
                let mut session = tree.session();
                if unlock {
                    session.unlock_file(&real).unwrap();
                    assert_eq!(tree.names("opt"), ["tool"], "{name}");
                    assert_eq!(read(&real), program, "{name}");
                } else {
                    tree.lock(&mut session, &real).unwrap();
                    assert_eq!(tree.names("opt"), [".px-orig.tool", "tool"], "{name}");
                    assert_eq!(fs::read(&real).unwrap(), tree.stub(&real), "{name}");
                    assert_eq!(read(&orig(&real)), program, "{name}");
                    assert_eq!(tree.status(&real), Ok(Status::Locked), "{name}");
                }
            }
        }
    }

    /// An empty `0755` `.px-new.*` draft file beside a valid lock must never be
    /// mistaken for the original binary.
    #[test]
    fn an_unfinished_stub_is_never_taken_for_the_program() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "v1", 0o755);
        let mut session = tree.session();
        tree.lock(&mut session, &real).unwrap();
        for unlock in [false, true] {
            fs::write(draft(&real), "").unwrap();
            fs::set_permissions(draft(&real), Permissions::from_mode(0o755)).unwrap();
            match unlock {
                false => assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Already),
                true => assert_eq!(session.unlock_file(&real).unwrap(), Undone::Unlocked),
            }
            let program = if unlock { real.clone() } else { orig(&real) };
            assert_eq!(read(&program), "v1", "unlock: {unlock}");
            assert!(!draft(&real).exists());
        }
    }

    /// Atomically replace `real` with a symlink to a new v3 binary.
    fn relink(real: &Path) {
        let new = real.with_extension("v3");
        fs::write(&new, "v3").unwrap();
        fs::set_permissions(&new, Permissions::from_mode(0o755)).unwrap();
        let link = real.with_extension("link");
        symlink(new.file_name().unwrap(), &link).unwrap();
        fs::rename(link, real).unwrap();
    }

    /// If an atomic swap pulls out a non-regular file (such as a symlink
    /// installed concurrently), px swaps it back and removes the stale backup.
    #[test]
    fn a_symlink_installed_meanwhile_is_left_in_its_place() {
        // Only replace `other` on the initial swap, not when `give_back` swaps the symlink back.
        let relinked: fn(&Path, &Path) -> io::Result<bool> = |one, other| {
            if !fs::symlink_metadata(one).unwrap().is_symlink() {
                relink(other);
            }
            exchange(one, other)
        };
        for step in ["lock", "renewal", "unlock"] {
            let tree = Tree::new();
            let real = tree.program("opt/tool", "v1", 0o755);
            let mut session = tree.session();
            if step != "lock" {
                tree.lock(&mut session, &real).unwrap();
            }
            if step == "renewal" {
                old_stub(&real);
            }
            session.swap = relinked;
            match step {
                "unlock" => assert_eq!(session.unlock_file(&real).unwrap(), Undone::Outdated),
                _ => {
                    let error = tree.lock(&mut session, &real).unwrap_err().to_string();
                    assert!(error.contains("has changed"), "{step}: {error}");
                }
            }
            assert!(fs::symlink_metadata(&real).unwrap().is_symlink(), "{step}");
            assert_eq!(read(&real), "v3", "{step}");
            assert_eq!(tree.names("opt"), ["tool", "tool.v3"], "{step}");
            assert_eq!(tree.record(), Record::default(), "{step}");
            // `unlock_file` returns `Undone::Outdated` directly; `lock_file` queues it in `given_back`.
            let said = given_back(&mut session);
            let expected = if step == "unlock" {
                vec![]
            } else {
                vec![real.clone()]
            };
            assert_eq!(said, expected, "{step}");
        }

        // Without hard links no `.px-orig` existed yet, so nothing is queued in `given_back`.
        let tree = Tree::new();
        let real = tree.program("opt/tool", "v1", 0o755);
        let mut session = tree.session();
        session.link = |_, _| Err(io::Error::from_raw_os_error(libc::EPERM));
        session.swap = relinked;
        let error = tree.lock(&mut session, &real).unwrap_err().to_string();
        assert!(error.contains("has changed"), "{error}");
        assert_eq!(tree.names("opt"), ["tool", "tool.v3"]);
        assert!(given_back(&mut session).is_empty());

        // Recovery when a previous run crashed right after swapping a symlink into `.px-stub.*`.
        let tree = Tree::new();
        let real = tree.program("opt/tool", "v1", 0o755);
        let mut session = tree.session();
        tree.lock(&mut session, &real).unwrap();
        relink(&real);
        fs::rename(&real, temp(&real)).unwrap();
        stub_at(&tree, &real, &real);
        assert_eq!(session.unlock_file(&real).unwrap(), Undone::Gone);
        assert!(fs::symlink_metadata(&real).unwrap().is_symlink());
        assert_eq!(tree.names("opt"), ["tool", "tool.v3"]);
        assert_eq!(given_back(&mut session), std::slice::from_ref(&real));

        // Recovery when a previous run crashed after swapping the symlink back, before removing `.px-stub.*`.
        let tree = Tree::new();
        let real = tree.program("opt/tool", "v1", 0o755);
        let mut session = tree.session();
        tree.lock(&mut session, &real).unwrap();
        stub_at(&tree, &temp(&real), &real);
        relink(&real);
        let error = tree.lock(&mut session, &real).unwrap_err().to_string();
        assert!(error.contains("not a regular file any more"), "{error}");
        assert_eq!(tree.names("opt"), [".px-orig.tool", "tool", "tool.v3"]);
        assert_eq!(session.unlock_file(&real).unwrap(), Undone::Outdated);
        assert_eq!(tree.names("opt"), ["tool", "tool.v3"]);
    }

    fn given_back(session: &mut Session) -> Vec<PathBuf> {
        let said = session.given_back().into_iter();
        said.map(|(path, undone)| {
            assert_eq!(undone.unwrap(), Undone::Outdated);
            path
        })
        .collect()
    }

    /// When a locked path becomes a symlink, `unlock_file` and `tidy` clean up
    /// the old backup while `lock_file` on the symlink path reports [`Changed`].
    #[test]
    fn a_locked_path_that_became_a_symlink_is_a_new_version() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "v1", 0o755);
        let mut session = tree.session();
        tree.lock(&mut session, &real).unwrap();
        relink(&real);
        let error = tree.lock(&mut session, &real).unwrap_err().to_string();
        assert!(error.contains("not a regular file any more"), "{error}");
        assert_eq!(session.unlock_file(&real).unwrap(), Undone::Outdated);
        assert_eq!(tree.names("opt"), ["tool", "tool.v3"]);
        assert_eq!(tree.record(), Record::default());

        let tree = Tree::new();
        let old = tree.program("v1/tool", "v1", 0o755);
        let new = tree.program("v2/tool", "v2", 0o755);
        let mut session = tree.session();
        tree.lock(&mut session, &old).unwrap();
        relink(&old);
        tree.lock(&mut session, &new).unwrap();
        let tidied = session.tidy("tool", &new);
        let tidied: Vec<_> = tidied
            .into_iter()
            .map(|(path, undone)| (path, undone.unwrap()))
            .collect();
        assert_eq!(tidied, [(old.clone(), Undone::Outdated)]);
        assert_eq!(tree.names("v1"), ["tool", "tool.v3"]);
        assert_eq!(
            tree.record().files_of("tool").collect::<Vec<_>>(),
            [new.as_path()]
        );
    }

    /// Without hard links, if a run crashed after swapping the binary into
    /// `.px-stub.*` and the stub at `real` was later removed, `reclaim`
    /// recovers the binary.
    #[test]
    fn a_program_left_under_the_exchange_name_is_put_back() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "v1", 0o750);
        let program = ino(&real);
        let mut session = tree.session();
        let mut record = Record::default();
        record.files.insert(real.clone(), "tool".into());
        fs::rename(&real, temp(&real)).unwrap();
        let error = tree.lock(&mut session, &real).unwrap_err().to_string();
        assert!(error.contains("does not exist any more"), "{error}");
        assert_eq!(session.unlock_file(&real).unwrap(), Undone::Restored);
        assert_eq!(
            (ino(&real), tree.names("opt")),
            (program, vec!["tool".into()])
        );
    }

    #[test]
    fn a_version_installed_meanwhile_is_kept() {
        let with_exchange = |one: &Path, other: &Path| {
            upgrade(other);
            exchange(one, other)
        };
        for exchange in [true, false] {
            // Lock: v3 arrives between the link and the step at the locked path.
            let tree = Tree::new();
            let real = tree.program("opt/tool", "v1", 0o755);
            let mut session = tree.session();
            if exchange {
                session.swap = with_exchange;
                assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Relocked);
                assert_eq!(fs::read(&real).unwrap(), tree.stub(&real));
                assert_eq!(read(&orig(&real)), "v3");
            } else {
                session.swap = |_, other| {
                    upgrade(other);
                    Ok(false)
                };
                let error = tree.lock(&mut session, &real).unwrap_err().to_string();
                assert!(error.contains("has changed"), "{error}");
                assert_eq!(read(&real), "v3");
            }
            assert_eq!(tree.names("opt").len(), 2, "{exchange}");

            // Renewal: v3 arrives before the new stub takes the place.
            let tree = Tree::new();
            let real = tree.program("opt/tool", "v1", 0o755);
            let mut session = tree.session();
            tree.lock(&mut session, &real).unwrap();
            old_stub(&real);
            session.swap = if exchange {
                with_exchange
            } else {
                |_, other| {
                    upgrade(other);
                    Ok(false)
                }
            };
            let done = tree.lock(&mut session, &real);
            if exchange {
                assert_eq!(done.unwrap(), Done::Relocked);
                assert_eq!(fs::read(&real).unwrap(), tree.stub(&real));
                assert_eq!(read(&orig(&real)), "v3");
            } else {
                assert!(done.unwrap_err().to_string().contains("has changed"));
                assert_eq!(read(&real), "v3");
            }
            assert_eq!(tree.names("opt"), [".px-orig.tool", "tool"]);

            // Unlock: v3 arrives in place of the stub, and stays.
            let tree = Tree::new();
            let real = tree.program("opt/tool", "v1", 0o755);
            let mut session = tree.session();
            tree.lock(&mut session, &real).unwrap();
            session.swap = if exchange {
                with_exchange
            } else {
                |_, other| {
                    upgrade(other);
                    Ok(false)
                }
            };
            let undone = session.unlock_file(&real);
            if exchange {
                assert_eq!(undone.unwrap(), Undone::Outdated);
                assert_eq!(tree.names("opt"), ["tool"]);
            } else {
                assert!(undone.unwrap_err().to_string().contains("has changed"));
            }
            assert_eq!(read(&real), "v3");
            // Whatever is left, the next run keeps v3.
            session.swap = super::exchange;
            session.unlock_file(&real).unwrap();
            assert_eq!(
                (tree.names("opt"), read(&real)),
                (vec!["tool".into()], "v3".into())
            );
        }
    }

    /// If an installer that unlinks before it writes has removed `real` when
    /// `hard_link` runs, `ENOENT` follows, which `lock_file` reports as [`Changed`].
    #[test]
    fn a_program_replaced_before_its_link_is_a_change() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "v1", 0o755);
        let mut session = tree.session();
        session.link = |from, _| {
            upgrade(from);
            Err(io::Error::from_raw_os_error(libc::ENOENT))
        };
        let error = tree.lock(&mut session, &real).unwrap_err();
        assert!(error.is::<Changed>(), "{error:#}");
        assert_eq!(
            error.to_string(),
            format!(
                "{} has changed while px was at work; try again",
                real.display()
            )
        );
        assert_eq!(
            (tree.names("opt"), read(&real)),
            (vec!["tool".into()], "v3".into())
        );
        // Pre-mutation record entry remains so retry or `px unlock` can find the path.
        assert_eq!(
            tree.record().files_of("tool").collect::<Vec<_>>(),
            [real.as_path()]
        );
        session.link = |from, to| fs::hard_link(from, to);
        assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Locked);
        assert_eq!(read(&orig(&real)), "v3");
    }

    #[test]
    fn without_hard_links_or_exchange_the_program_still_moves_aside() {
        let no_links: fn(&Path, &Path) -> io::Result<()> =
            |_, _| Err(io::Error::from_raw_os_error(libc::EPERM));
        let no_exchange: fn(&Path, &Path) -> io::Result<bool> = |_, _| Ok(false);
        for (links, exchanges) in [(false, true), (true, false), (false, false)] {
            let tree = Tree::new();
            let real = tree.program("opt/tool", "v1", 0o755);
            let program = ino(&real);
            let mut session = tree.session();
            if !links {
                session.link = no_links;
            }
            if !exchanges {
                session.swap = no_exchange;
            }
            let case = format!("links: {links}, exchanges: {exchanges}");
            assert_eq!(
                tree.lock(&mut session, &real).unwrap(),
                Done::Locked,
                "{case}"
            );
            assert_eq!(ino(&orig(&real)), program, "{case}");
            assert_eq!(fs::read(&real).unwrap(), tree.stub(&real), "{case}");
            assert_eq!(tree.names("opt"), [".px-orig.tool", "tool"], "{case}");
            old_stub(&real);
            assert_eq!(
                tree.lock(&mut session, &real).unwrap(),
                Done::Renewed,
                "{case}"
            );
            assert_eq!(
                session.unlock_file(&real).unwrap(),
                Undone::Unlocked,
                "{case}"
            );
            assert_eq!(
                (ino(&real), tree.names("opt")),
                (program, vec!["tool".into()])
            );
        }

        // Unexpected link errors (like `EXDEV`) abort without modifying files.
        let tree = Tree::new();
        let real = tree.program("opt/tool", "v1", 0o755);
        let mut session = tree.session();
        session.link = |_, _| Err(io::Error::from_raw_os_error(libc::EXDEV));
        let error = format!("{:#}", tree.lock(&mut session, &real).unwrap_err());
        assert!(error.contains("cannot link"), "{error}");
        assert_eq!(
            (tree.names("opt"), read(&real)),
            (vec!["tool".into()], "v1".into())
        );
    }

    #[test]
    fn unlock_puts_the_program_back_wherever_the_stub_went() {
        for marked in [false, true] {
            let tree = Tree::new();
            let real = tree.program("opt/tool", "v1", 0o755);
            let program = ino(&real);
            let mut session = tree.session();
            tree.lock(&mut session, &real).unwrap();
            let gone = |real: &Path| {
                fs::remove_file(real).unwrap();
                if marked {
                    stub_at(&tree, &temp(real), real);
                }
            };
            gone(&real);
            // With a `.px-stub.*` marker, `lock_file` finishes the interrupted lock; without one, it errors.
            match marked {
                true => assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Finished),
                false => {
                    let error = tree.lock(&mut session, &real).unwrap_err().to_string();
                    assert!(error.contains("does not exist any more"), "{error}");
                }
            }
            if marked {
                gone(&real);
            }
            assert_eq!(session.unlock_file(&real).unwrap(), Undone::Restored);
            assert_eq!(
                (ino(&real), tree.names("opt")),
                (program, vec!["tool".into()])
            );
            assert_eq!(session.unlock_file(&real).unwrap(), Undone::NotLocked);
        }
    }

    #[test]
    fn only_what_px_kept_of_a_vanished_file_of_the_same_target_is_removed() {
        let tree = Tree::new();
        let old = tree.program("v1/tool", "v1", 0o755);
        let stopped = tree.program("v2/tool", "v2", 0o755);
        let new = tree.program("v3/tool", "v3", 0o755);
        let other = tree.program("other/other", "other", 0o755);
        tree.program("v1/keep", "", 0o644);
        tree.program("v1/.px-orig.keep", "", 0o644);
        let mut session = tree.session();
        for path in [&old, &stopped] {
            tree.lock(&mut session, path).unwrap();
        }
        let seen_other = seen(&other);
        session
            .lock_file(&other, seen_other, &tree.px, "other")
            .unwrap();
        // Simulate deleted old version directories plus an interrupted fallback lock on v2.
        for path in [&old, &other, &stopped] {
            fs::remove_file(path).unwrap();
        }
        stub_at(&tree, &temp(&stopped), &stopped);

        // `resume` restores only the interrupted lock before resolution.
        let resumed = session.resume("tool");
        let resumed: Vec<_> = resumed
            .into_iter()
            .map(|(path, undone)| (path, undone.unwrap()))
            .collect();
        assert_eq!(resumed, [(stopped.clone(), Undone::Restored)]);
        assert_eq!(tree.names("v1"), [".px-orig.keep", ".px-orig.tool", "keep"]);
        fs::rename(&stopped, orig(&stopped)).unwrap();
        stub_at(&tree, &temp(&stopped), &stopped);
        session.note(&stopped, "tool").unwrap();

        tree.lock(&mut session, &new).unwrap();
        let tidied = session.tidy("tool", &new);
        let mut tidied: Vec<_> = tidied
            .into_iter()
            .map(|(path, undone)| (path, undone.unwrap()))
            .collect();
        tidied.sort_by(|one, other| one.0.cmp(&other.0));
        assert_eq!(
            tidied,
            [
                (old.clone(), Undone::Vanished),
                (stopped.clone(), Undone::Restored)
            ]
        );
        assert_eq!(tree.names("v1"), [".px-orig.keep", "keep"]);
        assert_eq!(tree.names("v2"), ["tool"]);
        assert_eq!(tree.names("v3"), [".px-orig.tool", "tool"]);
        assert_eq!(tree.names("other"), [".px-orig.other"]);
        let record = tree.record();
        assert_eq!(record.files_of("tool").collect::<Vec<_>>(), [new.as_path()]);
        assert_eq!(
            record.files_of("other").collect::<Vec<_>>(),
            [other.as_path()]
        );
    }

    #[test]
    fn a_malformed_record_is_written_anew() {
        let tree = Tree::new();
        let real = tree.program("opt/tool", "program", 0o755);
        fs::create_dir_all(tree.at("data/locks")).unwrap();
        fs::write(
            tree.at("data/locks/locks.json"),
            "{\"version\": 1, \"files\": [",
        )
        .unwrap();
        let mut session = tree.session();
        tree.lock(&mut session, &real).unwrap();
        let record = tree.record();
        assert_eq!(
            record.files_of("tool").collect::<Vec<_>>(),
            [real.as_path()]
        );
    }

    /// Lock `Cellar/mytool/1.0.0/bin/mytool`, install 1.1.0 beside it and lock
    /// that, the way Homebrew upgrades; returns `(old, new)`.
    fn upgraded(tree: &Tree, session: &mut Session) -> (PathBuf, PathBuf) {
        let old = tree.program("Cellar/mytool/1.0.0/bin/mytool", "v1", 0o755);
        tree.lock(session, &old).unwrap();
        let new = tree.program("Cellar/mytool/1.1.0/bin/mytool", "v2", 0o755);
        assert_eq!(tree.lock(session, &new).unwrap(), Done::Locked);
        (old, new)
    }

    type Delete = fn(&Path);

    /// Ways the directory of an old version can be gone, applied under `Cellar/mytool`.
    const DELETED: [(&str, Delete); 6] = [
        ("version removed", |cellar| {
            fs::remove_dir_all(cellar.join("1.0.0")).unwrap();
        }),
        ("its bin removed", |cellar| {
            fs::remove_dir_all(cellar.join("1.0.0/bin")).unwrap();
        }),
        ("a file in its place", |cellar| {
            fs::remove_dir_all(cellar.join("1.0.0")).unwrap();
            fs::write(cellar.join("1.0.0"), "").unwrap();
        }),
        ("a dangling symlink in its place", |cellar| {
            fs::remove_dir_all(cellar.join("1.0.0")).unwrap();
            symlink("nowhere", cellar.join("1.0.0")).unwrap();
        }),
        ("a symlink to an empty directory in its place", |cellar| {
            fs::remove_dir_all(cellar.join("1.0.0")).unwrap();
            fs::create_dir(cellar.join("empty")).unwrap();
            symlink("empty", cellar.join("1.0.0")).unwrap();
        }),
        ("removed with what an interrupted run left", |cellar| {
            let bin = cellar.join("1.0.0/bin");
            fs::write(bin.join(".px-stub.mytool.4000000"), "v1").unwrap();
            fs::write(bin.join(".px-new.mytool.4000000"), "").unwrap();
            fs::remove_dir_all(cellar.join("1.0.0")).unwrap();
        }),
    ];

    #[test]
    fn a_recorded_path_whose_directory_is_gone_is_forgotten_quietly() {
        for (name, delete) in DELETED {
            for unlock in [false, true] {
                let tree = Tree::new();
                let mut session = tree.session();
                let (old, new) = upgraded(&tree, &mut session);
                delete(&tree.at("Cellar/mytool"));
                let done = match unlock {
                    false => session.tidy("tool", &new),
                    true => vec![(old.clone(), session.unlock_file(&old))],
                };
                let done: Vec<_> = done
                    .into_iter()
                    .map(|(path, done)| (path, done.unwrap()))
                    .collect();
                assert_eq!(done, [(old.clone(), Undone::Gone)], "{name}");
                let files = tree.record();
                assert_eq!(
                    files.files_of("tool").collect::<Vec<_>>(),
                    [new.as_path()],
                    "{name}"
                );
                assert!(given_back(&mut session).is_empty(), "{name}");
                // The next run has nothing left to do.
                drop(session);
                assert!(tree.session().tidy("tool", &new).is_empty(), "{name}");
                assert!(!tree.at("Cellar/mytool/1.0.0/bin").is_dir(), "{name}");
                assert_eq!(fs::read(&new).unwrap(), tree.stub(&new), "{name}");
            }
        }
    }

    #[test]
    fn resume_passes_over_a_recorded_path_whose_directory_is_gone() {
        for (name, delete) in DELETED {
            let tree = Tree::new();
            let mut session = tree.session();
            let (old, new) = upgraded(&tree, &mut session);
            delete(&tree.at("Cellar/mytool"));
            assert!(session.resume("tool").is_empty(), "{name}");
            let mut files: Vec<_> = tree.record().files.into_keys().collect();
            files.sort();
            assert_eq!(files, [old.clone(), new.clone()], "{name}");
        }
    }

    #[test]
    fn a_directory_that_is_there_but_cannot_be_looked_into_is_still_an_error() {
        // SAFETY: `geteuid` cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        for loops in [false, true] {
            let tree = Tree::new();
            let mut session = tree.session();
            let (old, new) = upgraded(&tree, &mut session);
            let version = tree.at("Cellar/mytool/1.0.0");
            if loops {
                fs::remove_dir_all(&version).unwrap();
                symlink("1.0.0", &version).unwrap();
            } else if root {
                eprintln!("SKIPPED for an unreadable directory: permissions do not apply to root");
                continue;
            } else {
                fs::set_permissions(&version, Permissions::from_mode(0o000)).unwrap();
            }
            let tidied = session.tidy("tool", &new);
            let unlocked = session.unlock_file(&old);
            if !loops {
                fs::set_permissions(&version, Permissions::from_mode(0o755)).unwrap();
            }
            let [(path, error)] = &tidied[..] else {
                panic!("{tidied:?}");
            };
            assert_eq!(path, &old);
            let error = format!("{:#}", error.as_ref().unwrap_err());
            let unlocked = format!("{:#}", unlocked.unwrap_err());
            for error in [error, unlocked] {
                assert!(
                    error.starts_with(&format!("cannot look at {}", old.display())),
                    "{error}"
                );
            }
            assert_eq!(tree.record().files.len(), 2, "loops: {loops}");
        }
    }

    #[test]
    fn a_file_to_lock_whose_directory_is_gone_is_an_error() {
        let tree = Tree::new();
        let mut session = tree.session();
        let real = tree.at("Cellar/mytool/1.0.0/bin/mytool");
        assert!(session.lock_file(&real, (0, 0), &tree.px, "tool").is_err());
        assert!(!tree.at("Cellar").exists());
        assert_eq!(tree.record(), Record::default());
    }

    /// Link the store's file over `real` the way a package manager installs it.
    fn reinstall(store: &Path, real: &Path) {
        let staged = real.with_extension("staged");
        fs::hard_link(store, &staged).unwrap();
        fs::rename(&staged, real).unwrap();
    }

    #[test]
    fn a_reinstall_of_the_same_store_file_is_locked_again() {
        let tree = Tree::new();
        let store = tree.program("store/mytool", "v1", 0o755);
        fs::create_dir_all(tree.at("pkg/bin")).unwrap();
        let real = tree.at("pkg/bin/mytool.exe");
        fs::hard_link(&store, &real).unwrap();
        let mut session = tree.session();
        assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Locked);
        // Store, `.px-orig` and `real` are one file now, and nothing stopped halfway.
        reinstall(&store, &real);
        assert_eq!(fs::metadata(&real).unwrap().nlink(), 3);
        assert_eq!(tree.status(&real), Ok(Status::Unlocked));
        assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Locked);
        assert_eq!(fs::read(&real).unwrap(), tree.stub(&real));
        assert_eq!(ino(&orig(&real)), ino(&store));
        assert_eq!(tree.names("pkg/bin"), [".px-orig.mytool.exe", "mytool.exe"]);

        reinstall(&store, &real);
        assert_eq!(session.unlock_file(&real).unwrap(), Undone::Unlinked);
        assert_eq!((ino(&real), read(&store)), (ino(&store), "v1".into()));
        assert_eq!(tree.names("pkg/bin"), ["mytool.exe"]);
        assert_eq!(fs::metadata(&store).unwrap().nlink(), 2);
        assert_eq!(tree.record(), Record::default());
    }

    #[test]
    fn a_lock_of_a_store_file_that_stopped_after_linking_is_finished() {
        for unlock in [false, true] {
            let tree = Tree::new();
            let store = tree.program("store/mytool", "v1", 0o750);
            fs::create_dir_all(tree.at("pkg/bin")).unwrap();
            let real = tree.at("pkg/bin/mytool.exe");
            fs::hard_link(&store, &real).unwrap();
            stub_at(&tree, &temp(&real), &real);
            fs::hard_link(&real, orig(&real)).unwrap();
            assert_eq!(tree.status(&real), Ok(Status::Unlocked));
            let mut session = tree.session();
            if unlock {
                assert_eq!(session.unlock_file(&real).unwrap(), Undone::Unlinked);
                assert_eq!(tree.names("pkg/bin"), ["mytool.exe"]);
                assert_eq!(ino(&real), ino(&store));
            } else {
                assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Locked);
                assert_eq!(tree.names("pkg/bin"), [".px-orig.mytool.exe", "mytool.exe"]);
                assert_eq!(fs::read(&real).unwrap(), tree.stub(&real));
                assert_eq!(ino(&orig(&real)), ino(&store));
            }
            assert_eq!((read(&store), mode(&store)), ("v1".into(), 0o750));
            assert_eq!(fs::metadata(&store).unwrap().nlink(), 2);
        }
    }

    #[test]
    fn a_busy_path_comes_with_advice() {
        let error = |code| failed(io::Error::from_raw_os_error(code), "cannot remove x".into());
        assert_eq!(
            error(libc::EBUSY).to_string(),
            "cannot remove x; run px outside its sandbox for this"
        );
        assert_eq!(error(libc::EACCES).to_string(), "cannot remove x");
    }

    #[test]
    fn an_external_store_hard_link_is_kept_untouched_across_lock_upgrade_and_unlock() {
        let tree = Tree::new();
        let store_v1 = tree.program("vendor/mytool-linux-x64/mytool", "v1", 0o755);
        fs::create_dir_all(tree.at("pkg/bin")).unwrap();
        let real = tree.at("pkg/bin/mytool.exe");
        fs::hard_link(&store_v1, &real).unwrap();
        let v1_ino = ino(&store_v1);
        let mut session = tree.session();

        assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Locked);
        assert_eq!(fs::read(&real).unwrap(), tree.stub(&real));
        assert_eq!((ino(&store_v1), read(&store_v1)), (v1_ino, "v1".into()));
        assert_eq!(
            (ino(&orig(&real)), read(&orig(&real))),
            (v1_ino, "v1".into())
        );
        assert_eq!(fs::metadata(&store_v1).unwrap().nlink(), 2);

        // Upgrade by replacing `real` with a hard link from a new store entry.
        let store_v2 = tree.program("vendor/mytool-linux-x64-v2/mytool", "v2", 0o755);
        let v2_ino = ino(&store_v2);
        let staged = tree.at("pkg/bin/mytool.exe.new");
        fs::hard_link(&store_v2, &staged).unwrap();
        fs::rename(&staged, &real).unwrap();
        assert_eq!(tree.lock(&mut session, &real).unwrap(), Done::Relocked);
        assert_eq!((ino(&store_v1), read(&store_v1)), (v1_ino, "v1".into()));
        assert_eq!(fs::metadata(&store_v1).unwrap().nlink(), 1);
        assert_eq!((ino(&store_v2), read(&store_v2)), (v2_ino, "v2".into()));
        assert_eq!(
            (ino(&orig(&real)), read(&orig(&real))),
            (v2_ino, "v2".into())
        );
        assert_eq!(fs::metadata(&store_v2).unwrap().nlink(), 2);

        assert_eq!(session.unlock_file(&real).unwrap(), Undone::Unlocked);
        assert_eq!((ino(&real), read(&real)), (v2_ino, "v2".into()));
        assert_eq!((ino(&store_v2), read(&store_v2)), (v2_ino, "v2".into()));
        assert_eq!(fs::metadata(&store_v2).unwrap().nlink(), 2);
        assert_eq!(tree.names("pkg/bin"), ["mytool.exe"]);

        // Interrupted lock after `hard_link(real, orig)` (`nlink == 3`) unlinks cleanly.
        fs::hard_link(&real, orig(&real)).unwrap();
        assert_eq!(fs::metadata(&real).unwrap().nlink(), 3);
        assert_eq!(session.unlock_file(&real).unwrap(), Undone::Unlinked);
        assert_eq!((ino(&real), read(&real)), (v2_ino, "v2".into()));
        assert_eq!(fs::metadata(&store_v2).unwrap().nlink(), 2);
        assert_eq!(tree.names("pkg/bin"), ["mytool.exe"]);
    }
}
