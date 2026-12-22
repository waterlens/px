//! Keeps px's own modification time at or after the newest time of the
//! programs it stands for. A host tool that caches facts about a command
//! (its version, what it can do) under the command's `realpath` and file
//! times ends at px when the command is `<shadow>/<target> -> px` or another
//! link to px; px's mtime has to move when the program behind it changes.
//! A program's time is `max(mtime, ctime)`: a package manager may install a
//! file whose mtime is older than px's (a build time kept by the archive, a
//! downgrade), but its ctime is the time of the install.
//!
//! Best effort throughout: nothing here fails a command or prints anything
//! outside `PX_VERBOSE`.

use std::ffi::CString;
use std::fmt;
use std::fs::{self, File, Metadata, TryLockError};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::util;

const NANOS_PER_SEC: u32 = 1_000_000_000;

/// How long [`advance`] waits for another px that is moving the same mtime.
const LOCK_WAIT: Duration = Duration::from_secs(1);

/// A file time to the nanosecond, ordered by time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stamp {
    pub secs: i64,
    /// Below 1_000_000_000.
    pub nanos: u32,
}

impl Stamp {
    /// `None` for a negative `secs`, or `nanos` outside `0..1_000_000_000`.
    pub fn new(secs: i64, nanos: i64) -> Option<Self> {
        let nanos = u32::try_from(nanos)
            .ok()
            .filter(|&nanos| nanos < NANOS_PER_SEC)?;
        (secs >= 0).then_some(Self { secs, nanos })
    }

    /// The modification time in `meta`, when valid.
    pub fn modified(meta: &Metadata) -> Option<Self> {
        Self::new(meta.mtime(), meta.mtime_nsec())
    }

    /// `max(mtime, ctime)` of `meta`, leaving out whichever is invalid.
    pub fn of(meta: &Metadata) -> Option<Self> {
        // `None` sorts below every time.
        Self::modified(meta).max(Self::new(meta.ctime(), meta.ctime_nsec()))
    }

    /// The next whole second; `None` when `self` is one already.
    fn rounded_up(self) -> Option<Self> {
        match self.nanos {
            0 => None,
            _ => Some(Self {
                secs: self.secs.checked_add(1)?,
                nanos: 0,
            }),
        }
    }
}

/// [`Stamp::of`] the file `path` leads to; `None` when it cannot be read.
pub fn of_file(path: &Path) -> Option<Stamp> {
    fs::metadata(path).ok().and_then(|meta| Stamp::of(&meta))
}

/// The file of the running px: `current_exe()` with every symlink resolved
/// (on macOS it can be the link px was started through). `None` when that
/// is not a regular file, such as Linux's `/path/px (deleted)` after px was
/// replaced while it runs.
pub fn px_file() -> Option<PathBuf> {
    let px = std::env::current_exe().ok()?.canonicalize().ok()?;
    px.is_file().then_some(px)
}

/// Move the mtime of the running px ([`px_file`]) forward to the newest
/// `max(mtime, ctime)` among `files`. Files that cannot be read are left out;
/// when px is already at or after that time nothing is written at all.
/// Never fails and logs only under `PX_VERBOSE`.
pub fn follow(files: &[PathBuf]) {
    follow_with(files, &px_file);
}

/// [`follow`] with `px` standing for [`px_file`], asked only when one of
/// `files` can be read. In a unit test `px_file` is the test binary itself,
/// so tests give a file of their own.
fn follow_with(files: &[PathBuf], px: &dyn Fn() -> Option<PathBuf>) {
    let newest = files
        .iter()
        .filter_map(|file| Some((of_file(file)?, file)))
        .max_by_key(|&(stamp, _)| stamp);
    let Some((stamp, newest)) = newest else {
        return;
    };
    let Some(px) = px() else {
        util::verbose(format_args!(
            "cannot locate px itself to move its mtime to {} for {}",
            Shown(Some(stamp)),
            newest.display()
        ));
        return;
    };
    // For the log only: `advance` reads it again, under its lock.
    let before = modified(&px).ok().flatten();
    match advance(&px, stamp) {
        Ok(false) => {}
        Ok(true) => util::verbose(format_args!(
            "moved the mtime of {} from {} to {} for {}",
            px.display(),
            Shown(before),
            Shown(modified(&px).ok().flatten()),
            newest.display()
        )),
        Err(error) => util::verbose(format_args!(
            "cannot move the mtime of {} to {} for {}: {error}",
            px.display(),
            Shown(Some(stamp)),
            newest.display()
        )),
    }
}

/// Set the mtime of `file` to `stamp` if it is older, by path with
/// `utimensat` (atime `UTIME_OMIT`), never by opening it for writing.
/// `Ok(false)`, with nothing written, when `file` is already at or after
/// `stamp`. Fails at once, without opening `file`, when the effective user
/// is neither its owner nor root. Another px moving the same mtime is waited
/// for (an `flock` on `file`) for about a second; after that this fails
/// without writing. Also fails when the time written does not stick.
pub fn advance(file: &Path, stamp: Stamp) -> io::Result<bool> {
    advance_with(file, stamp, &set_modified)
}

/// [`advance`] with `set` for the write itself; tests give a coarser one.
fn advance_with(
    file: &Path,
    stamp: Stamp,
    set: &dyn Fn(&Path, Stamp) -> io::Result<()>,
) -> io::Result<bool> {
    let meta = fs::metadata(file)?;
    // An invalid mtime (`None`) is older than any stamp.
    if Stamp::modified(&meta) >= Some(stamp) {
        return Ok(false);
    }
    // Only the owner or root may set a file's times. Anybody who can read a
    // shared px (a root-owned /usr/local/bin/px) can hold its lock, and every
    // other user would wait for it only to be refused.
    // SAFETY: `geteuid` cannot fail.
    let euid = unsafe { libc::geteuid() };
    if euid != 0 && meta.uid() != euid {
        let message = format!("it belongs to uid {}, not to uid {euid}", meta.uid());
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
    }
    // Two px following different targets at once could otherwise both read
    // the old time, and the later write could be the older stamp: the mtime
    // would move back and bring back a cache key that was already used.
    let _held = lock(file)?;
    if modified(file)? >= Some(stamp) {
        return Ok(false);
    }
    set(file, stamp)?;
    let mut now = modified(file)?;
    // A file system with coarser times (CIFS keeps 100 ns, HFS+ 1 s) cuts
    // the stamp down. Left below it, px would be written again on every run,
    // its ctime moving each time; the next whole second is kept as it is, so
    // the next run finds px at or after the stamp and writes nothing.
    if now < Some(stamp)
        && let Some(whole) = stamp.rounded_up()
    {
        set(file, whole)?;
        now = modified(file)?;
    }
    if now < Some(stamp) {
        let message = format!("it reads back as {}", Shown(now));
        return Err(io::Error::other(message));
    }
    Ok(true)
}

/// The mtime of the file `path` leads to; `None` when it is not valid.
fn modified(path: &Path) -> io::Result<Option<Stamp>> {
    fs::metadata(path).map(|meta| Stamp::modified(&meta))
}

/// An exclusive `flock` on `file`, held until the result is dropped. `None`
/// when `file` cannot be opened or locked at all (unreadable; `ENOLCK`, or
/// `EBADF` from NFS, which locks only files open for writing): a write
/// without the lock is better than none. Fails when another px holds the
/// lock for longer than [`LOCK_WAIT`].
fn lock(file: &Path) -> io::Result<Option<File>> {
    // Read-only, as px may be running from `file` (`ETXTBSY`); std opens
    // every file with `O_CLOEXEC`, so no child inherits the lock.
    let Ok(held) = File::open(file) else {
        return Ok(None);
    };
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match held.try_lock() {
            Ok(()) => return Ok(Some(held)),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(TryLockError::WouldBlock) => {
                let message = format!("another px has held it locked for {LOCK_WAIT:?}");
                return Err(io::Error::new(io::ErrorKind::WouldBlock, message));
            }
            Err(TryLockError::Error(error)) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(TryLockError::Error(_)) => return Ok(None),
        }
    }
}

/// `utimensat` by path: px may be running from `file`, which therefore
/// cannot be opened for writing (`ETXTBSY`).
fn set_modified(file: &Path, stamp: Stamp) -> io::Result<()> {
    let path = CString::new(file.as_os_str().as_bytes())?;
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            // Inferred: libc deprecates the name `time_t` on musl. It is `i64`
            // on every target px is built for.
            tv_sec: stamp.secs as _,
            tv_nsec: stamp.nanos as libc::c_long,
        },
    ];
    // SAFETY: `path` is a live, NUL-terminated C string and `times` holds the
    // two timespecs (atime, mtime) that utimensat reads.
    match unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// A time in the log, the way `stat -c %.9Y` shows it.
struct Shown(Option<Stamp>);

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(Stamp { secs, nanos }) => write!(f, "{secs}.{nanos:09}"),
            None => f.write_str("no valid time"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs::{FileTimes, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::tempdir::TempDir;

    /// Longer than a tick of the coarse clock behind Linux's ctime: a write
    /// after this pause would show in the ctime.
    const PAUSE: Duration = Duration::from_millis(50);

    const OLD: Stamp = Stamp {
        secs: 1_000_000_000,
        nanos: 0,
    };
    const NEW: Stamp = Stamp {
        secs: 1_500_000_000,
        nanos: 123_456_789,
    };

    fn stamp(secs: i64, nanos: u32) -> Stamp {
        Stamp { secs, nanos }
    }

    fn system_time(stamp: Stamp) -> SystemTime {
        UNIX_EPOCH + Duration::new(stamp.secs.try_into().unwrap(), stamp.nanos)
    }

    /// With std, apart from the code under test.
    fn set_times(path: &Path, times: FileTimes) {
        let file = File::options().write(true).open(path).unwrap();
        file.set_times(times).unwrap();
    }

    /// A new file at `path` whose mtime is `modified`.
    fn file(path: PathBuf, modified: Stamp) -> PathBuf {
        fs::write(&path, b"").unwrap();
        set_times(&path, FileTimes::new().set_modified(system_time(modified)));
        path
    }

    /// `(secs, nanos)` of the mtime, the atime and the ctime.
    fn times(path: &Path) -> [(i64, i64); 3] {
        let meta = fs::metadata(path).unwrap();
        [
            (meta.mtime(), meta.mtime_nsec()),
            (meta.atime(), meta.atime_nsec()),
            (meta.ctime(), meta.ctime_nsec()),
        ]
    }

    fn pair(stamp: Stamp) -> (i64, i64) {
        (stamp.secs, stamp.nanos.into())
    }

    /// Later than any ctime a test makes.
    fn tomorrow() -> i64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        i64::try_from(now.as_secs()).unwrap() + 86_400
    }

    fn is_root() -> bool {
        // SAFETY: `geteuid` cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    #[test]
    fn a_stamp_is_a_time_since_the_epoch_ordered_to_the_nanosecond() {
        assert_eq!(Stamp::new(0, 0), Some(stamp(0, 0)));
        assert_eq!(Stamp::new(0, 999_999_999), Some(stamp(0, 999_999_999)));
        let last = Stamp::new(i64::MAX, 999_999_999);
        assert_eq!(last, Some(stamp(i64::MAX, 999_999_999)));
        let invalid = [
            (-1, 0),
            (i64::MIN, 0),
            (0, -1),
            (0, 1_000_000_000),
            (0, (1 << 32) + 5),
            (0, i64::MAX),
        ];
        for (secs, nanos) in invalid {
            assert_eq!(Stamp::new(secs, nanos), None, "{secs} {nanos}");
        }

        let mut stamps = [stamp(2, 1), stamp(1, 999_999_999), stamp(2, 0), stamp(0, 5)];
        stamps.sort();
        let sorted = [stamp(0, 5), stamp(1, 999_999_999), stamp(2, 0), stamp(2, 1)];
        assert_eq!(stamps, sorted);

        assert_eq!(stamp(5, 1).rounded_up(), Some(stamp(6, 0)));
        assert_eq!(stamp(5, 999_999_999).rounded_up(), Some(stamp(6, 0)));
        assert_eq!(stamp(5, 0).rounded_up(), None);
        assert_eq!(stamp(i64::MAX, 1).rounded_up(), None);
    }

    #[test]
    fn the_time_of_a_file_is_the_later_of_its_mtime_and_ctime() {
        let dir = TempDir::new().unwrap();
        // Like a program unpacked with its build time: the ctime is later.
        let built = stamp(1_000_000_000, 123_456_789);
        let path = file(dir.path().join("program"), built);
        let meta = fs::metadata(&path).unwrap();
        let changed = Stamp::new(meta.ctime(), meta.ctime_nsec()).unwrap();
        assert!(changed > built);
        assert_eq!(Stamp::modified(&meta), Some(built));
        assert_eq!(Stamp::of(&meta), Some(changed));
        assert_eq!(of_file(&path), Some(changed));

        let future = stamp(tomorrow(), 123_456_789);
        set_times(&path, FileTimes::new().set_modified(system_time(future)));
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(Stamp::modified(&meta), Some(future));
        assert_eq!(Stamp::of(&meta), Some(future));
        assert_eq!(of_file(&path), Some(future));
    }

    #[test]
    fn an_mtime_before_1970_is_left_out() {
        let dir = TempDir::new().unwrap();
        let path = file(dir.path().join("program"), OLD);
        let before_1970 = UNIX_EPOCH - Duration::from_secs(100);
        set_times(&path, FileTimes::new().set_modified(before_1970));
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.mtime(), -100);
        assert_eq!(Stamp::modified(&meta), None);
        let changed = Stamp::new(meta.ctime(), meta.ctime_nsec());
        assert!(changed.is_some());
        assert_eq!(Stamp::of(&meta), changed);
        // As px, it is older than any program.
        assert!(advance(&path, OLD).unwrap());
        assert_eq!(times(&path)[0], pair(OLD));
    }

    #[test]
    fn the_time_of_a_path_is_that_of_the_file_it_leads_to() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        let future = stamp(tomorrow(), 123_456_789);
        let program = file(at("program"), future);
        symlink(&program, at("link")).unwrap();
        let own = fs::symlink_metadata(at("link")).unwrap();
        assert_ne!(Stamp::of(&own), Some(future));
        assert_eq!(of_file(&at("link")), Some(future));
        symlink("missing", at("dangling")).unwrap();
        assert_eq!(of_file(&at("missing")), None);
        assert_eq!(of_file(&at("dangling")), None);
    }

    #[test]
    fn px_is_the_running_binary_with_its_links_resolved() {
        let px = px_file().unwrap();
        assert!(px.is_absolute() && px.is_file(), "{}", px.display());
        let exe = std::env::current_exe().unwrap();
        assert_eq!(px, exe.canonicalize().unwrap());
    }

    #[test]
    fn an_older_mtime_moves_to_exactly_the_stamp_and_the_atime_stays() {
        let dir = TempDir::new().unwrap();
        let px = file(dir.path().join("px"), OLD);
        let accessed = stamp(1_100_000_000, 111);
        set_times(&px, FileTimes::new().set_accessed(system_time(accessed)));
        assert_eq!(times(&px)[..2], [pair(OLD), pair(accessed)]);
        assert!(advance(&px, NEW).unwrap());
        assert_eq!(times(&px)[..2], [pair(NEW), pair(accessed)]);
    }

    #[test]
    fn an_mtime_at_or_after_the_stamp_is_not_written_at_all() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        let files = [
            file(at("equal"), NEW),
            file(at("a_nanosecond_later"), stamp(NEW.secs, NEW.nanos + 1)),
            // Fewer nanoseconds, but a later second.
            file(at("a_second_later"), stamp(NEW.secs + 1, 0)),
        ];
        let before: Vec<_> = files.iter().map(|px| times(px)).collect();
        thread::sleep(PAUSE);
        for (px, before) in files.iter().zip(before) {
            assert!(!advance(px, NEW).unwrap(), "{}", px.display());
            assert_eq!(times(px), before, "{}", px.display());
        }
    }

    #[test]
    fn a_file_of_another_user_is_refused_before_its_lock_or_a_write() {
        // SAFETY: `geteuid` cannot fail.
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            eprintln!("SKIPPED for a file of another user: root may set any file's times");
            return;
        }
        let other = ["/bin/sh", "/usr/bin/env"]
            .into_iter()
            .map(Path::new)
            .find(|path| path.metadata().is_ok_and(|meta| meta.uid() != uid));
        let Some(other) = other else {
            eprintln!("SKIPPED for a file of another user: /bin/sh and /usr/bin/env are ours");
            return;
        };
        let owner = other.metadata().unwrap().uid();
        // Its atime moves whenever somebody runs it.
        let [modified, _, changed] = times(other);
        let attempts = Cell::new(0);
        // Never a real write: a uid with `CAP_FOWNER` would make it.
        let attempt = |_: &Path, _: Stamp| {
            attempts.set(attempts.get() + 1);
            Err(io::Error::other("a write was attempted"))
        };
        thread::sleep(PAUSE);
        // Anybody who can read the file can hold its lock.
        let held = File::open(other).unwrap();
        held.lock().unwrap();
        let started = Instant::now();
        let refused = advance_with(other, stamp(modified.0 + 1, 0), &attempt);
        let waited = started.elapsed();
        drop(held);
        let error = refused.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        let said = format!("it belongs to uid {owner}, not to uid {uid}");
        assert_eq!(error.to_string(), said);
        assert!(waited < LOCK_WAIT, "{waited:?}");
        assert_eq!(attempts.get(), 0);
        let [modified_now, _, changed_now] = times(other);
        assert_eq!((modified_now, changed_now), (modified, changed));
    }

    #[test]
    fn px_follows_the_newest_file_it_can_read() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        let day = tomorrow();
        let mut files = vec![
            file(at("a"), stamp(day, 999_999_999)),
            file(at("b"), stamp(day + 2, 123_456_789)),
            file(at("c"), stamp(day + 1, 0)),
            at("missing"),
            at("dangling"),
            at("loop"),
        ];
        symlink("missing", at("dangling")).unwrap();
        symlink("loop", at("loop")).unwrap();
        fs::create_dir(at("closed")).unwrap();
        files.push(file(at("closed/newest"), stamp(day + 9, 0)));
        fs::set_permissions(at("closed"), Permissions::from_mode(0o000)).unwrap();
        let px = file(at("px"), OLD);
        follow_with(&files, &|| Some(px.clone()));
        let moved = times(&px);
        thread::sleep(PAUSE);
        follow_with(&files, &|| Some(px.clone()));
        let again = times(&px);
        fs::set_permissions(at("closed"), Permissions::from_mode(0o700)).unwrap();
        let expected = match is_root() {
            // Permissions do not keep root out of `closed`.
            true => stamp(day + 9, 0),
            false => stamp(day + 2, 123_456_789),
        };
        assert_eq!(moved[0], pair(expected));
        assert_eq!(again, moved, "written once more");
    }

    #[test]
    fn without_a_file_to_follow_or_a_px_nothing_happens() {
        let dir = TempDir::new().unwrap();
        let asked = Cell::new(0);
        let lost = || {
            asked.set(asked.get() + 1);
            None
        };
        follow_with(&[], &lost);
        follow_with(&[dir.path().join("missing")], &lost);
        assert_eq!(asked.get(), 0, "px was looked for without a file to follow");

        let files = [file(dir.path().join("program"), stamp(tomorrow(), 0))];
        let before = times(&files[0]);
        thread::sleep(PAUSE);
        follow_with(&files, &lost);
        assert_eq!(asked.get(), 1);
        let gone = dir.path().join("px");
        follow_with(&files, &|| Some(gone.clone()));
        assert!(fs::symlink_metadata(&gone).is_err(), "px was made anew");
        assert_eq!(times(&files[0]), before);
    }

    #[test]
    fn a_px_that_holds_the_lock_too_long_leaves_the_file_unwritten() {
        let dir = TempDir::new().unwrap();
        let px = file(dir.path().join("px"), OLD);
        // Another open file description, as another px would have.
        let held = File::open(&px).unwrap();
        held.lock().unwrap();
        let before = times(&px);
        thread::sleep(PAUSE);
        let started = Instant::now();
        let error = advance(&px, NEW).unwrap_err();
        let waited = started.elapsed();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error}");
        assert!(waited >= LOCK_WAIT && waited < 3 * LOCK_WAIT, "{waited:?}");
        assert_eq!(times(&px), before);
        drop(held);
        assert!(advance(&px, NEW).unwrap());
        assert_eq!(times(&px)[0], pair(NEW));
    }

    #[test]
    fn a_lock_released_in_time_is_waited_for() {
        let dir = TempDir::new().unwrap();
        let px = file(dir.path().join("px"), OLD);
        let held = File::open(&px).unwrap();
        held.lock().unwrap();
        let started = Instant::now();
        let release = thread::spawn(move || {
            thread::sleep(LOCK_WAIT / 10);
            drop(held);
        });
        assert!(advance(&px, NEW).unwrap());
        assert!(started.elapsed() >= LOCK_WAIT / 10);
        release.join().unwrap();
        assert_eq!(times(&px)[0], pair(NEW));
    }

    #[test]
    fn a_later_time_written_while_waiting_for_the_lock_is_not_undone() {
        let dir = TempDir::new().unwrap();
        let px = file(dir.path().join("px"), OLD);
        let held = File::open(&px).unwrap();
        held.lock().unwrap();
        let waiting = thread::spawn({
            let px = px.clone();
            move || advance(&px, NEW)
        });
        // By now `advance` has found the old time and waits for the lock,
        // while its holder moves the mtime past `NEW`.
        thread::sleep(LOCK_WAIT / 10);
        let later = stamp(NEW.secs + 1, 0);
        set_times(&px, FileTimes::new().set_modified(system_time(later)));
        let before = times(&px);
        thread::sleep(PAUSE);
        drop(held);
        assert!(!waiting.join().unwrap().unwrap());
        assert_eq!(times(&px), before);
    }

    #[test]
    fn a_time_cut_down_by_the_file_system_goes_up_to_the_next_whole_second() {
        let dir = TempDir::new().unwrap();
        let px = file(dir.path().join("px"), OLD);
        let writes = Cell::new(0);
        // Whole seconds only, like HFS+.
        let seconds = |file: &Path, time: Stamp| {
            writes.set(writes.get() + 1);
            set_modified(file, stamp(time.secs, 0))
        };
        assert!(advance_with(&px, NEW, &seconds).unwrap());
        assert_eq!(writes.get(), 2);
        assert_eq!(times(&px)[0], (NEW.secs + 1, 0));
        let before = times(&px);
        thread::sleep(PAUSE);
        assert!(!advance_with(&px, NEW, &seconds).unwrap());
        assert_eq!(writes.get(), 2);
        assert_eq!(times(&px), before);
    }

    #[test]
    fn a_time_that_does_not_stick_is_written_twice_at_most() {
        let dir = TempDir::new().unwrap();
        let px = file(dir.path().join("px"), OLD);
        let writes = Cell::new(0);
        // Even seconds only, like FAT.
        let even = |file: &Path, time: Stamp| {
            writes.set(writes.get() + 1);
            set_modified(file, stamp(time.secs & !1, 0))
        };
        assert_eq!(NEW.secs % 2, 0);
        let error = advance_with(&px, NEW, &even).unwrap_err();
        assert_eq!(error.to_string(), "it reads back as 1500000000.000000000");
        assert_eq!(writes.get(), 2);
        // A whole second cannot be rounded up.
        writes.set(0);
        assert!(advance_with(&px, stamp(NEW.secs + 1, 0), &even).is_err());
        assert_eq!(writes.get(), 1);
        assert_eq!(times(&px)[0], (NEW.secs, 0));
    }
}
