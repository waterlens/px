//! What more than one test binary needs.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// Write a file that is to be run. A child that another test forks while this
/// process has the file open for writing keeps it open until the child executes
/// its program, and running the file fails with ETXTBSY meanwhile. So another
/// process writes it.
pub fn write_program(path: &Path, content: &str, mode: u32) {
    let mut writer = Command::new("/bin/sh")
        .args(["-c", r#"cat > "$0" && chmod "$1" "$0""#])
        .arg(path)
        .arg(format!("{mode:o}"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // Closed at the end of the statement, so that `cat` ends.
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(content.as_bytes())
        .unwrap();
    let status = writer.wait().unwrap();
    assert!(status.success(), "cannot write {}", path.display());
}

/// px's own file times and those of the programs it follows (`src/stamp.rs`),
/// for the tests that watch them; the other test binaries leave this unused.
#[allow(dead_code)]
pub mod stamps {
    use std::fs::{File, FileTimes};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::Command;
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// A file time to the nanosecond, `(seconds, nanoseconds)`, in the order of time.
    pub type Time = (i64, i64);

    pub const DAY: i64 = 24 * 60 * 60;

    /// The mtime of a fresh `copy_px`: before any time a test gives a file.
    pub const OLD: Time = (1_000_000_000, 0);

    /// Longer than a tick of the coarse clock Linux may take a ctime from: a
    /// ctime set after this is later than one set before it. That assumes
    /// `CARGO_TARGET_TMPDIR` keeps times below the second, as ext4 with
    /// 256-byte inodes, XFS, btrfs, tmpfs and APFS do; with whole seconds the
    /// strict orderings and the checks that px writes nothing would not hold.
    pub const TICK: Duration = Duration::from_millis(50);

    /// Copy px to `path`, a file called `px` that only this test runs, so that
    /// the test may watch its times without touching those of the px the
    /// other tests run. Copied by another process (see `write_program`), and
    /// given the mtime `OLD`.
    pub fn copy_px(path: &Path) {
        let copied = Command::new("/bin/cp")
            .arg(env!("CARGO_BIN_EXE_px"))
            .arg(path)
            .status()
            .unwrap();
        assert!(copied.success(), "cannot copy px to {}", path.display());
        set_mtime(path, OLD);
    }

    /// `(mtime, ctime)` of the file `path` leads to.
    pub fn times(path: &Path) -> (Time, Time) {
        let meta = path
            .metadata()
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let modified = (meta.mtime(), meta.mtime_nsec());
        (modified, (meta.ctime(), meta.ctime_nsec()))
    }

    pub fn modified(path: &Path) -> Time {
        times(path).0
    }

    /// The time of a program that px's mtime follows: its mtime or its ctime,
    /// whichever is later.
    pub fn stamp(path: &Path) -> Time {
        let (modified, changed) = times(path);
        modified.max(changed)
    }

    /// Set the mtime of `path`, which moves its ctime to now. Through a
    /// descriptor open for reading only: one open for writing could make
    /// another test fail to run the file (see `write_program`).
    pub fn set_mtime(path: &Path, (secs, nanos): Time) {
        let since = Duration::new(secs.try_into().unwrap(), nanos.try_into().unwrap());
        let file = File::open(path).unwrap();
        let times = FileTimes::new().set_modified(UNIX_EPOCH + since);
        file.set_times(times).unwrap();
    }

    /// `days` from now and `nanos`: a time that no file gets by itself, so
    /// that px's mtime equal to it tells which file px followed.
    pub fn days_ahead(days: i64, nanos: i64) -> Time {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        (i64::try_from(now.as_secs()).unwrap() + days * DAY, nanos)
    }

    /// With px's mtime at `stamp`, the time of the newest program px follows,
    /// and then a day after it, `run` must leave px's mtime and ctime as they
    /// were: px writes nothing, not even the time it already has.
    #[track_caller]
    pub fn assert_left_alone(px: &Path, stamp: Time, mut run: impl FnMut()) {
        for time in [stamp, (stamp.0 + DAY, stamp.1)] {
            set_mtime(px, time);
            // A write after this shows in the ctime.
            thread::sleep(TICK);
            let before = times(px);
            run();
            let what = format!("px at {time:?}, the programs at {stamp:?}");
            assert_eq!(times(px), before, "{what}");
        }
    }
}
