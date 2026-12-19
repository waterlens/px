//! Companion file paths (`.px-orig.*`, `.px-new.*`, `.px-stub.*`) and lock stub format.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::paths;
use crate::types::LOCKED;

/// Magic header identifying a px lock stub.
const MARK: &[u8] = b"#!/bin/sh\n# px-lock-v1\n";
/// Maximum bytes read to check whether a file starts with [`MARK`].
const HEAD: u64 = 64;
/// Maximum size of a `#!` script considered as a potential version-manager shim.
pub const SCRIPT_MAX: u64 = 64 * 1024;
/// Filename prefixes for staging a stub before it replaces the target.
const DRAFT: &str = ".px-new.";
const TEMP: &str = ".px-stub.";

/// `(dev, ino)` file identity.
pub type Id = (u64, u64);

pub fn id(meta: &Metadata) -> Id {
    (meta.dev(), meta.ino())
}

/// Companion paths in the target's directory used while locking or unlocking `real`.
#[derive(Debug, Clone)]
pub struct Names {
    pub real: PathBuf,
    /// `.px-orig.<name>`: holds the original binary while `real` is a stub.
    pub orig: PathBuf,
    pub dir: PathBuf,
    name: OsString,
}

impl Names {
    /// Returns `None` if `real` has no file name or no parent directory (a bare
    /// name such as `tool`).
    pub fn of(real: &Path) -> Option<Self> {
        let name = real.file_name()?.to_owned();
        let dir = real.parent().filter(|dir| !dir.as_os_str().is_empty())?;
        Some(Self {
            real: real.to_owned(),
            orig: dir.join(prefixed(".px-orig.", &name, "")),
            dir: dir.to_owned(),
            name,
        })
    }

    /// Per-PID draft path (`.px-new.<name>.<pid>`) where a stub is written and
    /// fsynced. Any leftover draft is always an incomplete stub.
    pub fn draft(&self) -> PathBuf {
        self.named(DRAFT)
    }

    /// Per-PID staging path (`.px-stub.<name>.<pid>`) holding a complete stub
    /// before atomic exchange, and whatever the exchange swapped out afterwards.
    pub fn temp(&self) -> PathBuf {
        self.named(TEMP)
    }

    /// Leftover `.px-new.<name>.<pid>` files from interrupted runs.
    pub fn drafts(&self) -> io::Result<Vec<PathBuf>> {
        self.left(DRAFT)
    }

    /// Leftover `.px-stub.<name>.<pid>` files from interrupted runs.
    pub fn temps(&self) -> io::Result<Vec<PathBuf>> {
        self.left(TEMP)
    }

    fn named(&self, kind: &str) -> PathBuf {
        let pid = std::process::id().to_string();
        self.dir
            .join(prefixed(kind, &self.name, &format!(".{pid}")))
    }

    fn left(&self, kind: &str) -> io::Result<Vec<PathBuf>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if absent(&error) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut found = Vec::new();
        for entry in entries {
            let name = entry?.file_name();
            if self.is_left(kind, &name) {
                found.push(self.dir.join(name));
            }
        }
        Ok(found)
    }

    /// Whether `entry` matches `<kind><name>.<pid>` with an ASCII numeric PID.
    fn is_left(&self, kind: &str, entry: &OsStr) -> bool {
        let prefix = prefixed(kind, &self.name, ".");
        entry
            .as_bytes()
            .strip_prefix(prefix.as_bytes())
            .is_some_and(|pid| !pid.is_empty() && pid.iter().all(u8::is_ascii_digit))
    }
}

/// `lstat` of `path`, or `None` if nothing is there: no such file, or a
/// directory on the way is missing or no directory (as for a recorded path
/// whose version directory was deleted). Other errors stay errors.
pub fn look(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if absent(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether `error` means there is nothing at the path, as for [`look`].
fn absent(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

fn prefixed(prefix: &str, name: &OsStr, suffix: &str) -> OsString {
    let mut joined = OsString::from(prefix);
    joined.push(name);
    joined.push(suffix);
    joined
}

/// State of `.px-orig.<name>` relative to the regular file `meta` at `real`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Orig {
    Absent,
    /// Hard link to the same inode: an interrupted lock stopped after linking
    /// `real` to `orig`, or a reinstall linked the same file (such as from a
    /// package store) over the stub.
    Link,
    /// Same inode at a `real` the kernel reports as a mount root: inside px's
    /// mount sandbox, where `orig` is bind-mounted over the stub.
    Covered,
    /// Different regular file (an older version left behind after a package upgrade).
    Other,
    /// Non-regular file (directory, symlink, FIFO, etc.) not created by px.
    Strange,
}

pub fn orig(names: &Names, meta: &Metadata) -> io::Result<Orig> {
    let Some(found) = look(&names.orig)? else {
        return Ok(Orig::Absent);
    };
    Ok(match () {
        _ if !found.is_file() => Orig::Strange,
        _ if id(&found) != id(meta) => Orig::Other,
        _ if is_mount_root(&names.real) => Orig::Covered,
        _ => Orig::Link,
    })
}

/// Whether the kernel reports `path` as a mount root (as `restore_mounts`
/// makes the locked path). Returns `false` off Linux, before Linux 5.8, or
/// if `statx` fails; px's mount sandbox requires Linux 5.13+.
#[cfg(target_os = "linux")]
fn is_mount_root(path: &Path) -> bool {
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let root = libc::STATX_ATTR_MOUNT_ROOT as u64;
    let flags = libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT;
    // Attributes come with any mask.
    let mask: libc::c_uint = 0;
    // Direct syscall so this does not depend on a libc `statx` wrapper.
    // SAFETY: `path` is a live NUL-terminated C string and `buf` is valid zeroed storage.
    unsafe {
        let mut buf: libc::statx = std::mem::zeroed();
        let rc = libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            path.as_ptr(),
            flags,
            mask,
            &raw mut buf,
        );
        rc == 0 && buf.stx_attributes_mask & buf.stx_attributes & root != 0
    }
}

#[cfg(not(target_os = "linux"))]
fn is_mount_root(_path: &Path) -> bool {
    false
}

/// Hard links of the program kept at `names.orig` beyond that one (in a
/// package store, a platform package), which run it without the stub; 0 if
/// there is no such regular file. A bind mount does not change the count.
pub fn other_links(names: &Names) -> u64 {
    match fs::symlink_metadata(&names.orig) {
        Ok(meta) if meta.is_file() => meta.nlink().saturating_sub(1),
        _ => 0,
    }
}

/// Whether `orig` is a regular file other than a lock stub.
pub fn holds_program(orig: &Path) -> bool {
    // Treat an unreadable regular file as a binary: px always writes stubs
    // readable by whoever could read the binary.
    fs::symlink_metadata(orig).is_ok_and(|meta| meta.is_file())
        && !matches!(is_stub(orig), Ok(true))
}

/// Render the POSIX `sh` stub script for `real` backed by `orig` using `px`.
pub fn text(px: &Path, real: &Path, orig: &Path) -> Vec<u8> {
    let mut text = MARK.to_vec();
    text.extend(b"exec ");
    text.extend(quote(px.as_os_str()));
    text.extend(format!(" {LOCKED} ").as_bytes());
    text.extend(quote(real.as_os_str()));
    text.push(b' ');
    text.extend(quote(orig.as_os_str()));
    text.extend(b" \"$@\"\n");
    text
}

/// Single-quote an arbitrary byte string for POSIX `sh`.
fn quote(word: &OsStr) -> Vec<u8> {
    let mut quoted = vec![b'\''];
    for &byte in word.as_bytes() {
        match byte {
            b'\'' => quoted.extend(b"'\\''"),
            _ => quoted.push(byte),
        }
    }
    quoted.push(b'\'');
    quoted
}

/// Whether `path` is a regular file beginning with [`MARK`]. Reads at most
/// [`HEAD`] bytes so large binaries are not read into memory.
pub fn is_stub(path: &Path) -> io::Result<bool> {
    Ok(read(path, HEAD)?.starts_with(MARK))
}

/// Whether `names.real` is a valid stub for `(names.real, names.orig)` whose
/// `px` path resolves to this running `px` binary.
pub fn is_current(names: &Names) -> bool {
    let Ok(content) = read(&names.real, SCRIPT_MAX) else {
        return false;
    };
    parse(&content).is_some_and(|(px, real, orig)| {
        real == names.real
            && orig == names.orig
            && px.is_absolute()
            && px.file_name() == Some(OsStr::new("px"))
            && paths::is_this_binary(&px)
    })
}

/// Parse `(px, real, orig)` from a stub rendered by [`text`].
fn parse(content: &[u8]) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let rest = content.strip_prefix(MARK)?.strip_prefix(b"exec ")?;
    let (px, rest) = unquote(rest)?;
    let rest = rest.strip_prefix(format!(" {LOCKED} ").as_bytes())?;
    let (real, rest) = unquote(rest)?;
    let (orig, rest) = unquote(rest.strip_prefix(b" ")?)?;
    (rest == b" \"$@\"\n").then_some((px, real, orig))
}

/// Parse a single-quoted word produced by [`quote`], returning it and the rest.
fn unquote(text: &[u8]) -> Option<(PathBuf, &[u8])> {
    let mut word = Vec::new();
    let mut rest = text.strip_prefix(b"'")?;
    loop {
        let end = rest.iter().position(|byte| *byte == b'\'')?;
        word.extend_from_slice(&rest[..end]);
        rest = &rest[end + 1..];
        match rest.strip_prefix(b"\\''") {
            Some(more) => {
                word.push(b'\'');
                rest = more;
            }
            None => return Some((PathBuf::from(OsString::from_vec(word)), rest)),
        }
    }
}

/// Read `path` if it is a `#!` script of at most [`SCRIPT_MAX`] bytes (used to
/// detect version-manager template shims).
pub fn script(path: &Path, meta: &Metadata) -> io::Result<Option<Vec<u8>>> {
    if meta.len() > SCRIPT_MAX {
        return Ok(None);
    }
    let content = read(path, SCRIPT_MAX + 1)?;
    let small = content.len() as u64 <= SCRIPT_MAX;
    Ok((small && content.starts_with(b"#!")).then_some(content))
}

/// Read up to `limit` bytes from `path` if it is a regular file. Anything else
/// is not even opened: opening a tty or a watchdog has effects of its own.
fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let not_a_file = || io::Error::new(ErrorKind::InvalidInput, "not a regular file");
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(not_a_file());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    // Again, in case it was replaced in between.
    if !file.metadata()?.is_file() {
        return Err(not_a_file());
    }
    let mut content = Vec::new();
    File::take(file, limit).read_to_end(&mut content)?;
    Ok(content)
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::time::Duration;

    use super::*;
    use crate::tempdir::TempDir;

    #[test]
    fn the_stub_quotes_every_path_for_sh() {
        let text = text(
            Path::new("/opt/it's px/px"),
            Path::new("/home/me/bin/a b"),
            Path::new("/home/me/bin/.px-orig.a b"),
        );
        let expected = "#!/bin/sh\n# px-lock-v1\n\
            exec '/opt/it'\\''s px/px' __locked '/home/me/bin/a b' '/home/me/bin/.px-orig.a b' \"$@\"\n";
        assert_eq!(String::from_utf8(text.clone()).unwrap(), expected);

        // Run the generated stub under `/bin/sh` with `exec` replaced by `printf` to check word splitting.
        let script = String::from_utf8(text)
            .unwrap()
            .replace("exec ", "printf '%s|' ");
        let output = Command::new("/bin/sh")
            .args(["-c", &script, "stub", "x y", "it's"])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "/opt/it's px/px|__locked|/home/me/bin/a b|/home/me/bin/.px-orig.a b|x y|it's|"
        );
    }

    #[test]
    fn a_stub_is_told_by_its_first_lines_only() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        let stub = text(Path::new("/px"), &at("tool"), &at(".px-orig.tool"));
        fs::write(at("stub"), &stub).unwrap();
        fs::write(at("head"), MARK).unwrap();
        fs::write(at("later"), [&b"#!/bin/sh\n"[..], MARK].concat()).unwrap();
        fs::write(at("crlf"), b"#!/bin/sh\r\n# px-lock-v1\r\n").unwrap();
        fs::write(at("empty"), b"").unwrap();
        fs::create_dir(at("dir")).unwrap();
        std::os::unix::fs::symlink("stub", at("link")).unwrap();
        assert!(is_stub(&at("stub")).unwrap());
        assert!(is_stub(&at("head")).unwrap());
        for other in ["later", "crlf", "empty"] {
            assert!(!is_stub(&at(other)).unwrap(), "{other}");
        }
        // Directories and symlinks are rejected with an error.
        assert!(is_stub(&at("dir")).is_err());
        assert!(is_stub(&at("link")).is_err());
    }

    #[test]
    fn a_stub_is_current_where_it_stands_and_with_this_px() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let at = |name: &str| root.join(name);
        fs::create_dir(at("it's here")).unwrap();
        // Symlink `px` to this test binary so `paths::is_this_binary` accepts it.
        let px = at("it's here/px");
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), &px).unwrap();
        fs::copy("/bin/sh", at("other")).unwrap();
        std::os::unix::fs::symlink(at("other"), at("px")).unwrap();
        let names = Names::of(&at("it's here/a 'b'")).unwrap();
        let write = |px: &Path, real: &Path, orig: &Path| {
            fs::write(&names.real, text(px, real, orig)).unwrap();
        };
        let (real, orig) = (names.real.clone(), names.orig.clone());
        write(&px, &real, &orig);
        assert_eq!(
            parse(&fs::read(&real).unwrap()),
            Some((px.clone(), real.clone(), orig.clone()))
        );
        assert!(is_current(&names));
        for (px, real, orig) in [
            (at("px"), &real, &orig),
            (at("missing/px"), &real, &orig),
            (std::env::current_exe().unwrap(), &real, &orig),
            (px.clone(), &at("elsewhere"), &orig),
            (px.clone(), &real, &at(".px-orig.elsewhere")),
        ] {
            write(&px, real, orig);
            assert!(!is_current(&names), "{px:?} {real:?} {orig:?}");
        }
        let mut changed = text(&px, &real, &orig);
        changed.insert(changed.len() - 1, b' ');
        fs::write(&real, changed).unwrap();
        assert!(!is_current(&names));
        fs::write(&real, MARK).unwrap();
        assert!(!is_current(&names));
    }

    #[test]
    fn a_huge_program_is_not_read_to_tell_a_stub() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("huge");
        // Sparse 1 GiB file: reading the whole file would take seconds and 1 GiB of RAM.
        let file = File::create(&path).unwrap();
        file.set_len(1 << 30).unwrap();
        let started = std::time::Instant::now();
        assert!(!is_stub(&path).unwrap());
        assert!(script(&path, &path.metadata().unwrap()).unwrap().is_none());
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
    }

    #[test]
    fn only_small_scripts_are_read() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        let content = |name: &str| script(&at(name), &at(name).metadata().unwrap()).unwrap();
        fs::write(at("shim"), "#!/bin/sh\nexec /x\n").unwrap();
        fs::write(at("binary"), b"\x7fELF").unwrap();
        let mut big = b"#!/bin/sh\n".to_vec();
        big.resize(SCRIPT_MAX as usize + 1, b'#');
        fs::write(at("big"), &big).unwrap();
        big.truncate(SCRIPT_MAX as usize);
        fs::write(at("limit"), &big).unwrap();
        assert_eq!(content("shim").unwrap(), b"#!/bin/sh\nexec /x\n");
        assert_eq!(content("binary"), None);
        assert_eq!(content("big"), None);
        assert_eq!(content("limit").unwrap(), big);
    }

    #[test]
    fn the_names_keep_the_whole_file_name() {
        let names = Names::of(Path::new("/opt/bin/tool.mjs")).unwrap();
        assert_eq!(names.orig, Path::new("/opt/bin/.px-orig.tool.mjs"));
        let pid = std::process::id();
        assert_eq!(
            names.temp(),
            Path::new(&format!("/opt/bin/.px-stub.tool.mjs.{pid}"))
        );
        assert_eq!(
            names.draft(),
            Path::new(&format!("/opt/bin/.px-new.tool.mjs.{pid}"))
        );
        let is_temp = |name: &str| names.is_left(TEMP, OsStr::new(name));
        assert!(is_temp(names.temp().file_name().unwrap().to_str().unwrap()));
        assert!(is_temp(".px-stub.tool.mjs.1"));
        assert!(names.is_left(DRAFT, OsStr::new(".px-new.tool.mjs.1")));
        for other in [
            ".px-stub.tool.mjs.",
            ".px-stub.tool.mjs.1x",
            ".px-stub.tool.1",
            ".px-stub.tool.mjs.x.1",
            ".px-orig.tool.mjs",
            ".px-new.tool.mjs.1",
        ] {
            assert!(!is_temp(other), "{other}");
        }
        assert!(Names::of(Path::new("/")).is_none());
        assert!(Names::of(Path::new("tool")).is_none());
    }

    #[test]
    fn nothing_is_there_below_a_directory_that_is_gone() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        fs::write(at("file"), "").unwrap();
        std::os::unix::fs::symlink("nowhere", at("dangling")).unwrap();
        std::os::unix::fs::symlink("loop", at("loop")).unwrap();
        assert!(look(&at("file")).unwrap().is_some());
        for gone in [
            "missing",
            "missing/bin/tool",
            "file/bin/tool",
            "dangling/bin/tool",
        ] {
            assert!(look(&at(gone)).unwrap().is_none(), "{gone}");
            let names = Names::of(&at(gone)).unwrap();
            assert_eq!(names.temps().unwrap(), Vec::<PathBuf>::new(), "{gone}");
            assert_eq!(names.drafts().unwrap(), Vec::<PathBuf>::new(), "{gone}");
            assert_eq!(
                orig(&names, &at("file").metadata().unwrap()).unwrap(),
                Orig::Absent
            );
        }
        // A loop is not "gone".
        assert!(look(&at("loop/tool")).is_err());
        assert!(Names::of(&at("loop/tool")).unwrap().temps().is_err());
    }

    #[test]
    fn orig_classifies_the_backup_beside_the_program() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("tool");
        fs::write(&real, "v1").unwrap();
        let names = Names::of(&real).unwrap();
        let check = || orig(&names, &fs::symlink_metadata(&real).unwrap()).unwrap();
        assert_eq!(check(), Orig::Absent);

        fs::create_dir(&names.orig).unwrap();
        assert_eq!(check(), Orig::Strange);
        fs::remove_dir(&names.orig).unwrap();
        std::os::unix::fs::symlink(&real, &names.orig).unwrap();
        assert_eq!(check(), Orig::Strange);
        fs::remove_file(&names.orig).unwrap();

        fs::write(&names.orig, "v0").unwrap();
        assert_eq!(check(), Orig::Other);
        // Same inode with `nlink == 1` and no bind mount (e.g. a filesystem that
        // does not track link counts): still `Orig::Link`, since `Covered` requires
        // a mount root.
        let alone = fs::symlink_metadata(&names.orig).unwrap();
        assert_eq!(alone.nlink(), 1);
        assert_eq!(orig(&names, &alone).unwrap(), Orig::Link);
        fs::remove_file(&names.orig).unwrap();

        fs::hard_link(&real, &names.orig).unwrap();
        assert_eq!(check(), Orig::Link);
        // Even with an extra external hard link (`nlink == 3`), a non-mount hard link is `Orig::Link`.
        fs::hard_link(&real, dir.path().join("store")).unwrap();
        assert_eq!(check(), Orig::Link);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernel_tells_a_mount_root() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "").unwrap();
        assert!(!is_mount_root(&file));
        assert!(!is_mount_root(&dir.path().join("missing")));
        // Test the mount containing the temp dir (`/` is not a mount root inside a
        // plain chroot).
        let root = dir.path().canonicalize().unwrap();
        let info = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let point = info
            .lines()
            .filter_map(|line| line.split(' ').nth(4))
            .map(|point| {
                let point = point.replace("\\040", " ").replace("\\011", "\t");
                PathBuf::from(point.replace("\\012", "\n").replace("\\134", "\\"))
            })
            .filter(|point| root.starts_with(point))
            .max_by_key(|point| point.as_os_str().len());
        match point {
            Some(point) => assert!(is_mount_root(&point), "{point:?}"),
            None => eprintln!(
                "SKIPPED: no mount of {} in /proc/self/mountinfo",
                root.display()
            ),
        }
    }

    #[test]
    fn other_links_counts_every_other_name_of_the_program() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        fs::create_dir(at("pkg")).unwrap();
        let names = Names::of(&at("pkg/tool")).unwrap();
        assert_eq!(other_links(&names), 0);
        fs::create_dir(&names.orig).unwrap();
        assert_eq!(other_links(&names), 0);
        fs::remove_dir(&names.orig).unwrap();

        fs::write(
            &names.real,
            text(Path::new("/px"), &names.real, &names.orig),
        )
        .unwrap();
        fs::write(&names.orig, "program").unwrap();
        assert_eq!(other_links(&names), 0);
        fs::hard_link(&names.orig, at("store")).unwrap();
        assert_eq!(other_links(&names), 1);
        // A lock that stopped after linking: `real` runs the program too.
        fs::remove_file(&names.real).unwrap();
        fs::hard_link(&names.orig, &names.real).unwrap();
        let meta = fs::symlink_metadata(&names.real).unwrap();
        assert_eq!(orig(&names, &meta).unwrap(), Orig::Link);
        assert_eq!(other_links(&names), 2);
    }

    #[test]
    fn what_is_not_a_regular_file_is_not_even_opened() {
        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("fifo");
        let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `path` is a live NUL-terminated C string.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        // A writer waits in `open` until something opens the FIFO for reading.
        let (done, opened) = std::sync::mpsc::channel();
        let writer = {
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                let file = OpenOptions::new().write(true).open(&fifo);
                done.send(()).unwrap();
                file
            })
        };
        std::thread::sleep(Duration::from_millis(100));
        let error = is_stub(&fifo).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
        let waiting = opened.recv_timeout(Duration::from_millis(200));
        assert!(waiting.is_err(), "the FIFO was opened");
        let _reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        opened.recv().unwrap();
        writer.join().unwrap().unwrap();
        assert!(is_stub(Path::new("/dev/null")).is_err());
    }
}
