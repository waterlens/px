//! Check `unsandboxed_executables` on this machine. Seatbelt lets the programs
//! they name, and everything those start, run without the sandbox, so the
//! target must not be able to put anything else in their place.

use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, ensure};

use crate::node::hide_link;
use crate::types::Result;
use crate::util;

/// Beyond this a chain of links is taken for a loop (`MAXSYMLINKS` of macOS).
const MAX_LINKS: usize = 32;

/// A program that leaves the sandbox when it is executed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsandboxed {
    /// As configured.
    pub path: PathBuf,
    /// The file it leads to, as the kernel names it (all symlinks expanded).
    pub real: PathBuf,
}

/// The entries that exist and passed every check, in the order configured. An
/// entry that does not exist below safe directories is left out; anything else
/// that is wrong aborts the launch.
#[cfg(target_os = "macos")]
pub fn resolve(entries: &[PathBuf]) -> Result<Vec<Unsandboxed>> {
    resolve_in(&Host, entries)
}

fn resolve_in(fs: &impl View, entries: &[PathBuf]) -> Result<Vec<Unsandboxed>> {
    let mut found: Vec<Unsandboxed> = Vec::new();
    for entry in entries {
        let Some((file, id)) = walk(fs, entry, entry)? else {
            util::verbose(format_args!(
                "unsandboxed_executables: {} does not exist, left out",
                show(entry)
            ));
            continue;
        };
        // Spelt as realpath(3) spells it, which on macOS also corrects the case,
        // like `Denied::real`. The rule names the file by this name, so it must
        // lead to the same file through safe directories as well.
        let real = fs
            .canonicalize(&file)
            .map_err(|error| cannot(entry, "resolve", &file, &error))?;
        ensure!(
            walk(fs, entry, &real)? == Some((real.clone(), id)),
            "unsandboxed_executables: {} changed while it was checked",
            show(entry)
        );
        // The rule stands for the whole session, and such a volume can be
        // exchanged for another of the same name meanwhile.
        if real.starts_with("/Volumes") {
            return Err(is(entry, &real, "is on a volume below /Volumes"));
        }
        let program = Unsandboxed {
            path: entry.clone(),
            real,
        };
        if !found.contains(&program) {
            found.push(program);
        }
    }
    Ok(found)
}

/// What the walk asks of the file system; the tests answer for a made-up tree.
trait View {
    fn lstat(&self, path: &Path) -> io::Result<Meta>;
    fn read_link(&self, path: &Path) -> io::Result<PathBuf>;
    fn is_stub(&self, path: &Path) -> io::Result<bool>;
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dir,
    File,
    Link,
    /// Socket, device or FIFO.
    Other,
}

#[derive(Debug, Clone, Copy)]
struct Meta {
    kind: Kind,
    uid: u32,
    mode: u32,
    /// Device and inode.
    id: (u64, u64),
}

#[cfg(target_os = "macos")]
struct Host;

#[cfg(target_os = "macos")]
impl View for Host {
    fn lstat(&self, path: &Path) -> io::Result<Meta> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path)?;
        let kind = match meta.file_type() {
            kind if kind.is_dir() => Kind::Dir,
            kind if kind.is_file() => Kind::File,
            kind if kind.is_symlink() => Kind::Link,
            _ => Kind::Other,
        };
        Ok(Meta {
            kind,
            uid: meta.uid(),
            mode: meta.mode(),
            id: (meta.dev(), meta.ino()),
        })
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        std::fs::read_link(path)
    }

    fn is_stub(&self, path: &Path) -> io::Result<bool> {
        crate::lock::is_stub(path)
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        path.canonicalize()
    }
}

/// Follow `path` from `/` as the kernel would, checking every directory, link
/// and the file it ends at; returns that file without links, and its identity.
/// `None`: it does not exist, though every part of it that does is safe.
fn walk(fs: &impl View, entry: &Path, path: &Path) -> Result<Option<(PathBuf, (u64, u64))>> {
    let root = Path::new("/");
    let mut at = root.to_path_buf();
    let meta = fs
        .lstat(root)
        .map_err(|error| cannot(entry, "look at", root, &error))?;
    check(entry, root, &meta)?;
    let mut todo = Vec::new();
    push(&mut todo, path);
    let mut links = 0;
    while let Some(name) = todo.pop() {
        // `at` and everything above it have been checked.
        if name == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&name);
        let meta = match fs.lstat(&next) {
            Ok(meta) => meta,
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(cannot(entry, "look at", &next, &error)),
        };
        if meta.kind == Kind::Link {
            // Replacing a link takes write access to its directory.
            if meta.uid != 0 {
                return Err(is(entry, &next, "is a symbolic link not owned by root"));
            }
            links += 1;
            ensure!(
                links <= MAX_LINKS,
                "unsandboxed_executables: {}: too many symbolic links",
                show(entry)
            );
            let target = fs
                .read_link(&next)
                .map_err(|error| cannot(entry, "look at", &next, &error))?;
            if target.is_absolute() {
                at = root.to_path_buf();
            }
            push(&mut todo, &target);
            continue;
        }
        check(entry, &next, &meta)?;
        match meta.kind {
            Kind::Dir => at = next,
            // Where a directory is needed: the kernel says ENOTDIR.
            _ if !todo.is_empty() => return Ok(None),
            Kind::File => {
                let stub = match fs.is_stub(&next) {
                    // A stub the user cannot read could not run for them either.
                    Err(error) if error.kind() == ErrorKind::PermissionDenied => false,
                    stub => stub.map_err(|error| cannot(entry, "read", &next, &error))?,
                };
                if stub {
                    return Err(is(entry, &next, "is a px lock stub"));
                }
                return Ok(Some((next, meta.id)));
            }
            _ => return Err(is(entry, &next, "is not a regular file")),
        }
    }
    Err(is(entry, &at, "is not a regular file"))
}

/// Queue the parts of `path` so that the first one comes out first.
fn push(todo: &mut Vec<OsString>, path: &Path) {
    for part in path.components().rev() {
        match part {
            Component::Normal(name) => todo.push(name.to_owned()),
            Component::ParentDir => todo.push("..".into()),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
}

/// Only root may change what a directory holds or what a file contains.
fn check(entry: &Path, at: &Path, meta: &Meta) -> Result<()> {
    if meta.uid != 0 {
        return Err(is(entry, at, "is not owned by root"));
    }
    if meta.mode & 0o022 != 0 {
        return Err(is(entry, at, "is writable by its group or by others"));
    }
    Ok(())
}

/// `entry` as messages show it, in case it is a share link put there by mistake.
fn show(entry: &Path) -> String {
    hide_link(&entry.to_string_lossy()).to_owned()
}

/// `at` if it is to be named besides `entry`: not the entry itself, and no
/// part of an entry that is not shown.
fn part<'a>(entry: &Path, at: &'a Path) -> Option<&'a Path> {
    (at != entry && show(entry) == entry.to_string_lossy()).then_some(at)
}

/// What is wrong with `at`, a part of `entry` or the file it leads to.
fn is(entry: &Path, at: &Path, problem: &str) -> anyhow::Error {
    let shown = show(entry);
    match part(entry, at) {
        None => anyhow!("unsandboxed_executables: {shown} {problem}"),
        Some(at) => anyhow!(
            "unsandboxed_executables: {shown}: {} {problem}",
            at.display()
        ),
    }
}

fn cannot(entry: &Path, verb: &str, at: &Path, error: &io::Error) -> anyhow::Error {
    let shown = show(entry);
    match part(entry, at) {
        None => anyhow!("unsandboxed_executables: cannot {verb} {shown}: {error}"),
        Some(at) => {
            anyhow!(
                "unsandboxed_executables: {shown}: cannot {verb} {}: {error}",
                at.display()
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    const EACCES: i32 = libc::EACCES;

    /// A made-up file system that answers like `lstat`, `readlink` and
    /// `realpath`. Paths not in it do not exist.
    #[derive(Default)]
    struct Tree {
        nodes: BTreeMap<PathBuf, (Meta, Option<PathBuf>)>,
        stubs: BTreeSet<PathBuf>,
        /// `lstat` fails with this errno.
        refused: BTreeMap<PathBuf, i32>,
        /// `is_stub` fails with this errno.
        unreadable: BTreeMap<PathBuf, i32>,
        /// What `realpath` answers where it is not the path itself.
        canonical: BTreeMap<PathBuf, std::result::Result<PathBuf, i32>>,
    }

    impl Tree {
        /// Root-owned and safe, as on macOS: `/tmp` leads to a sticky `1777`
        /// directory, `/Users/me` belongs to the user.
        fn system() -> Self {
            let mut tree = Self::default();
            for dir in [
                "/",
                "/bin",
                "/usr",
                "/usr/bin",
                "/usr/local",
                "/usr/local/bin",
                "/private",
                "/private/etc",
                "/opt",
                "/Users",
            ] {
                tree.add(dir, Kind::Dir, 0, 0o755);
            }
            tree.add("/private/tmp", Kind::Dir, 0, 0o1777)
                .add("/Users/me", Kind::Dir, 501, 0o755)
                .add("/bin/ps", Kind::File, 0, 0o4755)
                .add("/usr/bin/top", Kind::File, 0, 0o4555)
                .link("/tmp", 0, "private/tmp")
                .link("/etc", 0, "private/etc");
            tree
        }

        fn add(&mut self, path: &str, kind: Kind, uid: u32, mode: u32) -> &mut Self {
            let id = (1, self.nodes.len() as u64);
            let meta = Meta {
                kind,
                uid,
                mode,
                id,
            };
            self.nodes.insert(path.into(), (meta, None));
            self
        }

        fn link(&mut self, path: &str, uid: u32, target: &str) -> &mut Self {
            self.add(path, Kind::Link, uid, 0o755);
            self.nodes.get_mut(Path::new(path)).unwrap().1 = Some(target.into());
            self
        }

        /// Another name of the same file, as on a case-insensitive volume.
        fn alias(&mut self, path: &str, of: &str) -> &mut Self {
            let node = self.nodes[Path::new(of)].clone();
            self.nodes.insert(path.into(), node);
            self
        }
    }

    impl View for Tree {
        fn lstat(&self, path: &Path) -> io::Result<Meta> {
            if let Some(&errno) = self.refused.get(path) {
                return Err(io::Error::from_raw_os_error(errno));
            }
            let node = self.nodes.get(path).ok_or(ErrorKind::NotFound)?;
            Ok(node.0)
        }

        fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
            let target = self.nodes.get(path).and_then(|node| node.1.clone());
            target.ok_or_else(|| ErrorKind::InvalidInput.into())
        }

        fn is_stub(&self, path: &Path) -> io::Result<bool> {
            if let Some(&errno) = self.unreadable.get(path) {
                return Err(io::Error::from_raw_os_error(errno));
            }
            Ok(self.stubs.contains(path))
        }

        fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
            match self.canonical.get(path) {
                None => Ok(path.to_owned()),
                Some(answer) => answer.clone().map_err(io::Error::from_raw_os_error),
            }
        }
    }

    fn run(tree: &Tree, entries: &[&str]) -> Result<Vec<Unsandboxed>> {
        let entries: Vec<PathBuf> = entries.iter().map(PathBuf::from).collect();
        resolve_in(tree, &entries)
    }

    fn refused(tree: &Tree, entry: &str) -> String {
        run(tree, &[entry]).unwrap_err().to_string()
    }

    fn program(path: &str, real: &str) -> Unsandboxed {
        Unsandboxed {
            path: path.into(),
            real: real.into(),
        }
    }

    #[test]
    fn a_root_owned_system_program_is_its_own_real_path() {
        let mut tree = Tree::system();
        tree.add("/bin/sh", Kind::File, 0, 0o755);
        let found = run(&tree, &["/bin/ps", "/usr/bin/top", "/bin/sh"]).unwrap();
        assert_eq!(
            found,
            [
                program("/bin/ps", "/bin/ps"),
                program("/usr/bin/top", "/usr/bin/top"),
                program("/bin/sh", "/bin/sh")
            ]
        );
    }

    #[test]
    fn links_are_followed_from_the_root_or_from_their_directory() {
        let mut tree = Tree::system();
        tree.link("/private/etc/tools", 0, "/usr/local/tools")
            .add("/usr/local/tools", Kind::Dir, 0, 0o755)
            .link("/usr/local/tools/top", 0, "../../bin/./top")
            // `..` stops at the root, as for the kernel.
            .link("/usr/local/bin/ps", 0, "../../../../bin/ps");
        let found = run(&tree, &["/etc/tools/top", "/usr/local/bin/ps"]).unwrap();
        assert_eq!(
            found,
            [
                program("/etc/tools/top", "/usr/bin/top"),
                program("/usr/local/bin/ps", "/bin/ps")
            ]
        );
    }

    #[test]
    fn a_link_not_owned_by_root_is_refused() {
        let mut tree = Tree::system();
        tree.link("/usr/local/bin/ps", 501, "/bin/ps")
            .link("/opt/tools", 501, "/usr/bin");
        assert_eq!(
            refused(&tree, "/usr/local/bin/ps"),
            "unsandboxed_executables: /usr/local/bin/ps is a symbolic link not owned by root"
        );
        assert_eq!(
            refused(&tree, "/opt/tools/top"),
            "unsandboxed_executables: /opt/tools/top: /opt/tools is a symbolic link not owned by root"
        );
    }

    #[test]
    fn a_directory_not_owned_by_root_is_refused() {
        let mut tree = Tree::system();
        tree.add("/opt/homebrew", Kind::Dir, 501, 0o755)
            .add("/opt/homebrew/bin", Kind::Dir, 0, 0o755)
            .add("/opt/homebrew/bin/htop", Kind::File, 0, 0o755);
        assert_eq!(
            refused(&tree, "/opt/homebrew/bin/htop"),
            "unsandboxed_executables: /opt/homebrew/bin/htop: /opt/homebrew is not owned by root"
        );
        // As root's files look from inside a user namespace.
        tree.add("/", Kind::Dir, 65534, 0o755);
        assert_eq!(
            refused(&tree, "/bin/ps"),
            "unsandboxed_executables: /bin/ps: / is not owned by root"
        );
    }

    #[test]
    fn a_directory_writable_by_its_group_or_by_others_is_refused() {
        let mut tree = Tree::system();
        tree.add("/Applications", Kind::Dir, 0, 0o775)
            .add("/Applications/tool", Kind::File, 0, 0o755)
            .add("/opt/shared", Kind::Dir, 0, 0o757)
            .add("/opt/shared/tool", Kind::File, 0, 0o755)
            .add("/private/tmp/ps", Kind::File, 0, 0o4755);
        for (entry, dir) in [
            ("/Applications/tool", "/Applications"),
            ("/opt/shared/tool", "/opt/shared"),
            ("/tmp/ps", "/private/tmp"),
        ] {
            assert_eq!(
                refused(&tree, entry),
                format!(
                    "unsandboxed_executables: {entry}: {dir} is writable by its group or by others"
                )
            );
        }
    }

    #[test]
    fn the_file_must_be_owned_by_root_and_writable_by_nobody_else() {
        let mut tree = Tree::system();
        tree.add("/usr/local/bin/mine", Kind::File, 501, 0o755)
            .add("/usr/local/bin/group", Kind::File, 0, 0o775)
            .add("/usr/local/bin/others", Kind::File, 0, 0o4757)
            .link("/usr/local/bin/alias", 0, "mine");
        let refusals = [
            "/usr/local/bin/mine",
            "/usr/local/bin/group",
            "/usr/local/bin/others",
            "/usr/local/bin/alias",
        ]
        .map(|entry| refused(&tree, entry));
        assert_eq!(
            refusals,
            [
                "unsandboxed_executables: /usr/local/bin/mine is not owned by root",
                "unsandboxed_executables: /usr/local/bin/group is writable by its group or by others",
                "unsandboxed_executables: /usr/local/bin/others is writable by its group or by others",
                "unsandboxed_executables: /usr/local/bin/alias: /usr/local/bin/mine is not owned by root",
            ]
        );
    }

    #[test]
    fn only_a_regular_file_can_be_listed() {
        let mut tree = Tree::system();
        tree.add("/dev", Kind::Dir, 0, 0o555)
            .add("/dev/disk0", Kind::Other, 0, 0o640)
            .add("/private/var", Kind::Dir, 0, 0o755)
            .add("/private/var/socket", Kind::Other, 0, 0o755)
            .link("/usr/local/bin/b", 0, "/bin")
            .link("/usr/local/bin/up", 0, "/bin/ps/..");
        let refusals = [
            "/bin",
            "/",
            "/dev/disk0",
            "/private/var/socket",
            "/usr/local/bin/b",
        ]
        .map(|entry| refused(&tree, entry));
        assert_eq!(
            refusals,
            [
                "unsandboxed_executables: /bin is not a regular file",
                "unsandboxed_executables: / is not a regular file",
                "unsandboxed_executables: /dev/disk0 is not a regular file",
                "unsandboxed_executables: /private/var/socket is not a regular file",
                "unsandboxed_executables: /usr/local/bin/b: /bin is not a regular file",
            ]
        );
        // `/bin/ps/..` is ENOTDIR for the kernel: no such file.
        assert_eq!(run(&tree, &["/usr/local/bin/up"]).unwrap(), Vec::new());
    }

    #[test]
    fn a_missing_file_below_safe_directories_is_left_out() {
        let entries = ["/usr/bin/px-none", "/usr/px-none/tool", "/bin/ps"];
        let found = run(&Tree::system(), &entries).unwrap();
        assert_eq!(found, [program("/bin/ps", "/bin/ps")]);
    }

    #[test]
    fn a_missing_file_below_an_unsafe_directory_is_refused() {
        let tree = Tree::system();
        assert_eq!(
            refused(&tree, "/tmp/px-none"),
            "unsandboxed_executables: /tmp/px-none: /private/tmp is writable by its group or by others"
        );
        assert_eq!(
            refused(&tree, "/Users/me/bin/ps"),
            "unsandboxed_executables: /Users/me/bin/ps: /Users/me is not owned by root"
        );
    }

    #[test]
    fn a_file_where_a_directory_is_needed_means_no_such_file_if_it_is_safe() {
        let mut tree = Tree::system();
        tree.add("/usr/local/bin/mine", Kind::File, 501, 0o755);
        assert_eq!(run(&tree, &["/bin/ps/tool"]).unwrap(), Vec::new());
        assert_eq!(
            refused(&tree, "/usr/local/bin/mine/tool"),
            "unsandboxed_executables: /usr/local/bin/mine/tool: /usr/local/bin/mine is not owned by root"
        );
    }

    #[test]
    fn a_dangling_link_is_left_out_only_where_everything_is_safe() {
        let mut tree = Tree::system();
        tree.link("/usr/local/bin/gone", 0, "/usr/local/libexec/gone")
            .link("/private/tmp/gone", 0, "/bin/px-none")
            .link("/usr/local/bin/away", 0, "/Users/me/away");
        assert_eq!(run(&tree, &["/usr/local/bin/gone"]).unwrap(), Vec::new());
        assert_eq!(
            refused(&tree, "/tmp/gone"),
            "unsandboxed_executables: /tmp/gone: /private/tmp is writable by its group or by others"
        );
        assert_eq!(
            refused(&tree, "/usr/local/bin/away"),
            "unsandboxed_executables: /usr/local/bin/away: /Users/me is not owned by root"
        );
    }

    #[test]
    fn a_loop_or_a_chain_longer_than_the_bound_is_refused() {
        let mut tree = Tree::system();
        tree.link("/usr/local/bin/a", 0, "b")
            .link("/usr/local/bin/b", 0, "/usr/local/bin/a");
        for n in 1..MAX_LINKS {
            tree.link(&format!("/usr/local/bin/l{n}"), 0, &format!("l{}", n + 1));
        }
        tree.link(&format!("/usr/local/bin/l{MAX_LINKS}"), 0, "/bin/ps")
            .link("/usr/local/bin/l0", 0, "l1");
        assert_eq!(
            refused(&tree, "/usr/local/bin/a"),
            "unsandboxed_executables: /usr/local/bin/a: too many symbolic links"
        );
        let longest = run(&tree, &["/usr/local/bin/l1"]).unwrap();
        assert_eq!(longest, [program("/usr/local/bin/l1", "/bin/ps")]);
        assert_eq!(
            refused(&tree, "/usr/local/bin/l0"),
            "unsandboxed_executables: /usr/local/bin/l0: too many symbolic links"
        );
    }

    #[test]
    fn a_lock_stub_is_refused() {
        let mut tree = Tree::system();
        tree.add("/usr/local/bin/locked", Kind::File, 0, 0o755)
            .link("/usr/local/bin/alias", 0, "locked");
        tree.stubs.insert("/usr/local/bin/locked".into());
        assert_eq!(
            refused(&tree, "/usr/local/bin/locked"),
            "unsandboxed_executables: /usr/local/bin/locked is a px lock stub"
        );
        assert_eq!(
            refused(&tree, "/usr/local/bin/alias"),
            "unsandboxed_executables: /usr/local/bin/alias: /usr/local/bin/locked is a px lock stub"
        );
    }

    #[test]
    fn a_program_on_a_volume_below_volumes_is_refused() {
        let mut tree = Tree::system();
        tree.add("/Volumes", Kind::Dir, 0, 0o755)
            .add("/Volumes/Tools", Kind::Dir, 0, 0o755)
            .add("/Volumes/Tools/ps", Kind::File, 0, 0o755)
            .link("/usr/local/bin/ps", 0, "/Volumes/Tools/ps")
            .link("/Volumes/Macintosh HD", 0, "/");
        assert_eq!(
            [
                refused(&tree, "/Volumes/Tools/ps"),
                refused(&tree, "/usr/local/bin/ps")
            ],
            [
                "unsandboxed_executables: /Volumes/Tools/ps is on a volume below /Volumes",
                "unsandboxed_executables: /usr/local/bin/ps: /Volumes/Tools/ps is on a volume below /Volumes",
            ]
        );
        // Only where it leads counts.
        assert_eq!(
            run(&tree, &["/Volumes/Macintosh HD/bin/ps"]).unwrap(),
            [program("/Volumes/Macintosh HD/bin/ps", "/bin/ps")]
        );
    }

    #[test]
    fn an_entry_that_is_a_share_link_is_not_shown() {
        let link = "/Users/me/vless://user@host:443";
        assert_eq!(show(Path::new(link)), "<share link>");
        assert_eq!(show(Path::new("/bin/ps")), "/bin/ps");
        let mut tree = Tree::system();
        assert_eq!(
            refused(&tree, link),
            "unsandboxed_executables: <share link> is not owned by root"
        );
        tree.refused.insert("/Users".into(), EACCES);
        assert_eq!(
            refused(&tree, link),
            "unsandboxed_executables: cannot look at <share link>: Permission denied (os error 13)"
        );
    }

    #[test]
    fn a_program_the_user_cannot_read_is_no_stub_but_other_failures_of_the_check_are_fatal() {
        let mut tree = Tree::system();
        tree.add("/usr/bin/sudo", Kind::File, 0, 0o4511).add(
            "/usr/local/bin/odd",
            Kind::File,
            0,
            0o755,
        );
        tree.unreadable.insert("/usr/bin/sudo".into(), EACCES);
        tree.unreadable
            .insert("/usr/local/bin/odd".into(), libc::EINVAL);
        assert_eq!(
            run(&tree, &["/usr/bin/sudo"]).unwrap(),
            [program("/usr/bin/sudo", "/usr/bin/sudo")]
        );
        assert_eq!(
            refused(&tree, "/usr/local/bin/odd"),
            "unsandboxed_executables: cannot read /usr/local/bin/odd: Invalid argument (os error 22)"
        );
    }

    #[test]
    fn whatever_cannot_be_looked_at_is_refused() {
        let mut tree = Tree::system();
        tree.add("/usr/local/bin/x", Kind::File, 0, 0o755).add(
            "/usr/local/bin/broken",
            Kind::Link,
            0,
            0o755,
        );
        tree.refused.insert("/usr/local".into(), EACCES);
        tree.refused.insert("/bin/ps".into(), EACCES);
        let refusals = ["/usr/local/bin/x", "/bin/ps"].map(|entry| refused(&tree, entry));
        assert_eq!(
            refusals,
            [
                "unsandboxed_executables: /usr/local/bin/x: cannot look at /usr/local: Permission denied (os error 13)",
                "unsandboxed_executables: cannot look at /bin/ps: Permission denied (os error 13)",
            ]
        );
        tree.refused.clear();
        assert_eq!(
            refused(&tree, "/usr/local/bin/broken"),
            "unsandboxed_executables: cannot look at /usr/local/bin/broken: invalid input parameter"
        );
    }

    #[test]
    fn the_real_path_is_spelt_as_realpath_spells_it_and_is_checked_too() {
        let mut tree = Tree::system();
        tree.alias("/BIN", "/bin").alias("/BIN/PS", "/bin/ps");
        tree.canonical
            .insert("/BIN/PS".into(), Ok("/bin/ps".into()));
        assert_eq!(
            run(&tree, &["/BIN/PS"]).unwrap(),
            [program("/BIN/PS", "/bin/ps")]
        );

        // Not the file the walk approved, or not by a safe way.
        tree.add("/usr/local/bin/top", Kind::File, 0, 0o755)
            .alias("/private/tmp/top", "/usr/bin/top");
        tree.canonical
            .insert("/usr/local/bin/top".into(), Ok("/usr/bin/top".into()));
        tree.canonical
            .insert("/usr/bin/top".into(), Ok("/private/tmp/top".into()));
        tree.canonical.insert("/bin/ps".into(), Err(EACCES));
        let refusals =
            ["/usr/local/bin/top", "/usr/bin/top", "/bin/ps"].map(|entry| refused(&tree, entry));
        assert_eq!(
            refusals,
            [
                "unsandboxed_executables: /usr/local/bin/top changed while it was checked",
                "unsandboxed_executables: /usr/bin/top: /private/tmp is writable by its group or by others",
                "unsandboxed_executables: cannot resolve /bin/ps: Permission denied (os error 13)",
            ]
        );
    }

    #[test]
    fn the_result_keeps_the_configured_order_without_repeating_an_entry() {
        let mut tree = Tree::system();
        tree.link("/usr/local/bin/ps", 0, "/bin/ps");
        let entries = [
            "/usr/bin/top",
            "/usr/local/bin/ps",
            "/bin/ps",
            "/usr/bin/top",
            "/usr/bin/px-none",
        ];
        assert_eq!(
            run(&tree, &entries).unwrap(),
            [
                program("/usr/bin/top", "/usr/bin/top"),
                program("/usr/local/bin/ps", "/bin/ps"),
                program("/bin/ps", "/bin/ps"),
            ]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn on_this_mac_ps_and_sh_are_accepted_and_a_file_of_the_user_is_not() {
        let entries = ["/bin/ps".into(), "/bin/sh".into()];
        assert_eq!(
            resolve(&entries).unwrap(),
            [program("/bin/ps", "/bin/ps"), program("/bin/sh", "/bin/sh")]
        );
        let dir = crate::tempdir::TempDir::new().unwrap();
        dir.write("tool", b"").unwrap();
        let file = dir.path().join("tool");
        let error = resolve(std::slice::from_ref(&file))
            .unwrap_err()
            .to_string();
        let start = format!("unsandboxed_executables: {}", file.display());
        let unsafe_part = error.ends_with(" is not owned by root")
            || error.ends_with(" is writable by its group or by others");
        assert!(error.starts_with(&start) && unsafe_part, "{error}");
    }
}
