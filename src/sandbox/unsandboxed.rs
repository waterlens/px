//! Check `unsandboxed_executables` on this machine. Seatbelt lets the programs
//! they name, and everything those start, run without the sandbox, so each of
//! them and every part of the way there must belong to root or the current user
//! and not be writable by others. The target can still replace a program that
//! the current user may write.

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
    // SAFETY: `geteuid` cannot fail.
    let euid = unsafe { libc::geteuid() };
    resolve_in(&Host, entries, euid)
}

fn resolve_in(fs: &impl View, entries: &[PathBuf], euid: u32) -> Result<Vec<Unsandboxed>> {
    let mut found: Vec<Unsandboxed> = Vec::new();
    for entry in entries {
        let Some((file, id)) = walk(fs, entry, entry, euid)? else {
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
            walk(fs, entry, &real, euid)? == Some((real.clone(), id)),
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
fn walk(
    fs: &impl View,
    entry: &Path,
    path: &Path,
    euid: u32,
) -> Result<Option<(PathBuf, (u64, u64))>> {
    let root = Path::new("/");
    let mut at = root.to_path_buf();
    let meta = fs
        .lstat(root)
        .map_err(|error| cannot(entry, "look at", root, &error))?;
    check(entry, root, &meta, euid)?;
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
            if meta.uid != 0 && meta.uid != euid {
                let problem = "is a symbolic link not owned by root or the current user";
                return Err(is(entry, &next, problem));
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
        check(entry, &next, &meta, euid)?;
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

/// A directory or file must belong to root or the current user. Its group may
/// write it (`/Applications` and Homebrew's directories are `0775`), others not.
fn check(entry: &Path, at: &Path, meta: &Meta, euid: u32) -> Result<()> {
    if meta.uid != 0 && meta.uid != euid {
        return Err(is(entry, at, "is not owned by root or the current user"));
    }
    if meta.mode & 0o002 != 0 {
        return Err(is(entry, at, "is writable by others"));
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
    #[cfg(target_os = "macos")]
    use crate::tempdir::TempDir;
    use std::collections::{BTreeMap, BTreeSet};

    const EACCES: i32 = libc::EACCES;
    /// The current user, unless a test says otherwise.
    const ME: u32 = 501;
    /// Somebody else.
    const OTHER: u32 = 502;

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
        /// directory, `/Users/me` belongs to the user, `/Users/other` does not.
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
                .add("/Users/me", Kind::Dir, ME, 0o755)
                .add("/Users/other", Kind::Dir, OTHER, 0o755)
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
        run_as(ME, tree, entries)
    }

    fn run_as(euid: u32, tree: &Tree, entries: &[&str]) -> Result<Vec<Unsandboxed>> {
        let entries: Vec<PathBuf> = entries.iter().map(PathBuf::from).collect();
        resolve_in(tree, &entries, euid)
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
    fn a_homebrew_program_is_found_through_its_relative_link() {
        let mut tree = Tree::system();
        for (dir, mode) in [
            ("/opt/homebrew", 0o755),
            ("/opt/homebrew/bin", 0o775),
            ("/opt/homebrew/Cellar", 0o775),
            ("/opt/homebrew/Cellar/htop", 0o755),
            ("/opt/homebrew/Cellar/htop/3.4.1", 0o755),
            ("/opt/homebrew/Cellar/htop/3.4.1/bin", 0o755),
        ] {
            tree.add(dir, Kind::Dir, ME, mode);
        }
        let real = "/opt/homebrew/Cellar/htop/3.4.1/bin/htop";
        tree.add(real, Kind::File, ME, 0o555).link(
            "/opt/homebrew/bin/htop",
            ME,
            "../Cellar/htop/3.4.1/bin/htop",
        );
        assert_eq!(
            run(&tree, &["/opt/homebrew/bin/htop"]).unwrap(),
            [program("/opt/homebrew/bin/htop", real)]
        );
    }

    #[test]
    fn a_program_in_applications_is_accepted() {
        let mut tree = Tree::system();
        tree.add("/Applications", Kind::Dir, 0, 0o775)
            .add("/Applications/root", Kind::File, 0, 0o755)
            .add("/Applications/Tool.app", Kind::Dir, ME, 0o755)
            .add("/Applications/Tool.app/tool", Kind::File, ME, 0o755);
        assert_eq!(
            run(
                &tree,
                &["/Applications/root", "/Applications/Tool.app/tool"]
            )
            .unwrap(),
            [
                program("/Applications/root", "/Applications/root"),
                program("/Applications/Tool.app/tool", "/Applications/Tool.app/tool"),
            ]
        );
    }

    #[test]
    fn a_program_of_the_current_user_is_accepted() {
        let mut tree = Tree::system();
        tree.add("/Users/me/bin", Kind::Dir, ME, 0o700)
            .add("/Users/me/bin/tool", Kind::File, ME, 0o755)
            .link("/Users/me/bin/alias", ME, "tool")
            .link("/usr/local/bin/tool", ME, "/Users/me/bin/alias");
        let entries = [
            "/Users/me/bin/tool",
            "/Users/me/bin/alias",
            "/usr/local/bin/tool",
        ];
        assert_eq!(
            run(&tree, &entries).unwrap(),
            entries.map(|entry| program(entry, "/Users/me/bin/tool"))
        );
    }

    #[test]
    fn a_file_writable_by_its_group_is_accepted() {
        let mut tree = Tree::system();
        tree.add("/usr/local/bin/root", Kind::File, 0, 0o775).add(
            "/usr/local/bin/mine",
            Kind::File,
            ME,
            0o775,
        );
        let entries = ["/usr/local/bin/root", "/usr/local/bin/mine"];
        assert_eq!(
            run(&tree, &entries).unwrap(),
            entries.map(|entry| program(entry, entry))
        );
    }

    #[test]
    fn a_link_of_another_user_is_refused() {
        let mut tree = Tree::system();
        tree.link("/usr/local/bin/ps", OTHER, "/bin/ps")
            .link("/opt/tools", OTHER, "/usr/bin");
        assert_eq!(
            refused(&tree, "/usr/local/bin/ps"),
            "unsandboxed_executables: /usr/local/bin/ps is a symbolic link not owned by root or the current user"
        );
        assert_eq!(
            refused(&tree, "/opt/tools/top"),
            "unsandboxed_executables: /opt/tools/top: /opt/tools is a symbolic link not owned by root or the current user"
        );
    }

    #[test]
    fn a_directory_of_another_user_is_refused() {
        let mut tree = Tree::system();
        tree.add("/opt/homebrew", Kind::Dir, OTHER, 0o755)
            .add("/opt/homebrew/bin", Kind::Dir, 0, 0o755)
            .add("/opt/homebrew/bin/htop", Kind::File, 0, 0o755);
        assert_eq!(
            refused(&tree, "/opt/homebrew/bin/htop"),
            "unsandboxed_executables: /opt/homebrew/bin/htop: /opt/homebrew is not owned by root or the current user"
        );
        // As root's files look from inside a user namespace.
        tree.add("/", Kind::Dir, 65534, 0o755);
        assert_eq!(
            refused(&tree, "/bin/ps"),
            "unsandboxed_executables: /bin/ps: / is not owned by root or the current user"
        );
    }

    #[test]
    fn a_file_of_another_user_is_refused() {
        let mut tree = Tree::system();
        tree.add("/usr/local/bin/theirs", Kind::File, OTHER, 0o755)
            .link("/usr/local/bin/alias", 0, "theirs");
        assert_eq!(
            refused(&tree, "/usr/local/bin/theirs"),
            "unsandboxed_executables: /usr/local/bin/theirs is not owned by root or the current user"
        );
        assert_eq!(
            refused(&tree, "/usr/local/bin/alias"),
            "unsandboxed_executables: /usr/local/bin/alias: /usr/local/bin/theirs is not owned by root or the current user"
        );
    }

    #[test]
    fn a_directory_writable_by_others_is_refused() {
        let mut tree = Tree::system();
        tree.add("/opt/shared", Kind::Dir, 0, 0o757)
            .add("/opt/shared/tool", Kind::File, 0, 0o755)
            .add("/opt/open", Kind::Dir, 0, 0o777)
            .add("/opt/open/tool", Kind::File, 0, 0o755)
            .add("/Users/me/shared", Kind::Dir, ME, 0o757)
            .add("/Users/me/shared/tool", Kind::File, ME, 0o755)
            .add("/Users/me/open", Kind::Dir, ME, 0o777)
            .add("/Users/me/open/tool", Kind::File, ME, 0o755)
            .add("/private/tmp/ps", Kind::File, 0, 0o4755)
            .add("/private/tmp/mine", Kind::File, ME, 0o755);
        for (entry, dir) in [
            ("/opt/shared/tool", "/opt/shared"),
            ("/opt/open/tool", "/opt/open"),
            ("/Users/me/shared/tool", "/Users/me/shared"),
            ("/Users/me/open/tool", "/Users/me/open"),
            ("/tmp/ps", "/private/tmp"),
            ("/tmp/mine", "/private/tmp"),
        ] {
            assert_eq!(
                refused(&tree, entry),
                format!("unsandboxed_executables: {entry}: {dir} is writable by others")
            );
        }
    }

    #[test]
    fn a_file_writable_by_others_is_refused() {
        let mut tree = Tree::system();
        tree.add("/usr/local/bin/root", Kind::File, 0, 0o4757)
            .add("/usr/local/bin/mine", Kind::File, ME, 0o777)
            .link("/usr/local/bin/alias", 0, "mine");
        let refusals = [
            "/usr/local/bin/root",
            "/usr/local/bin/mine",
            "/usr/local/bin/alias",
        ]
        .map(|entry| refused(&tree, entry));
        assert_eq!(
            refusals,
            [
                "unsandboxed_executables: /usr/local/bin/root is writable by others",
                "unsandboxed_executables: /usr/local/bin/mine is writable by others",
                "unsandboxed_executables: /usr/local/bin/alias: /usr/local/bin/mine is writable by others",
            ]
        );
    }

    #[test]
    fn the_euid_says_who_the_current_user_is() {
        let mut tree = Tree::system();
        // One part of each belongs to `ME`: a directory, the file, a link.
        tree.add("/Users/me/tool", Kind::File, 0, 0o755)
            .add("/usr/local/bin/mine", Kind::File, ME, 0o755)
            .link("/usr/local/bin/ps", ME, "/bin/ps");
        let entries = ["/Users/me/tool", "/usr/local/bin/mine", "/usr/local/bin/ps"];
        assert_eq!(
            run_as(ME, &tree, &entries).unwrap(),
            [
                program("/Users/me/tool", "/Users/me/tool"),
                program("/usr/local/bin/mine", "/usr/local/bin/mine"),
                program("/usr/local/bin/ps", "/bin/ps"),
            ]
        );
        for euid in [OTHER, 0] {
            let refusals =
                entries.map(|entry| run_as(euid, &tree, &[entry]).unwrap_err().to_string());
            assert_eq!(
                refusals,
                [
                    "unsandboxed_executables: /Users/me/tool: /Users/me is not owned by root or the current user",
                    "unsandboxed_executables: /usr/local/bin/mine is not owned by root or the current user",
                    "unsandboxed_executables: /usr/local/bin/ps is a symbolic link not owned by root or the current user",
                ]
            );
            assert_eq!(
                run_as(euid, &tree, &["/bin/ps"]).unwrap(),
                [program("/bin/ps", "/bin/ps")]
            );
        }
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
        let entries = [
            "/usr/bin/px-none",
            "/usr/px-none/tool",
            "/Users/me/bin/tool",
            "/bin/ps",
        ];
        let found = run(&Tree::system(), &entries).unwrap();
        assert_eq!(found, [program("/bin/ps", "/bin/ps")]);
    }

    #[test]
    fn a_missing_file_below_an_unsafe_directory_is_refused() {
        let tree = Tree::system();
        assert_eq!(
            refused(&tree, "/tmp/px-none"),
            "unsandboxed_executables: /tmp/px-none: /private/tmp is writable by others"
        );
        assert_eq!(
            refused(&tree, "/Users/other/bin/ps"),
            "unsandboxed_executables: /Users/other/bin/ps: /Users/other is not owned by root or the current user"
        );
    }

    #[test]
    fn a_file_where_a_directory_is_needed_means_no_such_file_if_it_is_safe() {
        let mut tree = Tree::system();
        tree.add("/usr/local/bin/mine", Kind::File, ME, 0o755).add(
            "/usr/local/bin/theirs",
            Kind::File,
            OTHER,
            0o755,
        );
        let missing = ["/bin/ps/tool", "/usr/local/bin/mine/tool"];
        assert_eq!(run(&tree, &missing).unwrap(), Vec::new());
        assert_eq!(
            refused(&tree, "/usr/local/bin/theirs/tool"),
            "unsandboxed_executables: /usr/local/bin/theirs/tool: /usr/local/bin/theirs is not owned by root or the current user"
        );
    }

    #[test]
    fn a_dangling_link_is_left_out_only_where_everything_is_safe() {
        let mut tree = Tree::system();
        tree.link("/usr/local/bin/gone", 0, "/usr/local/libexec/gone")
            .link("/private/tmp/gone", 0, "/bin/px-none")
            .link("/usr/local/bin/home", 0, "/Users/me/away")
            .link("/usr/local/bin/away", 0, "/Users/other/away");
        let missing = ["/usr/local/bin/gone", "/usr/local/bin/home"];
        assert_eq!(run(&tree, &missing).unwrap(), Vec::new());
        assert_eq!(
            refused(&tree, "/tmp/gone"),
            "unsandboxed_executables: /tmp/gone: /private/tmp is writable by others"
        );
        assert_eq!(
            refused(&tree, "/usr/local/bin/away"),
            "unsandboxed_executables: /usr/local/bin/away: /Users/other is not owned by root or the current user"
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
        let link = "/Users/other/vless://user@host:443";
        assert_eq!(show(Path::new(link)), "<share link>");
        assert_eq!(show(Path::new("/bin/ps")), "/bin/ps");
        let mut tree = Tree::system();
        assert_eq!(
            refused(&tree, link),
            "unsandboxed_executables: <share link> is not owned by root or the current user"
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
                "unsandboxed_executables: /usr/bin/top: /private/tmp is writable by others",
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
    fn on_this_mac_a_file_of_the_user_is_accepted_but_not_below_tmp() {
        let entries = ["/bin/ps".into(), "/bin/sh".into()];
        assert_eq!(
            resolve(&entries).unwrap(),
            [program("/bin/ps", "/bin/ps"), program("/bin/sh", "/bin/sh")]
        );

        // The user's own directory below /var/folders, whatever `TMPDIR` says.
        let output = std::process::Command::new("/usr/bin/getconf")
            .arg("DARWIN_USER_TEMP_DIR")
            .output()
            .unwrap();
        let base = String::from_utf8(output.stdout).unwrap();
        let dir = TempDir::new_in(Path::new(base.trim_end())).unwrap();
        dir.write("tool", b"").unwrap();
        let path = dir.path().join("tool");
        let real = path.canonicalize().unwrap();
        assert_eq!(
            resolve(std::slice::from_ref(&path)).unwrap(),
            [Unsandboxed { path, real }]
        );

        let dir = TempDir::new_in(Path::new("/tmp")).unwrap();
        dir.write("tool", b"").unwrap();
        let path = dir.path().join("tool");
        assert_eq!(
            resolve(std::slice::from_ref(&path))
                .unwrap_err()
                .to_string(),
            format!(
                "unsandboxed_executables: {}: /private/tmp is writable by others",
                path.display()
            )
        );
    }
}
