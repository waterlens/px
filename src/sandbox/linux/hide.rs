//! Paths that lead to services outside the sandbox, and how to cover them.
//!
//! Landlock, as nono uses it, does not look at `connect` on a Unix socket. So
//! single paths are covered instead; their neighbours (gnupg, terminals, sound)
//! stay as they are.

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};

use crate::types::{Plan, Result};
use crate::{lock, util};

/// Whatever the sandbox is, these may not be reached: systemd and D-Bus start
/// processes on request, resolvers send DNS queries (glibc asks them by itself).
pub fn paths(plan: &Plan) -> Vec<PathBuf> {
    // SAFETY: cannot fail or touch memory.
    let runtime = PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }));
    let mut paths = vec![
        runtime.join("systemd"),
        runtime.join("bus"),
        runtime.join("dbus-1"),
        "/run/dbus/system_bus_socket".into(),
        "/run/systemd/resolve/io.systemd.Resolve".into(),
        "/run/avahi-daemon/socket".into(),
        "/var/run/nscd/socket".into(),
    ];
    paths.extend(plan.mask_paths.iter().cloned());
    paths
}

/// The existing files behind `paths`, without those inside another one, and
/// whether each is a directory. All of this comes before the first mount, which
/// would change what the other paths lead to. `dir` is px's temp dir.
pub fn resolve(paths: &[PathBuf], dir: &Path) -> Result<BTreeMap<PathBuf, bool>> {
    let dir = dir.canonicalize()?;
    let mut found = BTreeMap::new();
    for path in paths {
        ensure!(
            path.is_absolute(),
            "cannot hide {}: not an absolute path",
            path.display()
        );
        let real = match path.canonicalize() {
            Ok(real) => real,
            // Not there, or out of reach for the target as well.
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::PermissionDenied
                ) =>
            {
                util::verbose(format_args!("nothing to hide at {}", path.display()));
                continue;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot hide {}", path.display()));
            }
        };
        ensure!(
            !dir.starts_with(&real),
            "cannot hide {}: px's own temporary directory {} is in there",
            path.display(),
            dir.display()
        );
        let is_dir = real.is_dir();
        // Masking a lock stub must also mask the `.px-orig.*` binary beside it.
        if let Some((orig, _)) = lock::locked_pair(&real) {
            found.insert(orig, false);
        }
        found.insert(real, is_dir);
    }
    // Sorted, so a directory comes before everything in it.
    let mut outermost: BTreeMap<PathBuf, bool> = BTreeMap::new();
    for (path, is_dir) in found {
        if !outermost.keys().any(|outer| path.starts_with(outer)) {
            outermost.insert(path, is_dir);
        }
    }
    Ok(outermost)
}

/// What to cover things with: an empty directory and an empty file in `dir`.
/// The file is a regular one because a user namespace may not allow devices.
pub struct Covers {
    pub dir: PathBuf,
    pub file: PathBuf,
}

impl Covers {
    pub fn create(dir: &Path) -> Result<Self> {
        let covers = Self {
            dir: dir.join("empty-dir"),
            file: dir.join("empty-file"),
        };
        fs::create_dir(&covers.dir)
            .and_then(|()| File::create_new(&covers.file))
            .and_then(|_| fs::set_permissions(&covers.dir, Permissions::from_mode(0o555)))
            .and_then(|()| fs::set_permissions(&covers.file, Permissions::from_mode(0o444)))
            .with_context(|| format!("cannot prepare {}", dir.display()))?;
        Ok(covers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("px-hide-{}-{name}", std::process::id()));
            fs::create_dir_all(dir.join("px")).unwrap();
            Self(dir.canonicalize().unwrap())
        }

        fn resolve(&self, paths: &[&str]) -> Result<Vec<(String, bool)>> {
            let paths: Vec<PathBuf> = paths.iter().map(|path| self.0.join(path)).collect();
            let found = resolve(&paths, &self.0.join("px"))?;
            let name = |path: &Path| path.strip_prefix(&self.0).unwrap().display().to_string();
            Ok(found
                .iter()
                .map(|(path, is_dir)| (name(path), *is_dir))
                .collect())
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn the_default_list_is_complete() {
        // SAFETY: cannot fail.
        let uid = unsafe { libc::getuid() };
        let plan = Plan {
            mask_paths: vec!["/from/config".into()],
            ..Plan::default()
        };
        let expected = [
            format!("/run/user/{uid}/systemd"),
            format!("/run/user/{uid}/bus"),
            format!("/run/user/{uid}/dbus-1"),
            "/run/dbus/system_bus_socket".into(),
            "/run/systemd/resolve/io.systemd.Resolve".into(),
            "/run/avahi-daemon/socket".into(),
            "/var/run/nscd/socket".into(),
            "/from/config".into(),
        ];
        assert_eq!(paths(&plan), expected.map(PathBuf::from));
    }

    #[test]
    fn links_duplicates_and_nested_paths_are_settled_first() {
        let dir = Dir::new("resolve");
        fs::create_dir_all(dir.0.join("outer/inner")).unwrap();
        fs::write(dir.0.join("outer/inner/file"), "").unwrap();
        fs::write(dir.0.join("outer.file"), "").unwrap();
        symlink("outer/inner", dir.0.join("link")).unwrap();
        symlink("nowhere", dir.0.join("dangling")).unwrap();
        let all = [
            "link/file",
            "outer.file",
            "link",
            "outer",
            "outer/../outer.file",
            "missing",
            "missing/too",
            "outer.file/not-a-dir",
            "dangling",
        ];
        assert_eq!(
            dir.resolve(&all).unwrap(),
            [("outer".into(), true), ("outer.file".into(), false)]
        );
        assert_eq!(
            dir.resolve(&["link", "link/file"]).unwrap(),
            [("outer/inner".into(), true)]
        );
    }

    #[test]
    fn the_program_of_a_hidden_lock_stub_is_hidden_too() {
        let dir = Dir::new("locked");
        fs::write(
            dir.0.join("tool"),
            "#!/bin/sh\n# px-lock-v1\nexec /px __locked\n",
        )
        .unwrap();
        fs::write(dir.0.join(".px-orig.tool"), "program").unwrap();
        symlink("tool", dir.0.join("link")).unwrap();
        assert_eq!(
            dir.resolve(&["link"]).unwrap(),
            [(".px-orig.tool".into(), false), ("tool".into(), false)]
        );
        fs::remove_file(dir.0.join(".px-orig.tool")).unwrap();
        assert_eq!(dir.resolve(&["link"]).unwrap(), [("tool".into(), false)]);
    }

    #[test]
    fn the_temp_dir_cannot_be_hidden() {
        let dir = Dir::new("own");
        symlink("px", dir.0.join("link")).unwrap();
        for path in ["px", "link", "", "/"] {
            let error = dir.resolve(&[path]).unwrap_err().to_string();
            assert!(error.contains("px's own temporary directory"), "{error}");
        }
        assert!(resolve(&["relative".into()], &dir.0).is_err());
    }
}
