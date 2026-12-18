//! Resolve `deny_executables` to the files that exist on this machine.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};

use crate::types::Result;
use crate::{lock, util};

/// Searched in addition to `PATH`, which the target can change at will.
const SYSTEM_PATH: &str = if cfg!(target_os = "macos") {
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/homebrew/sbin:/opt/homebrew/bin"
} else {
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denied {
    /// As configured or as found in a search directory.
    pub path: PathBuf,
    /// The file it leads to, all symlinks expanded.
    pub real: PathBuf,
}

/// The program that runs in place of a denied one.
pub fn blocker() -> Result<&'static Path> {
    ["/usr/bin/false", "/bin/false"]
        .into_iter()
        .map(Path::new)
        .find(|path| util::is_executable(path))
        .context("deny_executables needs /usr/bin/false or /bin/false, and neither exists")
}

/// All existing files `entries` stand for. Bare names are looked up in every
/// directory of the `search` paths and of [`SYSTEM_PATH`], not only the first.
pub fn resolve(entries: &[String], search: &[&OsStr]) -> Result<Vec<Denied>> {
    let mut denied: Vec<Denied> = Vec::new();
    for entry in entries {
        let before = denied.len();
        for path in candidates(entry, search)? {
            let real = match path.canonicalize() {
                Ok(real) => real,
                // Not there, or out of reach for the target as well.
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::NotFound
                            | ErrorKind::NotADirectory
                            | ErrorKind::PermissionDenied
                    ) =>
                {
                    continue;
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("deny_executables: cannot resolve {}", path.display())
                    });
                }
            };
            ensure!(
                real.is_file(),
                "deny_executables: {} is not a file",
                path.display()
            );
            // If `real` is a lock stub, also deny the `.px-orig.*` binary beside it.
            let orig = lock::locked_pair(&real).map(|(orig, _)| Denied {
                path: orig.clone(),
                real: orig,
            });
            for found in [Some(Denied { path, real }), orig].into_iter().flatten() {
                if !denied.contains(&found) {
                    denied.push(found);
                }
            }
        }
        if denied.len() == before {
            util::verbose(format_args!("deny_executables: nothing new for `{entry}`"));
        }
    }
    if denied.is_empty() {
        return Ok(denied);
    }
    let blocker = blocker()?.canonicalize()?;
    // /bin/false may be a link into a multi-call binary (busybox). Putting it in
    // front of itself would block nothing, so do not pretend.
    if let Some(applet) = denied
        .iter()
        .find(|denied| denied.real == blocker && !blocker.ends_with("false"))
    {
        bail!(
            "deny_executables: cannot block {}, it is the same binary as `false` ({})",
            applet.path.display(),
            blocker.display()
        );
    }
    denied.retain(|denied| denied.real != blocker);
    Ok(denied)
}

fn candidates(entry: &str, search: &[&OsStr]) -> Result<Vec<PathBuf>> {
    ensure!(!entry.is_empty(), "deny_executables: empty entry");
    if !entry.contains('/') {
        return Ok(search
            .iter()
            .copied()
            .chain([OsStr::new(SYSTEM_PATH)])
            .flat_map(|path| util::which_all(OsStr::new(entry), path))
            .collect());
    }
    ensure!(
        Path::new(entry).is_absolute(),
        "deny_executables: `{entry}` must be a command name or an absolute path"
    );
    Ok(vec![entry.into()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("px-deny-{}-{name}", std::process::id()));
            fs::create_dir_all(dir.join("a")).unwrap();
            fs::create_dir_all(dir.join("b")).unwrap();
            // macOS: /var and /tmp are symlinks themselves.
            Self(dir.canonicalize().unwrap())
        }

        fn program(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, "#!/bin/sh\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn resolve_in(entries: &[&str], path: &str) -> Result<Vec<Denied>> {
        let entries: Vec<String> = entries.iter().map(ToString::to_string).collect();
        resolve(&entries, &[OsStr::new(path)])
    }

    #[test]
    fn names_are_found_in_every_directory_and_links_are_expanded() {
        let dir = Dir::new("names");
        let first = dir.program("a/px-denied");
        let hidden = dir.program("hidden");
        symlink(&hidden, dir.0.join("b/px-denied")).unwrap();
        let root = dir.0.display();
        let path = format!("{root}/a:{root}/b:{root}/a");
        assert_eq!(
            resolve_in(&["px-denied"], &path).unwrap(),
            [
                Denied {
                    path: first.clone(),
                    real: first
                },
                Denied {
                    path: dir.0.join("b/px-denied"),
                    real: hidden
                },
            ]
        );
    }

    #[test]
    fn system_directories_are_searched_without_path() {
        let found = resolve_in(&["sh"], "").unwrap();
        assert!(found.iter().any(|denied| denied.path.ends_with("bin/sh")));
        let found = resolve_in(&["/bin/sh"], "").unwrap();
        assert_eq!(found[0].real, Path::new("/bin/sh").canonicalize().unwrap());
    }

    #[test]
    fn absent_entries_and_the_blocker_itself_are_skipped() {
        let dir = Dir::new("blocker");
        symlink(blocker().unwrap(), dir.0.join("a/px-blocked")).unwrap();
        let path = dir.0.join("a");
        let entries = ["px-no-such-command", "/px/no/such/file", "px-blocked"];
        assert_eq!(
            resolve_in(&entries, path.to_str().unwrap()).unwrap(),
            Vec::new()
        );
    }

    #[test]
    fn the_program_of_a_locked_executable_is_denied_too() {
        let dir = Dir::new("locked");
        let stub = dir.program("a/px-locked");
        fs::write(&stub, "#!/bin/sh\n# px-lock-v1\nexec /px __locked\n").unwrap();
        let orig = dir.program("a/.px-orig.px-locked");
        symlink(&stub, dir.0.join("b/px-locked")).unwrap();
        let path = dir.0.join("b");
        let denied = |path: &Path, real: &Path| Denied {
            path: path.into(),
            real: real.into(),
        };
        assert_eq!(
            resolve_in(&["px-locked"], path.to_str().unwrap()).unwrap(),
            [
                denied(&dir.0.join("b/px-locked"), &stub),
                denied(&orig, &orig)
            ]
        );
        // Without `.px-orig.*` beside it, only the stub path is returned.
        fs::remove_file(&orig).unwrap();
        assert_eq!(
            resolve_in(&[stub.to_str().unwrap()], "").unwrap(),
            [denied(&stub, &stub)]
        );
    }

    #[test]
    fn ambiguous_entries_are_errors() {
        for entry in ["", "bin/tool", "./tool", "../tool", "/usr"] {
            assert!(resolve_in(&[entry], "/usr/bin").is_err(), "{entry:?}");
        }
    }
}
