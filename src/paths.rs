//! State directories (`XDG_DATA_HOME/px`) and binary path resolution.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};

use crate::types::Result;
use crate::util::which_all;

/// `${XDG_DATA_HOME:-$HOME/.local/share}/px`. Does not create the directory.
pub fn data_dir() -> Result<PathBuf> {
    let home = data_home(std::env::var_os("XDG_DATA_HOME"), std::env::home_dir())?;
    Ok(home.join("px"))
}

/// Per the XDG spec, a relative or empty `XDG_DATA_HOME` is ignored.
fn data_home(xdg: Option<OsString>, home: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = xdg.map(PathBuf::from).filter(|dir| dir.is_absolute()) {
        return Ok(dir);
    }
    let home = home
        .filter(|home| !home.as_os_str().is_empty())
        .context("cannot determine the home directory; set XDG_DATA_HOME")?;
    std::path::absolute(home.join(".local/share"))
        .context("cannot resolve the path of the home directory")
}

/// Directory holding `<target> -> px` symlinks, kept first in `PATH` by `px init`.
pub fn shadow_dir() -> Result<PathBuf> {
    Ok(data_dir()?.join("bin"))
}

/// Whether `entry`'s parent is the shadow directory, even via symlinks.
pub fn in_shadow_dir(entry: &Path) -> bool {
    let real = |dir: &Path| dir.canonicalize().ok();
    shadow_dir().is_ok_and(|dir| within(entry, &dir, &real))
}

fn within(entry: &Path, dir: &Path, real: &dyn Fn(&Path) -> Option<PathBuf>) -> bool {
    entry.parent().is_some_and(|parent| {
        parent == dir || real(parent).is_some_and(|parent| Some(parent) == real(dir))
    })
}

/// All `PATH` hits for `name` that can serve as a target's real binary,
/// skipping `px` itself and anything inside the shadow directory.
pub fn programs(name: &OsStr, path: &OsStr) -> impl Iterator<Item = PathBuf> {
    which_all(name, path).filter(|found| !is_this_binary(found) && !in_shadow_dir(found))
}

/// Directory for the `px lock` flock file and `locks.json`. Kept out of target
/// binary directories so package managers can remove them cleanly.
pub fn locks_dir() -> Result<PathBuf> {
    Ok(data_dir()?.join("locks"))
}

/// Same file as the running px, through any chain of symlinks or hard links.
pub fn is_this_binary(path: &Path) -> bool {
    std::env::current_exe().is_ok_and(|exe| same_file(&exe, path))
}

fn same_file(one: &Path, other: &Path) -> bool {
    let id = |path: &Path| path.metadata().ok().map(|meta| (meta.dev(), meta.ino()));
    id(one).is_some() && id(one) == id(other)
}

/// Path to `px` recorded in shadow symlinks and lock stubs. Prefers a `px`
/// entry in `PATH` so package-manager symlinks survive upgrades.
pub fn px() -> Result<PathBuf> {
    px_with_origin().map(|(px, _)| px)
}

/// [`px`], paired with `true` when found as `px` in `PATH` and `false` when
/// taken from `current_exe()` (which an upgrade may remove).
pub fn px_with_origin() -> Result<(PathBuf, bool)> {
    let exe = std::env::current_exe().context("cannot locate px itself")?;
    stable(&std::env::var_os("PATH").unwrap_or_default(), &exe)
}

fn stable(path: &OsStr, exe: &Path) -> Result<(PathBuf, bool)> {
    if let Some(found) = which_all(OsStr::new("px"), path).find(|found| same_file(exe, found)) {
        return Ok((found, true));
    }
    // On macOS `current_exe()` can return the target symlink `px` was invoked
    // through; recording that name in a stub would re-enter the target instead
    // of `__locked` and loop forever. `stub::is_current` wants the name `px`.
    let named_px = |exe: &Path| exe.file_name() == Some(OsStr::new("px"));
    let exe = match named_px(exe) {
        true => exe.to_path_buf(),
        false => exe
            .canonicalize()
            .with_context(|| format!("cannot resolve {}", exe.display()))?,
    };
    ensure!(
        named_px(&exe) && exe.is_absolute() && exe.is_file(),
        "{} cannot stand in links and lock stubs: the file has to be called `px`",
        exe.display()
    );
    Ok((exe, false))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::tempdir::TempDir;

    #[test]
    fn the_data_directory_follows_xdg_data_home() {
        let home = || Some(PathBuf::from("/home/me"));
        let at = |xdg: Option<&str>, home| data_home(xdg.map(Into::into), home);
        assert_eq!(at(Some("/data"), home()).unwrap(), Path::new("/data"));
        assert_eq!(at(Some("/data"), None).unwrap(), Path::new("/data"));
        for ignored in [None, Some(""), Some("data"), Some("~/data")] {
            assert_eq!(
                at(ignored, home()).unwrap(),
                Path::new("/home/me/.local/share"),
                "{ignored:?}"
            );
        }
        for home in [None, Some(PathBuf::new())] {
            let error = at(None, home).unwrap_err();
            assert!(error.to_string().contains("XDG_DATA_HOME"), "{error}");
        }
        // Relative `HOME` is resolved against the current directory, matching `config`.
        assert!(at(None, Some("me".into())).unwrap().is_absolute());
    }

    #[test]
    fn px_is_named_by_its_entry_in_path() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        for name in ["real", "bin", "other", "links"] {
            fs::create_dir(at(name)).unwrap();
        }
        let executable = |path: &Path| {
            fs::write(path, "").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        executable(&at("real/px"));
        executable(&at("other/px"));
        symlink("../real/px", at("bin/px")).unwrap();
        symlink("../real/px", at("links/tool")).unwrap();
        executable(&at("real/renamed"));
        executable(&at("real/px.old"));

        let path = std::env::join_paths([at("other"), "relative".into(), at("bin"), at("real")]);
        let path = path.unwrap();
        // Skip an unrelated `px` binary earlier in `PATH`.
        assert_eq!(stable(&path, &at("real/px")).unwrap(), (at("bin/px"), true));
        assert_eq!(
            stable(&path, &at("links/tool")).unwrap(),
            (at("bin/px"), true)
        );

        // When not in `PATH`, fall back to the real binary rather than a target symlink.
        let nowhere = OsString::from("/nonexistent");
        assert_eq!(
            stable(&nowhere, &at("real/px")).unwrap(),
            (at("real/px"), false)
        );
        let resolved = stable(&nowhere, &at("links/tool")).unwrap();
        assert_eq!(resolved, (at("real/px").canonicalize().unwrap(), false));

        for unusable in ["real/renamed", "real/px.old", "real/px (deleted)"] {
            let error = stable(&nowhere, &at(unusable)).unwrap_err();
            assert!(format!("{error:#}").contains(unusable), "{error:#}");
        }
    }

    #[test]
    fn the_shadow_directory_is_known_by_any_spelling() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        fs::create_dir_all(at("data/px/bin")).unwrap();
        symlink("data", at("link")).unwrap();
        let real = |dir: &Path| dir.canonicalize().ok();
        let shadow = at("data/px/bin");
        assert!(within(&at("data/px/bin/tool"), &shadow, &real));
        assert!(within(&at("link/px/bin/tool"), &shadow, &real));
        assert!(within(&at("data/px/./bin/tool"), &shadow, &real));
        assert!(!within(&at("data/px/tool"), &shadow, &real));
        assert!(!within(&at("data/px/bin/deeper/tool"), &shadow, &real));
        // Directory does not exist yet (before first `px sync`).
        let missing = at("none/px/bin");
        assert!(within(&missing.join("tool"), &missing, &real));
        assert!(!within(&at("data/px/bin/tool"), &missing, &real));
        assert!(!within(Path::new("/"), &shadow, &real));
    }

    #[test]
    fn a_target_never_stands_for_px() {
        let exe = std::env::current_exe().unwrap();
        let dir = TempDir::new().unwrap();
        for name in ["first", "second"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        symlink(&exe, dir.path().join("first/tool")).unwrap();
        symlink("/bin/sh", dir.path().join("second/tool")).unwrap();
        let path = std::env::join_paths([dir.path().join("first"), dir.path().join("second")]);
        let found: Vec<_> = programs(OsStr::new("tool"), &path.unwrap()).collect();
        assert_eq!(found, [dir.path().join("second/tool")]);
    }

    #[test]
    fn only_the_running_binary_is_this_binary() {
        let exe = std::env::current_exe().unwrap();
        let dir = TempDir::new().unwrap();
        let link = dir.path().join("link");
        symlink(&exe, &link).unwrap();
        assert!(is_this_binary(&exe) && is_this_binary(&link));
        assert!(!is_this_binary(Path::new("/bin/sh")));
        assert!(!is_this_binary(&dir.path().join("missing")));
    }
}
