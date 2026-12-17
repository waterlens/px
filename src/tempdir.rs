//! Private temporary directory, removed on drop.

use std::ffi::{CString, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::Context;

use crate::types::Result;
use crate::util;

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new() -> Result<Self> {
        Self::new_in(&base()?)
    }

    pub fn new_in(base: &Path) -> Result<Self> {
        let template = CString::new(base.join("px-XXXXXX").into_os_string().into_vec())?;
        let mut template = template.into_bytes_with_nul();
        // SAFETY: `template` is a writable, NUL-terminated buffer that mkdtemp edits in place.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("cannot create a directory in {}", base.display()));
        }
        template.pop();
        Ok(Self {
            path: OsString::from_vec(template).into(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Create (or empty) `name`, readable by the owner only.
    pub fn create(&self, name: &str) -> Result<File> {
        let path = self.path.join(name);
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("cannot create {}", path.display()))
    }

    pub fn write(&self, name: &str, contents: &[u8]) -> Result<()> {
        self.create(name)?
            .write_all(contents)
            .with_context(|| format!("cannot write {}", self.path.join(name).display()))
    }

    /// Put a new directory in the place of this one, without the entries called
    /// `obsolete`. Whoever has the old one open or watches it is left behind.
    pub fn renew(&mut self, obsolete: &[&str]) -> Result<()> {
        let base = self.path.parent().context("no parent directory")?;
        let mut fresh = Self::new_in(base)?;
        let path = self.path.clone();
        let context = || format!("cannot replace {}", path.display());
        for entry in fs::read_dir(&path).with_context(context)? {
            let name = entry.with_context(context)?.file_name();
            if !obsolete.iter().any(|obsolete| name == *obsolete) {
                fs::rename(path.join(&name), fresh.path.join(&name)).with_context(context)?;
            }
        }
        fs::remove_dir_all(&path).with_context(context)?;
        self.path = std::mem::take(&mut fresh.path);
        // Fails if somebody has put anything there in the meantime; `self` then
        // still removes its own directory and not theirs.
        fs::rename(&self.path, &path).with_context(context)?;
        self.path = path;
        Ok(())
    }
}

/// Whatever `TMPDIR` says: the target must be able to reach this place, unlike
/// `/run/user/<uid>`, but not to rename any part of the path.
#[cfg(target_os = "linux")]
fn base() -> Result<PathBuf> {
    Ok("/tmp".into())
}

#[cfg(target_os = "macos")]
fn base() -> Result<PathBuf> {
    /// `sun_path` has 104 bytes, including the terminating NUL.
    const SOCKET_PATH_MAX: usize = 103;
    let base = std::path::absolute(std::env::temp_dir())?;
    let longest = base.join("px-XXXXXX/ctl.sock");
    Ok(match longest.as_os_str().len() {
        ..=SOCKET_PATH_MAX => base,
        _ => "/tmp".into(),
    })
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            util::verbose(format_args!(
                "cannot remove {}: {error}",
                self.path.display()
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;

    fn mode(path: &Path) -> u32 {
        path.metadata().unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn is_private_fits_a_socket_path_and_is_removed() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().to_owned();
        assert!(path.join("bridge.sock").as_os_str().len() <= 103);
        dir.write("secret", b"x").unwrap();
        assert_eq!(mode(&path), 0o700);
        assert_eq!(mode(&path.join("secret")), 0o600);
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn renewing_replaces_the_directory_itself() {
        let names = |dir: &Path| -> Vec<_> {
            let entries = fs::read_dir(dir).unwrap();
            entries.map(|entry| entry.unwrap().file_name()).collect()
        };
        let base = TempDir::new().unwrap();
        let mut dir = TempDir::new_in(base.path()).unwrap();
        let path = dir.path().to_owned();
        let before = File::open(&path).unwrap();
        dir.write("secret", b"x").unwrap();
        dir.write("data", b"y").unwrap();
        dir.renew(&["secret"]).unwrap();
        assert_eq!(dir.path(), path);
        assert_eq!(mode(&path), 0o700);
        assert_ne!(
            path.metadata().unwrap().ino(),
            before.metadata().unwrap().ino()
        );
        assert_eq!(names(&path), ["data"]);
        assert_eq!(names(base.path()), [path.file_name().unwrap()]);
        drop(dir);
        assert!(names(base.path()).is_empty());
    }
}
