//! `locks.json`: maps locked binary paths to target names. Advisory only:
//! on-disk stubs and `.px-orig.<name>` files are authoritative, and an
//! unreadable or unknown-version file is treated as empty.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::{Deserialize, Serialize};

use crate::types::Result;

pub const FILE: &str = "locks.json";
const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    version: u32,
    /// Canonical locked path -> target name.
    pub files: BTreeMap<PathBuf, String>,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            version: VERSION,
            files: BTreeMap::new(),
        }
    }
}

impl Record {
    pub fn read(path: &Path) -> Self {
        fs::read(path)
            .ok()
            .and_then(|json| serde_json::from_slice::<Self>(&json).ok())
            .filter(|record| record.version == VERSION)
            .unwrap_or_default()
    }

    /// Atomically replace `path` via a synced temporary file.
    pub fn write(&self, path: &Path) -> Result<()> {
        let mut temp = path.as_os_str().to_owned();
        temp.push(".new");
        let temp = PathBuf::from(temp);
        let mut json = serde_json::to_vec_pretty(self)?;
        json.push(b'\n');
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)
            .and_then(|mut file| file.write_all(&json).and_then(|()| file.sync_all()))
            .and_then(|()| fs::rename(&temp, path))
            .with_context(|| format!("cannot write {}", path.display()))
    }

    pub fn files_of<'a>(&'a self, target: &'a str) -> impl Iterator<Item = &'a Path> {
        self.files
            .iter()
            .filter(move |(_, name)| *name == target)
            .map(|(path, _)| path.as_path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tempdir::TempDir;

    #[test]
    fn the_record_survives_a_round_trip_and_garbage_is_empty() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(FILE);
        assert_eq!(Record::read(&path), Record::default());

        let mut record = Record::default();
        record.files.insert("/opt/a/tool".into(), "tool".into());
        record.files.insert("/opt/b/other".into(), "other".into());
        record.write(&path).unwrap();
        assert_eq!(Record::read(&path), record);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "{\n  \"version\": 1,\n  \"files\": {\n    \"/opt/a/tool\": \"tool\",\n    \
             \"/opt/b/other\": \"other\"\n  }\n}\n"
        );
        assert_eq!(
            record.files_of("tool").collect::<Vec<_>>(),
            [Path::new("/opt/a/tool")]
        );

        for garbage in [
            "",
            "{",
            "[]",
            r#"{"version": 2, "files": {}}"#,
            r#"{"files": {}}"#,
        ] {
            fs::write(&path, garbage).unwrap();
            assert_eq!(Record::read(&path), Record::default(), "{garbage}");
        }
        // Next write replaces the corrupt file without leaving `.new` behind.
        record.write(&path).unwrap();
        assert_eq!(Record::read(&path), record);
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [FILE]);
    }
}
