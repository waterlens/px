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
