//! Small helpers with no better home. Nothing here may write to stdout.

use std::ffi::OsStr;
use std::fmt::Arguments;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::types::{ExitError, VERBOSE_ENV};

/// Debug log, stderr only, silent unless `PX_VERBOSE=1`.
pub fn verbose(message: Arguments<'_>) {
    if std::env::var_os(VERBOSE_ENV).is_some_and(|value| value == "1") {
        error_line(format_args!("[verbose] {message}"));
    }
}

/// One line on stderr. Unlike `eprintln!` this does not panic when nobody
/// reads stderr any more, which would replace the target's exit code.
pub fn error_line(message: Arguments<'_>) {
    let _ = writeln!(io::stderr(), "px: {message}");
}

pub fn exit_error(code: i32, message: impl Into<String>) -> anyhow::Error {
    ExitError {
        code,
        message: message.into(),
    }
    .into()
}

/// Map a failed `exec` to the shell's 127 (not found) / 126 convention.
pub fn exec_error(program: &Path, error: &io::Error) -> anyhow::Error {
    let code = if error.kind() == io::ErrorKind::NotFound {
        127
    } else {
        126
    };
    exit_error(
        code,
        format!("cannot execute {}: {error}", program.display()),
    )
}

pub fn is_executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Every executable called `name` on `path` (a `PATH` value), in order.
/// Relative `PATH` entries are ignored.
pub fn which_all(name: &OsStr, path: &OsStr) -> impl Iterator<Item = PathBuf> {
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .map(move |dir| dir.join(name))
        .filter(|candidate| is_executable(candidate))
        .collect::<Vec<_>>()
        .into_iter()
}
