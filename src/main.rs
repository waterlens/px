use std::ffi::OsString;

use px::types::{ExitError, Outcome};

fn main() {
    let mut args = std::env::args_os();
    let argv0 = args.next().unwrap_or_else(|| OsString::from("px"));
    match px::run(&argv0, args.collect()) {
        Ok(Outcome::Exited(code)) => std::process::exit(code),
        Ok(Outcome::Signaled(signal)) => px::signals::die_by(signal),
        Err(error) => {
            px::util::error_line(format_args!("{error:#}"));
            std::process::exit(error.downcast_ref::<ExitError>().map_or(1, |e| e.code));
        }
    }
}
