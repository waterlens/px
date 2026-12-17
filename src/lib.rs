//! `px`: run a command behind an on-demand local `mihomo`, with every other
//! way out of the machine closed by the kernel.
//!
//! Two processes cooperate (see `README.md`):
//! * the supervisor (`supervisor`) owns `mihomo`, the temp dir and signals and
//!   is never sandboxed;
//! * the single-threaded child (`px __enter-sandbox`, `sandbox`) cleans the
//!   environment, locks itself down through `nono` and `exec`s the target.

pub mod cli;
pub mod config;
pub mod connect;
pub mod envs;
pub mod mihomo;
pub mod node;
pub mod relay;
pub mod sandbox;
pub mod signals;
pub mod ssh;
pub mod supervisor;
pub mod tempdir;
pub mod template;
pub mod types;
pub mod util;

#[cfg(target_os = "linux")]
pub mod bridge_host;

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::process::Command;

use types::{Action, Config, Invocation, Outcome, Result};

/// Entry point shared by `main.rs`: dispatch on `argv` and run to completion.
pub fn run(argv0: &OsStr, args: Vec<OsString>) -> Result<Outcome> {
    if cli::is_px(argv0) {
        // Hidden re-entry points used by px itself, never parsed as options.
        match args.first().and_then(|arg| arg.to_str()) {
            Some(types::ENTER_SANDBOX) => {
                return sandbox::enter(&args[1..]).map(|never| match never {});
            }
            #[cfg(target_os = "linux")]
            Some(types::BRIDGE) => {
                return sandbox::linux::run_bridge(&args[1..]).map(|never| match never {});
            }
            Some(types::CONNECT) => return connect::run(&args[1..]),
            _ => {}
        }
    }

    let env = |name: &str| std::env::var_os(name);
    let loaded = match config::load() {
        Ok(loaded) => loaded,
        // `px --help` must work when the config does not.
        Err(error) => {
            return match cli::route(argv0, args, &Config::default(), &env) {
                Ok(Action::Print(text)) => Ok(print_text(&text)),
                _ => Err(error),
            };
        }
    };
    let invocation = match cli::route(argv0, args, &loaded.config, &env)? {
        Action::Print(text) => return Ok(print_text(&text)),
        Action::Run(invocation) => invocation,
    };

    if std::env::var_os(types::ACTIVE_ENV).is_some_and(|value| value == "1") {
        return exec_in_place(&invocation);
    }
    supervisor::run(invocation, loaded)
}

/// The only thing px itself ever writes to stdout.
fn print_text(text: &str) -> Outcome {
    let _ = std::io::stdout().write_all(text.as_bytes());
    Outcome::Exited(0)
}

/// Already inside a px sandbox: the proxy, the environment and the kernel
/// policy are all inherited, so just become the target.
fn exec_in_place(invocation: &Invocation) -> Result<Outcome> {
    util::verbose(format_args!(
        "already inside a px sandbox, executing in place"
    ));
    let program = cli::resolve_program(invocation)?;
    let error = Command::new(&program)
        .arg0(&invocation.argv0)
        .args(&invocation.args)
        .envs(&invocation.env)
        .exec();
    Err(util::exec_error(&program, &error))
}
