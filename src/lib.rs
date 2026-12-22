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
pub mod doctor;
pub mod envs;
pub mod lock;
pub mod mihomo;
pub mod node;
pub mod paths;
pub mod relay;
pub mod sandbox;
pub mod shadow;
pub mod signals;
pub mod ssh;
pub mod stamp;
pub mod supervisor;
pub mod tempdir;
pub mod template;
pub mod types;
pub mod util;

#[cfg(target_os = "linux")]
pub mod bridge_host;

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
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
            // Before the config: a lock stub must run whatever state the config
            // is in, and needs nothing from it.
            Some(types::LOCKED) => return lock::locked(&args[1..]).map(|never| match never {}),
            _ => {}
        }
    }

    let env = |name: &str| std::env::var_os(name);
    let loaded = match config::load() {
        Ok(loaded) => loaded,
        // `--help`, `--version`, `px init` (sourced at shell startup), and
        // `px doctor` must still run when the config is broken.
        Err(error) => {
            // Recover `target_env_vars` so target invocations are not misread as subcommands.
            let known = Config {
                target_env_vars: config::target_env_vars(&error),
                ..Config::default()
            };
            let needs_no_config = matches!(
                args.first().and_then(|arg| arg.to_str()),
                Some("init" | "doctor")
            );
            return match cli::route(argv0, args, &known, &env) {
                Ok(Action::Print(text)) => Ok(print_text(&text)),
                Ok(Action::Init(shell)) => Ok(print_text(&shadow::init(shell)?)),
                Ok(Action::Doctor) => Ok(print_report(doctor::report(Err(&error)))),
                // Bad `init` or `doctor` syntax exits 2 even with a broken config;
                // if a target env var was set, `route` returned exit 1 instead.
                Err(usage) if needs_no_config && exit_code(&usage) == Some(2) => Err(usage),
                _ => Err(error),
            };
        }
    };
    let invocation = match cli::route(argv0, args, &loaded.config, &env)? {
        Action::Print(text) => return Ok(print_text(&text)),
        Action::Init(shell) => return Ok(print_text(&shadow::init(shell)?)),
        Action::Sync => return sync(&loaded.config),
        Action::Lock(names) => return lock::lock_targets(&loaded.config, &names),
        Action::Unlock(names) => return lock::unlock_targets(&loaded.config, &names),
        Action::Doctor => return Ok(print_report(doctor::report(Ok(&loaded)))),
        Action::Run(invocation) => *invocation,
    };

    if std::env::var_os(types::ACTIVE_ENV).is_some_and(|value| value == "1") {
        return exec_in_place(&invocation);
    }
    supervisor::run(invocation, loaded)
}

/// `px sync`: the shadow links, then px's mtime after the programs of all
/// targets (`stamp`), even when a link failed. The outcome is that of the links.
fn sync(config: &Config) -> Result<Outcome> {
    let synced = shadow::sync(config);
    stamp::follow(&lock::program_files(config));
    synced.map(|()| Outcome::Exited(0))
}

fn exit_code(error: &anyhow::Error) -> Option<i32> {
    error.downcast_ref::<types::ExitError>().map(|e| e.code)
}

/// Everything px prints on stdout (`--help`, `--version`, `px init`, `px doctor`)
/// goes through here, except the bytes `__connect` relays; diagnostics stay on
/// stderr.
fn print_text(text: &str) -> Outcome {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        // A reader that stopped early (`px doctor | head -1`) has what it wanted.
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
            util::error_line(format_args!("cannot write to stdout: {error}"));
            Outcome::Exited(1)
        }
        _ => Outcome::Exited(0),
    }
}

fn print_report((text, failed): (String, bool)) -> Outcome {
    match print_text(&text) {
        Outcome::Exited(0) => Outcome::Exited(failed.into()),
        unwritten => unwritten,
    }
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
