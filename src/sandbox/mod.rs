//! `px __enter-sandbox`: the single-threaded child that locks itself down and
//! becomes the target. Every step either succeeds or aborts the launch.

mod deny;
#[cfg(target_os = "linux")]
pub mod linux;
// The rule generation is also compiled (and tested) on other platforms.
#[cfg(any(target_os = "macos", test))]
mod macos;

use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, bail, ensure};
use nono::{AccessMode, CapabilitySet, IpcMode, ProcessInfoMode, SignalMode};

use crate::types::{Plan, Result};
use crate::{envs, util};

/// `args`: `<temp_dir> <program path> <argv0> <args...>`. Returns only on failure.
pub fn enter(args: &[OsString]) -> Result<Infallible> {
    let [dir, program, argv0, args @ ..] = args else {
        bail!("internal command, not meant to be run by hand");
    };
    let (dir, program) = (Path::new(dir), Path::new(program));
    let plan = take_plan(dir)?;

    let parent_path = std::env::var_os("PATH").unwrap_or_default();
    let env = envs::build(std::env::vars_os(), &plan);
    // `[env].set` and `target.env` may add directories the parent did not have.
    let target_path = env.get(OsStr::new("PATH")).cloned().unwrap_or_default();
    let denied = deny::resolve(&plan.deny_executables, &[&parent_path, &target_path])?;

    #[cfg(target_os = "linux")]
    let program = linux::unless_denied(program, &plan, &denied)?;
    #[cfg(target_os = "linux")]
    let env = linux::isolate(&plan, dir, &denied, env)?;
    #[cfg(target_os = "macos")]
    macos::isolate(plan.port, dir, &denied)?;

    let error = Command::new(program)
        .arg0(argv0)
        .args(args)
        .env_clear()
        .envs(env)
        .exec();
    Err(util::exec_error(program, &error))
}

/// Read and delete `plan.json`; the target must not find it.
fn take_plan(dir: &Path) -> Result<Plan> {
    let path = dir.join("plan.json");
    let json = fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
    fs::remove_file(&path).with_context(|| format!("cannot delete {}", path.display()))?;
    let plan: Plan =
        serde_json::from_slice(&json).with_context(|| format!("invalid {}", path.display()))?;
    ensure!(plan.port != 0, "invalid {}: port is 0", path.display());
    Ok(plan)
}

/// What both platforms grant: everything except the network, of which only
/// `127.0.0.1:port` is left.
fn capabilities(port: u16) -> Result<CapabilitySet> {
    let caps = CapabilitySet::new()
        .allow_path("/", AccessMode::ReadWrite)?
        .proxy_only(port)
        .set_signal_mode(SignalMode::AllowAll)
        .set_process_info_mode(ProcessInfoMode::AllowAll)
        .set_ipc_mode(IpcMode::Full);
    // nono grants device ioctls (terminals!) only to paths under /dev.
    #[cfg(target_os = "linux")]
    let caps = caps.allow_path("/dev", AccessMode::ReadWrite)?;
    Ok(caps)
}
