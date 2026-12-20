//! `px __enter-sandbox`: the single-threaded child that locks itself down and
//! becomes the target. Every step either succeeds or aborts the launch.

mod deny;
#[cfg(target_os = "linux")]
pub mod linux;
// The rule generation is also compiled (and tested) on other platforms.
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(any(target_os = "macos", test))]
mod unsandboxed;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail, ensure};
use nono::{AccessMode, CapabilitySet, IpcMode, ProcessInfoMode, SignalMode};

use crate::types::{Plan, Result};
use crate::{envs, ssh, util};

type Env = BTreeMap<OsString, OsString>;

/// Whether the kernel already confines this process (`NO_NEW_PRIVS` plus a
/// seccomp filter, both set by every px sandbox). Unlike `PX_SANDBOX_ACTIVE`,
/// this cannot be spoofed or cleared through the environment, though an outer
/// non-px sandbox satisfies it too.
#[cfg(target_os = "linux")]
pub fn in_kernel_sandbox() -> bool {
    // SAFETY: both calls only read attributes of the calling thread.
    unsafe {
        libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1
            && libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0)
                == libc::SECCOMP_MODE_FILTER as libc::c_int
    }
}

/// Whether the process already has a Seatbelt profile (macOS allows only one).
/// Unlike `PX_SANDBOX_ACTIVE`, this cannot be spoofed or cleared through the
/// environment, though an outer non-px sandbox satisfies it too.
#[cfg(target_os = "macos")]
pub fn in_kernel_sandbox() -> bool {
    unsafe extern "C" {
        /// Not in any header, but exported for as long as there has been a sandbox.
        fn sandbox_check(pid: libc::pid_t, operation: *const libc::c_char, filter: i32, ...)
        -> i32;
    }
    // SAFETY: without an operation it only asks whether there is a profile.
    unsafe { sandbox_check(libc::getpid(), std::ptr::null(), 0) == 1 }
}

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
    let (env, ssh_config) = linux::isolate(&plan, dir, &denied, env)?;
    #[cfg(target_os = "macos")]
    let unsandboxed = unsandboxed::resolve(&plan.unsandboxed_executables)?;
    #[cfg(target_os = "macos")]
    let (env, ssh_config) = redirect_ssh(&plan, dir, env)?;
    #[cfg(target_os = "macos")]
    macos::isolate(plan.port, dir, &denied, &unsandboxed)?;

    let ssh_args = ssh_config.map_or_else(Vec::new, |config| ssh::args_for(program, &config));
    let error = Command::new(program)
        .arg0(argv0)
        .args(ssh_args)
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

/// Without a mount namespace ssh is given its config with `-F`, by wrappers
/// first in `PATH`, by `GIT_SSH_COMMAND` and, if it is the target itself, by
/// px. Returns the config. Before isolation: the temp dir becomes read-only.
fn redirect_ssh(plan: &Plan, dir: &Path, mut env: Env) -> Result<(Env, Option<PathBuf>)> {
    if !plan.allow_ssh {
        return Ok((env, None));
    }
    let config = ssh::config_file(dir, plan.port).context("allow_ssh")?;
    let path = env.get(OsStr::new("PATH")).cloned();
    let bin = ssh::wrappers(
        dir,
        &config,
        path.as_deref().unwrap_or(DEFAULT_PATH.as_ref()),
    )
    .context("allow_ssh")?;
    let has = |name: &str| env.contains_key(OsStr::new(name));
    if !has("GIT_SSH_COMMAND") && !has("GIT_SSH") {
        env.insert("GIT_SSH_COMMAND".into(), ssh::git_command(&config));
    }
    prepend_path(&mut env, &bin)?;
    Ok((env, Some(config)))
}

/// Without `PATH`, execvp searches these.
const DEFAULT_PATH: &str = "/bin:/usr/bin";

fn prepend_path(env: &mut Env, dir: &Path) -> Result<()> {
    // Only to reject a directory that cannot be part of a PATH.
    let mut path = std::env::join_paths([dir])?.into_vec();
    path.push(b':');
    let rest = env.remove(OsStr::new("PATH"));
    path.extend(rest.unwrap_or_else(|| DEFAULT_PATH.into()).into_vec());
    env.insert("PATH".into(), OsString::from_vec(path));
    Ok(())
}

/// What both platforms grant: everything except the network, of which nono
/// leaves `127.0.0.1:port`. Each way of isolating opens loopback TCP its own way.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tempdir::TempDir;

    #[test]
    fn ssh_is_redirected_without_overriding_git() {
        let mut plan = Plan {
            port: 1234,
            allow_ssh: true,
            ..Plan::default()
        };
        for preset in [None, Some("GIT_SSH"), Some("GIT_SSH_COMMAND")] {
            let dir = TempDir::new().unwrap();
            let mut env = Env::new();
            if let Some(name) = preset {
                env.insert(name.into(), "mine".into());
            }
            let (env, config) = redirect_ssh(&plan, dir.path(), env).unwrap();
            let config = config.unwrap();
            assert_eq!(config, dir.path().join("ssh/config"));
            let path = format!("{}:{DEFAULT_PATH}", dir.path().join("ssh/bin").display());
            assert_eq!(env[OsStr::new("PATH")], OsStr::new(&path));
            let git = env.get(OsStr::new("GIT_SSH_COMMAND"));
            match preset {
                None => assert_eq!(git, Some(&ssh::git_command(&config))),
                Some("GIT_SSH") => assert_eq!(git, None),
                Some(_) => assert_eq!(git.unwrap(), "mine"),
            }
        }
        plan.allow_ssh = false;
        let dir = TempDir::new().unwrap();
        let (env, config) = redirect_ssh(&plan, dir.path(), Env::new()).unwrap();
        assert!(env.is_empty() && config.is_none());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
