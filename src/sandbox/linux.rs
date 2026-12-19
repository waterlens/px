//! Linux isolation. Two ways, chosen by the supervisor:
//! * `Namespaces`: an empty network namespace plus bind mounts over denied
//!   executables and services; a forwarder process is the only way to mihomo;
//! * `Host`: no namespaces; Landlock and seccomp filter the host network and
//!   a thread of the supervisor judges every address.
//!
//! nono is applied in both.

mod bridge;
mod broker;
mod filter;
mod hide;
mod listeners;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, ensure};
use nono::{NamespaceProbe, NamespaceSpec, Sandbox, SeccompOpts};

use super::{Env, capabilities, deny, deny::Denied, prepend_path, redirect_ssh};
use crate::types::{LinuxPlan, Plan, Result};
use crate::{lock, ssh, util};

pub use bridge::run_bridge;
pub use broker::serve_connect_broker;

fn namespaces(port: u16) -> NamespaceSpec {
    NamespaceSpec::new()
        .network(true)
        .uts(true)
        .mounts(true)
        .loopback_bridge(port)
}

/// Whether this machine lets an unprivileged process create the namespaces.
pub fn namespaces_available() -> bool {
    // The probe binds an ephemeral port; the number only has to be valid.
    match Sandbox::probe_namespaces(&namespaces(1)) {
        Ok(NamespaceProbe::Available) => true,
        Ok(NamespaceProbe::Unavailable { stage, errno }) => {
            util::verbose(format_args!(
                "namespaces unavailable: {stage:?} failed: {}",
                io::Error::from_raw_os_error(errno)
            ));
            false
        }
        Err(error) => {
            util::verbose(format_args!("namespaces unavailable: {error}"));
            false
        }
    }
}

/// Isolate the calling process. Returns the target's environment and the
/// config to give ssh with `-F`, if there is one.
pub(super) fn isolate(
    plan: &Plan,
    dir: &Path,
    denied: &[Denied],
    env: Env,
) -> Result<(Env, Option<PathBuf>)> {
    let mode = plan.linux.context("the plan has no Linux isolation mode")?;
    let hidden = hide::paths(plan);
    let resolved = hide::resolve(&hidden, dir)?;
    match mode {
        LinuxPlan::Namespaces { supervisor } => {
            let home = env.get(OsStr::new("HOME")).map(OsString::as_os_str);
            let ssh = if plan.allow_ssh {
                ssh::mounts(dir, plan.port, home).context("allow_ssh")?
            } else {
                Vec::new()
            };
            let restore = &plan.restore_mounts;
            enter_namespaces(plan.port, dir, denied, &resolved, &ssh, restore, supervisor)?;
            Ok((env, None))
        }
        LinuxPlan::Host { control } => {
            let (env, ssh) = redirect_ssh(plan, dir, env)?;
            restrict_in_host(plan.port, &hidden, control)?;
            Ok((shim(dir, denied, env)?, ssh))
        }
    }
}

fn enter_namespaces(
    port: u16,
    dir: &Path,
    denied: &[Denied],
    hidden: &BTreeMap<PathBuf, bool>,
    ssh: &[(PathBuf, PathBuf)],
    restore: &[(PathBuf, PathBuf)],
    supervisor: i32,
) -> Result<()> {
    let empty = hide::Covers::create(dir)?;
    // SAFETY: neither call can fail or touches memory.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let listener = namespaces(port)
        .enter_raw()
        .map_err(|error| {
            let cause = io::Error::from_raw_os_error(error.errno());
            anyhow!("cannot enter namespaces: {:?}: {cause}", error.stage())
        })?
        .context("no listener in the new network namespace")?;
    // SAFETY: `enter_raw` returned a new descriptor that nothing else owns.
    let listener = unsafe { OwnedFd::from_raw_fd(listener) };

    // The user keeps their own ids. `setgroups` must be denied first.
    write_proc("setgroups", "deny")?;
    write_proc("uid_map", &format!("{uid} {uid} 1\n"))?;
    write_proc("gid_map", &format!("{gid} {gid} 1\n"))?;

    let hostname = "localhost";
    // SAFETY: pointer and length describe a live string.
    check(unsafe { libc::sethostname(hostname.as_ptr().cast(), hostname.len()) })
        .context("cannot set the hostname")?;

    mount(None, Path::new("/"), libc::MS_REC | libc::MS_PRIVATE)
        .context("cannot make the mounts private")?;
    // First, so that the others cover what they name in there as well. What
    // the copies leave out, because the user cannot read it, needs no cover.
    for (copy, path) in ssh {
        mask(copy, path).context("allow_ssh")?;
    }
    let gone = |path: &Path| {
        ssh.iter().any(|(_, covered)| path.starts_with(covered))
            && fs::symlink_metadata(path).is_err()
    };
    // Bind-mount each locked binary read-only over its stub (and over itself)
    // so the target sees the real binary and cannot modify it at either path
    // (hard links elsewhere stay writable). Done before denied and hidden
    // masks so those still win if they overlap.
    for (orig, locked) in restore.iter().filter(|(_, locked)| !gone(locked)) {
        // Re-verify in case `px unlock` or an upgrade ran after planning.
        if lock::locked_pair(locked).is_some_and(|(now, _)| now == *orig) {
            mask(orig, locked)?;
            mask(orig, orig)?;
        }
    }
    let denied: BTreeSet<&Path> = denied.iter().map(|denied| denied.real.as_path()).collect();
    for path in denied.into_iter().filter(|path| !gone(path)) {
        mask(deny::blocker()?, path)?;
    }
    // After the executables, which may be inside.
    for (path, is_dir) in hidden.iter().filter(|(path, _)| !gone(path)) {
        mask(if *is_dir { &empty.dir } else { &empty.file }, path)?;
    }
    // mihomo reads its configuration and the node again when told to.
    mask(dir, dir)?;

    bridge::spawn(listener, dir, supervisor).context("cannot start the proxy forwarder")?;
    drop_capabilities().context("cannot drop capabilities")?;
    die_with_supervisor()?;
    // SAFETY: cannot fail or touch memory.
    ensure!(
        unsafe { libc::getppid() } == supervisor,
        "the supervisor is gone"
    );

    // Nothing in here but loopback, the forwarder and what the target opens
    // itself: no Landlock rules for TCP, whatever the kernel, and no static
    // socket filter either, whose netlink ban breaks `getifaddrs`. UDP has
    // nowhere to go.
    Sandbox::apply_seccomp(
        &capabilities(port)?,
        SeccompOpts::external_tcp().with_vsock_denied(),
    )?;
    Ok(())
}

/// The temp dir stays writable here: Landlock cannot take it out of the grant
/// for `/`, and there is no mount namespace. Only the supervisor can keep mihomo
/// from picking up changed files. Nor can `hidden` files be hidden: the broker
/// refuses to connect to these sockets, and to those in these directories.
fn restrict_in_host(port: u16, hidden: &[PathBuf], control: i32) -> Result<()> {
    // SAFETY: only queries the descriptor table.
    let open = unsafe { libc::fcntl(control, libc::F_GETFD) } >= 0;
    ensure!(control > 2 && open, "invalid control descriptor {control}");
    // SAFETY: it is open, inherited for this purpose, and nothing else owns it.
    let control = unsafe { OwnedFd::from_raw_fd(control) };

    // If the supervisor was gone before this, the handshake below gets an EOF.
    die_with_supervisor()?;
    // Landlock does not look at addresses, so whatever this returns, the filter
    // that does is always installed on top.
    Sandbox::apply_seccomp(&capabilities(port)?, SeccompOpts::network_baseline())?;
    let filter = filter::install().context("cannot install the connection filter")?;

    // sendmsg, and with it SCM_RIGHTS, now waits for a broker that has no
    // descriptor yet. `File` uses write(2) and read(2), which are not trapped.
    let mut control = File::from(control);
    let message = broker::handover(filter.as_raw_fd(), hidden)?;
    control
        .write_all(&message)
        .and_then(|()| control.read_exact(&mut [0u8; 1]))
        .context("the supervisor did not take over the connection filter")
    // `filter` is closed here: the target must not be able to answer for itself.
}

/// What to execute: `program`, or the blocker if it is denied. The other kinds
/// of isolation block the target by themselves, the `PATH` mask comes too late.
pub(super) fn unless_denied<'a>(
    program: &'a Path,
    plan: &Plan,
    denied: &[Denied],
) -> Result<&'a Path> {
    let host = matches!(plan.linux, Some(LinuxPlan::Host { .. }));
    let is_denied = |real: &Path| denied.iter().any(|denied| denied.real == real);
    // If it does not resolve, executing it fails just as well.
    if host && program.canonicalize().is_ok_and(|real| is_denied(&real)) {
        return deny::blocker();
    }
    Ok(program)
}

/// Fallback for bind mounts: put links to the blocker first in `PATH`.
fn shim(dir: &Path, denied: &[Denied], mut env: Env) -> Result<Env> {
    let names: BTreeSet<_> = denied
        .iter()
        .flat_map(|denied| [&denied.path, &denied.real])
        .filter_map(|path| path.file_name())
        .collect();
    if names.is_empty() {
        return Ok(env);
    }
    let shim = dir.join("shim");
    fs::create_dir(&shim).with_context(|| format!("cannot create {}", shim.display()))?;
    for name in names {
        let link = shim.join(name);
        symlink(deny::blocker()?, &link)
            .with_context(|| format!("cannot create {}", link.display()))?;
    }
    // Before the ssh wrappers: a denied ssh stays denied.
    prepend_path(&mut env, &shim)?;
    Ok(env)
}

/// Cover `target` with `source`, read-only, for this mount namespace. With the
/// same path twice it just becomes read-only.
fn mask(source: &Path, target: &Path) -> Result<()> {
    // Not a remount: in a user namespace that must repeat the locked
    // nosuid/nodev/noexec/atime flags, while this call only adds one.
    #[repr(C)]
    struct MountAttr {
        set: u64,
        clear: u64,
        propagation: u64,
        userns_fd: u64,
    }
    const MOUNT_ATTR_RDONLY: u64 = 1;
    let read_only = MountAttr {
        set: MOUNT_ATTR_RDONLY,
        clear: 0,
        propagation: 0,
        userns_fd: 0,
    };
    mount(Some(source), target, libc::MS_BIND)
        .and_then(|()| {
            let path = CString::new(target.as_os_str().as_bytes())?;
            // SAFETY: both pointers are live and the size matches the struct.
            check(unsafe {
                libc::syscall(
                    libc::SYS_mount_setattr,
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    0,
                    &raw const read_only,
                    size_of::<MountAttr>(),
                )
            })
        })
        .with_context(|| format!("cannot cover {}", target.display()))
}

fn mount(source: Option<&Path>, target: &Path, flags: libc::c_ulong) -> io::Result<()> {
    let source = CString::new(source.map_or(&b"none"[..], |path| path.as_os_str().as_bytes()))?;
    let target = CString::new(target.as_os_str().as_bytes())?;
    // SAFETY: the strings outlive the call; type and data may be null here.
    check(unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    })
}

fn write_proc(name: &str, content: &str) -> Result<()> {
    let path = format!("/proc/self/{name}");
    File::options()
        .write(true)
        .open(&path)
        .and_then(|mut file| file.write_all(content.as_bytes()))
        .with_context(|| format!("cannot write {path}"))
}

/// `exec` does this for everybody but root.
fn drop_capabilities() -> io::Result<()> {
    const VERSION_3: u32 = 0x2008_0522;
    let header: [u32; 2] = [VERSION_3, 0];
    let none = [0u32; 6];
    // SAFETY: version 3 reads a two-word header and two three-word sets.
    check(unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), none.as_ptr()) })
}

fn die_with_supervisor() -> Result<()> {
    // SAFETY: scalar arguments only.
    check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) })
        .context("cannot tie the process to the supervisor")
}

fn check(result: impl Into<i64>) -> io::Result<()> {
    if result.into() < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
