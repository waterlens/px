//! `px __bridge`: forwards `127.0.0.1:port` of the sandbox's network namespace
//! to `<temp_dir>/bridge.sock`. A process of its own, because `exec` ends all
//! threads of the process that becomes the target.

use std::convert::Infallible;
use std::ffi::{CStr, CString, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::Duration;

use anyhow::{Context, bail, ensure};

use crate::relay;
use crate::types::{BRIDGE, Result};

/// Start the forwarder. Must be called while single-threaded, before nono.
pub fn spawn(listener: OwnedFd, dir: &Path, supervisor: i32) -> io::Result<()> {
    let socket = CString::new(dir.join("bridge.sock").as_os_str().as_bytes())?;
    let supervisor = CString::new(supervisor.to_string())?;
    let name = CString::new(BRIDGE)?;
    let args = [
        c"px".as_ptr(),
        name.as_ptr(),
        socket.as_ptr(),
        supervisor.as_ptr(),
        ptr::null(),
    ];
    let null = File::options().read(true).write(true).open("/dev/null")?;
    let (mut failure, report) = io::pipe()?;

    // CLONE_PARENT makes it a sibling: a target that waits for all of its
    // children would otherwise wait for this one forever.
    // SAFETY: without CLONE_VM this is fork(2); the process is single-threaded
    // and the child only makes async-signal-safe calls.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone,
            libc::CLONE_PARENT | libc::SIGCHLD,
            0,
            0,
            0,
            0,
        )
    };
    match pid {
        ..0 => Err(io::Error::last_os_error()),
        0 => become_forwarder(
            &args,
            [listener.as_raw_fd(), null.as_raw_fd(), null.as_raw_fd()],
            report.as_raw_fd(),
        ),
        _ => {
            // `report` is close-on-exec: a successful exec reads as EOF.
            drop(report);
            let mut errno = Vec::new();
            failure.read_to_end(&mut errno)?;
            match errno.try_into() {
                Ok(errno) => Err(io::Error::from_raw_os_error(i32::from_ne_bytes(errno))),
                Err(_) => Ok(()),
            }
        }
    }
}

/// The cloned child. `stdio` are descriptors above 2.
fn become_forwarder(args: &[*const libc::c_char; 5], stdio: [RawFd; 3], report: RawFd) -> ! {
    // Survives an upgrade of px, unlike the path of the binary.
    const SELF: &CStr = c"/proc/self/exe";
    let environment: [*const libc::c_char; 1] = [ptr::null()];
    // SAFETY: async-signal-safe calls only, on live descriptors and
    // null-terminated arrays; `_exit` runs no destructors of the parent's data.
    unsafe {
        let redirected = (0..3).all(|fd| libc::dup2(stdio[fd as usize], fd) >= 0);
        // Keep nothing of the caller's open, such as the write end of a pipe.
        // A raw call: musl has no wrapper for it.
        let cloexec = libc::CLOSE_RANGE_CLOEXEC;
        if redirected && libc::syscall(libc::SYS_close_range, 3, u32::MAX, cloexec) == 0 {
            libc::execve(SELF.as_ptr(), args.as_ptr(), environment.as_ptr());
        }
        let errno = *libc::__errno_location();
        libc::write(report, (&raw const errno).cast(), size_of::<i32>());
        libc::_exit(127)
    }
}

/// `args`: `<bridge.sock> <supervisor pid>`; the listener is on fd 0.
pub fn run_bridge(args: &[OsString]) -> Result<Infallible> {
    let [socket, supervisor] = args else {
        bail!("internal command, not meant to be run by hand");
    };
    let socket = PathBuf::from(socket);
    // The caller may have started px with SIGTERM ignored, and that is inherited.
    // SAFETY: restores a default action, no handler involved.
    unsafe { libc::signal(libc::SIGTERM, libc::SIG_DFL) };
    super::die_with_supervisor()?;
    // SAFETY: cannot fail or touch memory.
    let parent = unsafe { libc::getppid() };
    ensure!(
        supervisor.to_str() == Some(&parent.to_string()),
        "the supervisor is gone"
    );
    // Out of the terminal's reach: Ctrl-C is for the target, which may go on.
    // SAFETY: no arguments. It fails only for a group leader, which is fine.
    unsafe { libc::setsid() };
    std::env::set_current_dir("/")?;

    // SAFETY: `spawn` put the listener there and nothing else here uses fd 0.
    let listener = unsafe { TcpListener::from_raw_fd(0) };
    listener.local_addr().context("fd 0 is not the listener")?;
    loop {
        match listener.accept() {
            Ok((client, _)) => {
                let socket = socket.clone();
                relay::spawn_connection(move || {
                    if let Ok(proxy) = UnixStream::connect(socket) {
                        let _ = client.set_nodelay(true);
                        relay::relay(&client, &proxy);
                    }
                });
            }
            // Out of descriptors, or the client is already gone: do not spin.
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}
