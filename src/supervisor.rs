//! The unsandboxed half of px: owns mihomo, the temp dir and the signals, and
//! waits for the sandboxed child that becomes the target.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use anyhow::Context;

use crate::mihomo::Mihomo;
use crate::signals::{self, Interrupted, Received, Signals};
use crate::tempdir::TempDir;
use crate::types::{self, Config, Invocation, LISTEN_HOST, LoadedConfig, Outcome, Plan, Result};
use crate::{cli, lock, node, stamp, template, util};

/// Run the target behind its own mihomo. Everything is cleaned up on return.
pub fn run(invocation: Invocation, loaded: LoadedConfig) -> Result<Outcome> {
    // Before anything exists that a signal would leave behind.
    let signals = Signals::install()?;
    supervise(&invocation, &loaded, &signals).or_else(|error| {
        match error.downcast_ref::<Interrupted>() {
            Some(&Interrupted(signal)) => Ok(Outcome::Signaled(signal)),
            None => Err(error),
        }
    })
}

fn supervise(invocation: &Invocation, loaded: &LoadedConfig, signals: &Signals) -> Result<Outcome> {
    // Neither mihomo nor the target could get a profile of its own.
    #[cfg(target_os = "macos")]
    anyhow::ensure!(
        !crate::sandbox::in_kernel_sandbox(),
        "cannot run inside a sandbox: macOS gives a process only one"
    );
    let config = &loaded.config;
    let program =
        cli::resolve_program(invocation).map_err(|error| lock::explain(error, invocation))?;
    // May spawn a version manager to probe shims; run before mihomo or worker threads.
    let prepared = lock::prepare(invocation, &program);
    // px's mtime follows the target's program; `px -- <command>` has none.
    stamp::follow(prepared.program.as_slice());
    let link = node::select(invocation, config, &|name| std::env::var_os(name))?;
    let allow_tailscale = invocation.allow_tailscale.unwrap_or(config.allow_tailscale);
    let template = template::load(loaded, allow_tailscale)?;
    // Forks, so it has to come before the first thread.
    #[cfg(target_os = "linux")]
    let namespaces = isolation::namespaces(config);

    // Dropped in reverse order: mihomo ends before its directory goes away.
    let mut dir = TempDir::new()?;
    let mut mihomo = Mihomo::start(&mut dir, &link, &template, invocation.port, signals)?;
    let port = mihomo.port();

    #[cfg(target_os = "linux")]
    let isolation = isolation::Isolation::prepare(namespaces, dir.path(), port)?;
    let scheme = invocation.scheme.unwrap_or(config.scheme);
    let plan = Plan {
        port,
        proxy_url: format!("{scheme}://{LISTEN_HOST}:{port}"),
        no_proxy: config.no_proxy.clone(),
        env: config.env.clone(),
        target_env: invocation.env.clone(),
        allow_tailscale,
        allow_ssh: invocation.allow_ssh.unwrap_or(config.allow_ssh),
        deny_executables: config.deny_executables.clone(),
        mask_paths: config.mask_paths.clone(),
        unsandboxed_executables: unsandboxed_executables(invocation, config),
        restore_mounts: prepared.restore_mounts,
        #[cfg(target_os = "linux")]
        linux: Some(isolation.plan),
        #[cfg(not(target_os = "linux"))]
        linux: None,
    };
    dir.write("plan.json", &serde_json::to_vec(&plan)?)?;

    let mut command = Command::new(std::env::current_exe().context("cannot locate px itself")?);
    command
        .arg0("px")
        .arg(types::ENTER_SANDBOX)
        .arg(dir.path())
        .arg(&program)
        .arg(&invocation.argv0)
        .args(&invocation.args);
    let null = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .context("cannot open /dev/null")?;
    signals.pause(Duration::ZERO)?;

    let child = command
        .spawn()
        .context("cannot start the sandboxed child")?;
    // From here on nothing may fail: the target is running.
    let child = child.id() as i32;
    #[cfg(target_os = "linux")]
    isolation.started(child);
    for stdio in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
        // px must not keep a pipe open that the target has closed.
        // SAFETY: both descriptors are open and px itself uses neither stream from here on.
        unsafe { libc::dup2(null.as_raw_fd(), stdio) };
    }
    util::verbose(format_args!("started {} (pid {child})", program.display()));
    watch(child, &mut mihomo, signals)
}

/// The target's list replaces the config's, even when empty.
fn unsandboxed_executables(invocation: &Invocation, config: &Config) -> Vec<PathBuf> {
    invocation
        .unsandboxed_executables
        .clone()
        .unwrap_or_else(|| config.unsandboxed_executables.clone())
}

/// Wait for the target while passing on signals, stops and continues.
fn watch(target: i32, mihomo: &mut Mihomo, signals: &Signals) -> Result<Outcome> {
    // A Ctrl+C just before the spawn has reached px alone. If the child got it
    // too, the copy is harmless: it has no handlers yet.
    for signal in signals.wait(Some(Duration::ZERO)) {
        send(target, signal.number);
    }
    let mut mihomo_alive = true;
    loop {
        match poll_child(target)? {
            ChildState::Running => {}
            ChildState::Ended(outcome) => return Ok(outcome),
            ChildState::Stopped => {
                let late = signals.wait(Some(Duration::ZERO));
                // A SIGCONT that is already here was meant to end this stop;
                // nobody would send another one.
                if !late.iter().any(|signal| signal.number == libc::SIGCONT) {
                    signals::stop_self();
                }
                late.into_iter().for_each(|signal| forward(target, signal));
            }
        }
        if mihomo_alive && mihomo.has_exited() {
            mihomo_alive = false;
            util::error_line(format_args!(
                "mihomo ended unexpectedly, the target has no network any more"
            ));
        }
        #[cfg(target_os = "linux")]
        reap_orphans(target, mihomo.pid());
        for signal in signals.wait(None) {
            forward(target, signal);
        }
    }
}

fn forward(target: i32, signal: Received) {
    let already_there = match signal.number {
        // The terminal signals its whole foreground process group. A second
        // copy would break "press Ctrl+C twice to exit".
        libc::SIGINT | libc::SIGQUIT | libc::SIGTSTP => {
            // SAFETY: plain system calls.
            (unsafe { libc::getpgid(target) == libc::getpgrp() }) && signal.from_terminal()
        }
        _ => false,
    };
    if !already_there {
        send(target, signal.number);
    }
}

/// `target` is not reaped while px waits for it, so the pid cannot be reused.
fn send(target: i32, signal: i32) {
    if signal != libc::SIGCHLD {
        // SAFETY: plain system call. It fails only if the target has just ended.
        unsafe { libc::kill(target, signal) };
    }
}

enum ChildState {
    Running,
    Stopped,
    Ended(Outcome),
}

fn poll_child(pid: i32) -> Result<ChildState> {
    let mut status = 0;
    // SAFETY: `status` is a valid out pointer.
    Ok(
        match unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG | libc::WUNTRACED) } {
            -1 => return Err(io::Error::last_os_error()).context("cannot wait for the target"),
            0 => ChildState::Running,
            _ if libc::WIFSTOPPED(status) => ChildState::Stopped,
            _ if libc::WIFSIGNALED(status) => {
                ChildState::Ended(Outcome::Signaled(libc::WTERMSIG(status)))
            }
            _ => ChildState::Ended(Outcome::Exited(libc::WEXITSTATUS(status))),
        },
    )
}

/// Reap descendants of the target that px adopted as their subreaper.
#[cfg(target_os = "linux")]
fn reap_orphans(target: i32, mihomo: i32) {
    loop {
        // SAFETY: an all-zero siginfo is valid and `si_pid` is set by waitid,
        // to 0 if no child has ended. WNOWAIT leaves the child waitable.
        let pid = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let options = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
            if libc::waitid(libc::P_ALL, 0, &mut info, options) == -1 {
                return;
            }
            info.si_pid()
        };
        // The other two have owners; their SIGCHLD brings the loop back here.
        if pid == 0 || pid == target || pid == mihomo {
            return;
        }
        // SAFETY: a null status pointer is allowed; the child has ended already.
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    }
}

/// The supervisor's side of the two ways to confine the target on Linux.
#[cfg(target_os = "linux")]
mod isolation {
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::mpsc::{self, Sender};
    use std::thread;

    use anyhow::Context;

    use crate::sandbox::linux;
    use crate::types::{Config, LinuxPlan, Result};
    use crate::{bridge_host, signals, util};

    /// Whether to use namespaces: wanted and possible here.
    pub fn namespaces(config: &Config) -> bool {
        let available = config.linux_namespaces && linux::namespaces_available();
        if config.linux_namespaces && !available {
            util::verbose(format_args!(
                "unprivileged namespaces are not available, staying in those of the host"
            ));
        }
        available
    }

    pub struct Isolation {
        pub plan: LinuxPlan,
        /// The child's end of the control socket, and where its pid is awaited.
        broker: Option<(UnixStream, Sender<i32>)>,
    }

    impl Isolation {
        /// Everything that can fail happens here, before the target exists.
        pub fn prepare(namespaces: bool, dir: &Path, port: u16) -> Result<Self> {
            if namespaces {
                let listener = UnixListener::bind(dir.join("bridge.sock"))
                    .context("cannot listen on the bridge socket")?;
                spawn(move || bridge_host::serve(listener, port))?;
                return Ok(Self {
                    plan: LinuxPlan::Namespaces {
                        supervisor: std::process::id() as i32,
                    },
                    broker: None,
                });
            }

            // Orphans of the target have to stay descendants of px: under Yama
            // the broker may only inspect those.
            // SAFETY: plain system call.
            if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) } == -1 {
                return Err(io::Error::last_os_error()).context("cannot become a subreaper");
            }
            let (ours, theirs) = UnixStream::pair().context("cannot create the control socket")?;
            // The child inherits this one descriptor.
            // SAFETY: plain system call on an open descriptor.
            if unsafe { libc::fcntl(theirs.as_raw_fd(), libc::F_SETFD, 0) } == -1 {
                return Err(io::Error::last_os_error()).context("cannot share the control socket");
            }
            let (started, child) = mpsc::channel();
            spawn(move || {
                if let Ok(child) = child.recv() {
                    linux::serve_connect_broker(child, ours, port);
                }
            })?;
            Ok(Self {
                plan: LinuxPlan::Host {
                    control: theirs.as_raw_fd(),
                },
                broker: Some((theirs, started)),
            })
        }

        /// The child runs: close px's copy of its socket and start the broker.
        pub fn started(self, child: i32) {
            if let Some((theirs, started)) = self.broker {
                drop(theirs);
                // Cannot fail, the thread is waiting for exactly this.
                let _ = started.send(child);
            }
        }
    }

    fn spawn(work: impl FnOnce() + Send + 'static) -> Result<()> {
        thread::Builder::new()
            .spawn(|| {
                signals::block_in_this_thread();
                work();
            })
            .context("cannot start a thread")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};

    use super::*;
    use crate::types::Action;

    #[test]
    fn a_target_list_replaces_the_global_one_even_when_empty() {
        let config: Config = toml::from_str(
            "unsandboxed_executables = [\"/bin/ps\"]\n\
             [targets.unset]\nbin = \"a\"\n\
             [targets.own]\nbin = \"b\"\nunsandboxed_executables = [\"/usr/bin/top\"]\n\
             [targets.none]\nbin = \"c\"\nunsandboxed_executables = []\n",
        )
        .unwrap();
        let planned = |argv0: &str, args: &[&str]| {
            let args = args.iter().map(OsString::from).collect();
            match cli::route(OsStr::new(argv0), args, &config, &|_| None).unwrap() {
                Action::Run(invocation) => unsandboxed_executables(&invocation, &config),
                other => panic!("expected a program to run, not {other:?}"),
            }
        };
        let global = [PathBuf::from("/bin/ps")];
        assert_eq!(planned("unset", &[]), global);
        assert_eq!(planned("own", &[]), [PathBuf::from("/usr/bin/top")]);
        assert_eq!(planned("none", &[]), Vec::<PathBuf>::new());
        assert_eq!(planned("px", &["--", "own"]), global);
        let bare = Invocation::default();
        let none = unsandboxed_executables(&bare, &Config::default());
        assert_eq!(none, Vec::<PathBuf>::new());
    }
}
