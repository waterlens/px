//! Runs `<manager> which <name>` in a no-network sandbox: a version manager
//! (or multi-call binary) may itself be a program px is meant to confine.

use std::ffi::OsStr;
use std::io::{self, ErrorKind, Read};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::fd::{FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

/// Upper bound on stdout bytes; anything larger is not a single path.
const ANSWER_MAX: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// Clean exit with at most [`ANSWER_MAX`] bytes on stdout.
    Said(Vec<u8>),
    /// Non-zero exit, output over [`ANSWER_MAX`], or failure to sandbox or spawn.
    Failed,
    /// Timed out and killed with `SIGKILL`.
    Stopped,
    /// Killed because px received a termination signal while waiting.
    Interrupted,
}

/// Run `<manager> which <name>` with `PATH` set to `path`, sandboxed and
/// bounded by `limit`. Must run before the supervisor spawns threads.
pub fn ask(manager: &Path, name: &OsStr, path: &OsStr, limit: Duration) -> Answer {
    let Ok(mut command) = confined(manager) else {
        return Answer::Failed;
    };
    let Ok(waitable) = Waitable::new() else {
        return Answer::Failed;
    };
    let held = Held::new();
    let before = held.before;
    command
        .arg("which")
        .arg(name)
        .env("PATH", path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // Put the probe in its own process group so timeout/interrupt kills
        // descendants too, and detach it from terminal signals.
        .process_group(0);
    // SAFETY: `pthread_sigmask` is async-signal-safe; restores the pre-`Held`
    // signal mask so the child does not inherit blocked termination signals.
    unsafe {
        command.pre_exec(move || {
            match libc::pthread_sigmask(libc::SIG_SETMASK, &before, std::ptr::null_mut()) {
                0 => Ok(()),
                error => Err(io::Error::from_raw_os_error(error)),
            }
        });
    }
    let Ok(mut child) = command.spawn() else {
        return Answer::Failed;
    };
    let ended = collect(&mut child, limit, &held);
    // Also after an answer: what the manager left running goes with it. The
    // manager may have left its group, and `wait` would then outlast `limit`.
    if !matches!(ended, Ended::Gone) {
        // SAFETY: the child is not reaped yet (`exited` only looks, `waitable`
        // keeps the kernel from reaping it, and no other thread waits), so its
        // PID, also the ID of the group it was put in, cannot have been recycled.
        unsafe {
            let pid = child.id() as libc::pid_t;
            libc::kill(-pid, libc::SIGKILL);
            libc::kill(pid, libc::SIGKILL);
        }
    }
    let status = child.wait();
    drop(waitable);
    // Unblocking delivers any pending termination signal to this thread now.
    drop(held);
    match (ended, status) {
        (Ended::Interrupted, _) => Answer::Interrupted,
        (Ended::Late, _) => Answer::Stopped,
        (Ended::Exited(answer), Ok(status)) if status.success() && answer.len() <= ANSWER_MAX => {
            Answer::Said(answer)
        }
        _ => Answer::Failed,
    }
}

/// Termination signals blocked on the calling thread while a probe runs.
/// Because the probe runs in its own process group, terminal signals reach px
/// first; blocking them lets px kill the probe group before unblocking.
/// Signals set to `SIG_IGN` are left untouched.
struct Held {
    watched: libc::sigset_t,
    before: libc::sigset_t,
}

impl Held {
    const SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

    fn new() -> Self {
        let empty = || {
            let mut set = MaybeUninit::uninit();
            // SAFETY: `sigemptyset` initializes `set`.
            unsafe { libc::sigemptyset(set.as_mut_ptr()) };
            // SAFETY: initialized by `sigemptyset` above.
            unsafe { set.assume_init() }
        };
        let (mut watched, mut before) = (empty(), empty());
        // SAFETY: all pointers reference valid local `sigset_t` and `sigaction` values.
        unsafe {
            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut before);
            for signal in Self::SIGNALS {
                let mut action: libc::sigaction = std::mem::zeroed();
                let ignored = libc::sigaction(signal, std::ptr::null(), &mut action) != 0
                    || action.sa_sigaction == libc::SIG_IGN;
                if !ignored && libc::sigismember(&before, signal) == 0 {
                    libc::sigaddset(&mut watched, signal);
                }
            }
            libc::pthread_sigmask(libc::SIG_BLOCK, &watched, std::ptr::null_mut());
        }
        Self { watched, before }
    }

    /// Whether any blocked termination signal is now pending.
    fn arrived(&self) -> bool {
        let mut pending = MaybeUninit::uninit();
        // SAFETY: `sigpending` initializes `pending` when it returns 0.
        let pending = match unsafe { libc::sigpending(pending.as_mut_ptr()) } {
            0 => unsafe { pending.assume_init() },
            _ => return false,
        };
        let member = |set: &libc::sigset_t, signal| unsafe { libc::sigismember(set, signal) } == 1;
        Self::SIGNALS
            .into_iter()
            .any(|signal| member(&self.watched, signal) && member(&pending, signal))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // SAFETY: `self.before` was initialized by `pthread_sigmask` in `Held::new`.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.before, std::ptr::null_mut()) };
    }
}

/// `SIGCHLD` neither ignored nor with `SA_NOCLDWAIT` while a probe runs, as
/// inherited from a parent that reaps automatically: the kernel would then
/// reap the probe at once, and px would signal a PID that may be free. The
/// inherited action is put back on drop.
struct Waitable {
    before: Option<libc::sigaction>,
}

impl Waitable {
    fn new() -> io::Result<Self> {
        // SAFETY: a zeroed `sigaction` is valid; a null new action only queries.
        let before = unsafe {
            let mut before: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut before) != 0 {
                return Err(io::Error::last_os_error());
            }
            before
        };
        let ignored = before.sa_sigaction == libc::SIG_IGN;
        if !ignored && before.sa_flags & libc::SA_NOCLDWAIT == 0 {
            return Ok(Self { before: None });
        }
        let mut action = before;
        action.sa_flags &= !libc::SA_NOCLDWAIT;
        if ignored {
            action.sa_sigaction = libc::SIG_DFL;
        }
        // SAFETY: `action` is a valid `sigaction` copied from the current one.
        if unsafe { libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            before: Some(before),
        })
    }
}

impl Drop for Waitable {
    fn drop(&mut self) {
        if let Some(before) = &self.before {
            // SAFETY: `before` is the action `sigaction` returned in `Waitable::new`.
            unsafe { libc::sigaction(libc::SIGCHLD, before, std::ptr::null_mut()) };
        }
    }
}

/// Prepare `Command` for `manager` with `PR_SET_NO_NEW_PRIVS`, a Landlock
/// domain, and a seccomp filter refusing sockets and access to other
/// processes. Fails if any of them cannot be installed.
#[cfg(target_os = "linux")]
fn confined(manager: &Path) -> io::Result<Command> {
    let Some(native) = NATIVE else {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "no seccomp filter for this architecture",
        ));
    };
    // Prepare before `fork`: `pre_exec` must not allocate.
    let (filter, end, domain) = (refusals(native), descriptors_end(), domain()?);
    let mut command = Command::new(manager);
    // SAFETY: the `pre_exec` closure runs only async-signal-safe syscalls on pre-allocated data.
    unsafe {
        command.pre_exec(move || {
            inherit_nothing(end)?;
            let program = libc::sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_ptr().cast_mut(),
            };
            let no = libc::c_ulong::from(0u8);
            let restrict = |domain: &OwnedFd| {
                libc::syscall(libc::SYS_landlock_restrict_self, domain.as_raw_fd(), no)
            };
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || restrict(&domain) != 0
                || libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    0,
                    &raw const program,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(command)
}

/// Build a Landlock ruleset for the probe. Entering its own Landlock domain
/// blocks cross-process access to outside processes (`ptrace`, `/proc/<pid>/mem`,
/// `process_vm_*`, `pidfd_getfd`), while allowing `EXECUTE` beneath `/` leaves
/// normal `which` reads and execs unrestricted. Fails without Landlock: the
/// seccomp filter alone leaves `/proc/<pid>/mem` open.
#[cfg(target_os = "linux")]
fn domain() -> io::Result<OwnedFd> {
    const EXECUTE: u64 = 1;
    const PATH_BENEATH: libc::c_ulong = 1;
    #[repr(C, packed)]
    struct PathBeneath {
        allowed_access: u64,
        parent_fd: i32,
    }
    let no = libc::c_ulong::from(0u8);
    // ABI v1 `struct landlock_ruleset_attr` is a single `u64` (`handled_access_fs`).
    let handled = EXECUTE;
    let size = size_of::<u64>();
    // SAFETY: `handled` is a valid `u64` matching `landlock_ruleset_attr` v1 (`size`).
    let ruleset = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const handled,
            size,
            no,
        )
    };
    if ruleset < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `SYS_landlock_create_ruleset` returned a fresh file descriptor.
    let ruleset = unsafe { OwnedFd::from_raw_fd(ruleset as libc::c_int) };
    // `O_PATH` requires no read permission on `/`; `std` sets `O_CLOEXEC`.
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open("/")?;
    let rule = PathBeneath {
        allowed_access: EXECUTE,
        parent_fd: root.as_raw_fd(),
    };
    let fd = ruleset.as_raw_fd();
    // SAFETY: `rule` matches the kernel's `landlock_path_beneath_attr` layout.
    match unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            fd,
            PATH_BENEATH,
            &raw const rule,
            no,
        )
    } {
        0 => Ok(ruleset),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Syscalls denied to the probe: creating sockets or extracting them from
/// another process owned by the same user.
#[cfg(target_os = "linux")]
const REFUSED: [libc::c_long; 6] = [
    libc::SYS_socket,
    libc::SYS_io_uring_setup,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_getfd,
];

/// Native `AUDIT_ARCH_*` constant; the probe is not run on other architectures.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const NATIVE: Option<u32> = Some(0xc000_003e);
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const NATIVE: Option<u32> = Some(0xc000_00b7);
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
const NATIVE: Option<u32> = None;
/// The x32 syscall bit.
#[cfg(target_os = "linux")]
const X32: u32 = 0x4000_0000;

/// Classic BPF seccomp filter returning `EPERM` for [`REFUSED`] syscalls and
/// for any ABI other than `native` (such as i386 `socketcall` or x32 on x86_64).
#[cfg(target_os = "linux")]
fn refusals(native: u32) -> [libc::sock_filter; REFUSED.len() + 7] {
    // Byte offsets in `struct seccomp_data`.
    const NR: u32 = 0;
    const ARCH: u32 = 4;
    let insn = |code: u32, jt: usize, k| libc::sock_filter {
        code: code as u16,
        jt: jt as u8,
        jf: 0,
        k,
    };
    let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    let equal = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
    let set = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
    let ret = libc::BPF_RET | libc::BPF_K;
    let refuse = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    // `jt` is the jump offset on match: `filter[REFUSED.len() + 5]` allows,
    // and `filter[REFUSED.len() + 6]` refuses.
    let mut filter = [insn(ret, 0, refuse); REFUSED.len() + 7];
    filter[..5].copy_from_slice(&[
        insn(load, 0, ARCH),
        insn(equal, 1, native),
        insn(ret, 0, refuse),
        insn(load, 0, NR),
        insn(set, REFUSED.len() + 1, X32),
    ]);
    for (index, number) in REFUSED.iter().enumerate() {
        filter[5 + index] = insn(equal, REFUSED.len() - index, *number as u32);
    }
    filter[REFUSED.len() + 5] = insn(ret, 0, libc::SECCOMP_RET_ALLOW);
    filter
}

/// Seatbelt profile denying network access and IPC services that could spawn
/// processes or make requests outside the profile. Mirrors the denials in
/// `sandbox::macos::rules`; keep both in sync.
#[cfg(target_os = "macos")]
const PROFILE: &str = "(version 1)(allow default)(deny network*)\
    (deny mach-lookup (global-name \"com.apple.dnssd.service\"))\
    (deny mach-lookup (global-name \"com.apple.nsurlsessiond\"))\
    (deny job-creation)(deny lsopen)(deny appleevent-send)";

/// Run `manager` under `sandbox-exec` with [`PROFILE`].
#[cfg(target_os = "macos")]
fn confined(manager: &Path) -> io::Result<Command> {
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.arg("-p").arg(PROFILE).arg("--").arg(manager);
    let end = descriptors_end();
    // SAFETY: `inherit_nothing` runs only async-signal-safe syscalls.
    unsafe { command.pre_exec(move || inherit_nothing(end)) };
    Ok(command)
}

/// Exclusive upper bound on currently open file descriptors. Because `std`
/// opens descriptors with `CLOEXEC`, scanning `/dev/fd` in the parent bounds
/// what the child could inherit and keeps the fallback `pre_exec` loop short.
fn descriptors_end() -> Option<libc::c_int> {
    let entries = std::fs::read_dir("/dev/fd").ok()?;
    let numbers = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    numbers.max().map(|highest: libc::c_int| highest + 1)
}

/// Mark all descriptors `>= 3` close-on-exec in the child so the probe cannot
/// write to a socket px inherited from its parent. (`std`'s internal exec-error
/// pipe already has `CLOEXEC`.)
fn inherit_nothing(end: Option<libc::c_int>) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let (first, last): (libc::c_ulong, libc::c_ulong) = (3, libc::c_uint::MAX.into());
        let flags = libc::c_ulong::from(libc::CLOSE_RANGE_CLOEXEC);
        // SAFETY: async-signal-safe syscall (Linux 5.11+; falls back to the loop below).
        if unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) } == 0 {
            return Ok(());
        }
    }
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` and `fcntl` are async-signal-safe and touch only `limit` and fd numbers.
    unsafe {
        let end = match end {
            Some(end) => end,
            None if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 => {
                // Cap the fallback loop if `RLIMIT_NOFILE` is huge or unlimited.
                limit.rlim_cur.min(1 << 16) as libc::c_int
            }
            None => return Err(io::Error::last_os_error()),
        };
        // Unopen descriptors fail harmlessly with `EBADF`.
        for fd in 3..end {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }
    Ok(())
}

enum Ended {
    Exited(Vec<u8>),
    Late,
    Interrupted,
    /// Reaped by someone else: its PID may be free.
    Gone,
}

/// Read the child's stdout until exit, `limit` expiry, or a pending signal in `held`.
fn collect(child: &mut Child, limit: Duration, held: &Held) -> Ended {
    let deadline = Instant::now() + limit;
    let mut stdout = child.stdout.take();
    if let Some(pipe) = &stdout {
        // SAFETY: `pipe` is a valid open file descriptor.
        unsafe {
            let flags = libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let mut answer = Vec::new();
    loop {
        if let Some(pipe) = &mut stdout
            && !drain(pipe, &mut answer)
        {
            stdout = None;
        }
        match exited(child) {
            Ok(true) => {
                if let Some(pipe) = &mut stdout {
                    drain(pipe, &mut answer);
                }
                return Ended::Exited(answer);
            }
            Ok(false) => {}
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => return Ended::Gone,
            Err(_) => return Ended::Late,
        }
        if held.arrived() {
            return Ended::Interrupted;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ended::Late;
        }
        match &stdout {
            Some(pipe) => {
                let mut pollfd = libc::pollfd {
                    fd: pipe.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let wait = left.min(Duration::from_millis(10)).as_millis() as libc::c_int;
                // SAFETY: `pollfd` points to a single valid stack entry.
                unsafe { libc::poll(&mut pollfd, 1, wait.max(1)) };
            }
            None => std::thread::sleep(left.min(Duration::from_millis(5))),
        }
    }
}

/// Whether `child` has exited, without reaping it: until `wait` its PID
/// stays its process group's ID, so the group can still be killed safely.
fn exited(child: &Child) -> io::Result<bool> {
    // SAFETY: a zeroed `siginfo_t` is valid, and `waitid` only writes to it.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: `info` is a valid `siginfo_t`; with `WNOHANG` and nothing to
    // report, `si_signo` stays 0.
    match unsafe { libc::waitid(libc::P_PID, child.id() as libc::id_t, &mut info, flags) } {
        0 => Ok(info.si_signo != 0),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Drain available bytes from `pipe`. Returns `false` on EOF or once output
/// exceeds [`ANSWER_MAX`] (closing the pipe so a runaway writer gets `EPIPE`).
fn drain(pipe: &mut ChildStdout, answer: &mut Vec<u8>) -> bool {
    let mut buffer = [0u8; 1024];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => return false,
            Ok(length) => {
                answer.extend_from_slice(&buffer[..length]);
                if answer.len() > ANSWER_MAX {
                    return false;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return error.kind() == ErrorKind::WouldBlock,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    use super::*;
    use crate::lock::testing::write_program;
    use crate::tempdir::TempDir;

    #[test]
    fn a_manager_that_does_not_end_is_stopped() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        let path = OsStr::new("/usr/bin:/bin");
        let ask = |manager: &str, limit| ask(&at(manager), OsStr::new("tool"), path, limit);
        write_program(&at("hangs"), "#!/bin/sh\nexec sleep 30\n");
        let started = Instant::now();
        assert_eq!(ask("hangs", Duration::from_millis(200)), Answer::Stopped);
        assert!(started.elapsed() < Duration::from_secs(3));

        // Output beyond `ANSWER_MAX` fails early without waiting for the timeout.
        write_program(&at("chatty"), "#!/bin/sh\nwhile :; do echo /bin/sh; done\n");
        let started = Instant::now();
        assert_eq!(ask("chatty", Duration::from_secs(20)), Answer::Failed);
        assert!(started.elapsed() < Duration::from_secs(10));

        write_program(&at("failing"), "#!/bin/sh\necho /bin/sh; exit 1\n");
        assert_eq!(ask("failing", Duration::from_secs(5)), Answer::Failed);
        write_program(&at("quick"), "#!/bin/sh\necho \"$1 $2\"\n");
        let said = Answer::Said(b"which tool\n".to_vec());
        assert_eq!(ask("quick", Duration::from_secs(5)), said);
        assert_eq!(ask("missing", Duration::from_secs(5)), Answer::Failed);
    }

    /// Write a manager that starts a child holding the FIFO `alive` open, then
    /// runs `rest`. Returns the manager and the FIFO's read end.
    fn parent(dir: &Path, rest: &str) -> (PathBuf, fs::File) {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        let alive = dir.join("alive");
        let fifo = std::ffi::CString::new(alive.as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo` is a live, NUL-terminated C string.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        // Reading first lets the manager open it for writing without blocking.
        let reader = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&alive)
            .unwrap();
        let script = format!(
            "#!/bin/sh\nexec 3> '{}'\n/bin/sleep 30 &\nexec 3>&-\n: > '{}'\n{rest}",
            alive.display(),
            dir.join("started").display()
        );
        write_program(&dir.join("manager"), &script);
        (dir.join("manager"), reader)
    }

    /// Wait until no process holds `alive` open for writing any more (dead,
    /// even if nobody has reaped it).
    #[track_caller]
    fn gone(dir: &Path, mut alive: fs::File) {
        assert!(dir.join("started").exists(), "the manager did not start");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match alive.read(&mut [0u8; 1]) {
                Ok(0) => return,
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) => panic!("cannot read {}: {error}", dir.display()),
            }
            assert!(Instant::now() < deadline, "the manager's child lived on");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_manager_stopped_at_the_limit_takes_what_it_started_along() {
        let dir = TempDir::new().unwrap();
        let (manager, alive) = parent(dir.path(), "exec /bin/sleep 30\n");
        let path = OsStr::new("/usr/bin:/bin");
        // Long enough for `sandbox-exec` and `sh` to start the child first.
        let limit = Duration::from_secs(3);
        let answer = ask(&manager, OsStr::new("tool"), path, limit);
        assert_eq!(answer, Answer::Stopped);
        gone(dir.path(), alive);
    }

    #[test]
    fn what_a_manager_started_goes_once_it_has_answered() {
        let dir = TempDir::new().unwrap();
        let (manager, alive) = parent(dir.path(), "echo /answer\n");
        let path = OsStr::new("/usr/bin:/bin");
        let answer = ask(&manager, OsStr::new("tool"), path, Duration::from_secs(30));
        assert_eq!(answer, Answer::Said(b"/answer\n".to_vec()));
        gone(dir.path(), alive);
    }

    /// Terminal `SIGINT` reaches px rather than the probe's process group; px
    /// kills the probe group before unblocking and delivering the signal.
    #[test]
    fn a_signal_stops_the_probe_first_and_then_arrives() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static ARRIVED: AtomicBool = AtomicBool::new(false);
        extern "C" fn note(_: libc::c_int) {
            ARRIVED.store(true, Ordering::SeqCst);
        }
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        let script = format!(
            "#!/bin/sh\n(/bin/sleep 1; : > '{1}') &\necho $$ > '{0}.new'\n\
             mv '{0}.new' '{0}'\nexec /bin/sleep 30\n",
            at("pid").display(),
            at("marker").display()
        );
        write_program(&at("manager"), &script);
        // Install a recording handler like the supervisor's.
        // SAFETY: zeroed `sigaction` is valid and `note` performs only an atomic store.
        let previous = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = note as extern "C" fn(libc::c_int) as libc::sighandler_t;
            let mut previous: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGINT, &action, &mut previous);
            previous
        };
        // Signal only this thread; other test threads do not have `SIGINT` blocked.
        // SAFETY: `pthread_self` cannot fail.
        let this = unsafe { libc::pthread_self() } as usize;
        let pid = at("pid");
        let sender = std::thread::spawn(move || {
            // Signal once the manager runs (`sandbox-exec` alone takes 0.3 s on macOS).
            let deadline = Instant::now() + Duration::from_secs(20);
            while !pid.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            // SAFETY: `this` remains alive inside `ask` until `sender.join()` below.
            unsafe { libc::pthread_kill(this as libc::pthread_t, libc::SIGINT) };
        });
        let started = Instant::now();
        let path = OsStr::new("/usr/bin:/bin");
        let answer = ask(
            &at("manager"),
            OsStr::new("tool"),
            path,
            Duration::from_secs(30),
        );
        let took = started.elapsed();
        sender.join().unwrap();
        let arrived = ARRIVED.load(Ordering::SeqCst);
        // SAFETY: restores the previous `sigaction` captured above.
        unsafe { libc::sigaction(libc::SIGINT, &previous, std::ptr::null_mut()) };
        assert_eq!(answer, Answer::Interrupted);
        assert!(took < Duration::from_secs(3), "{took:?}");
        assert!(arrived, "the signal did not arrive once the probe was over");
        let pid: libc::pid_t = fs::read_to_string(at("pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // SAFETY: signal 0 checks whether `pid` still exists after reaping.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!at("marker").exists(), "the manager's own child lived on");
    }

    #[test]
    fn a_manager_cannot_use_a_socket_px_inherited() {
        use std::io::Read;
        use std::os::fd::AsRawFd;

        let dir = TempDir::new().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        // Clear `FD_CLOEXEC` to simulate a socket leaked across `exec` into px.
        let fd = client.as_raw_fd();
        // SAFETY: `fd` is an open socket owned by `client`.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
        // Run the helper binary directly (`sh` itself may open extra fds at `fd`).
        let report = dir.path().join("report");
        let script = format!(
            "#!/bin/sh\nPX_PROBE_INHERITED={fd} PX_PROBE_REPORT='{}' '{}' \
             --exact lock::probe::tests::write_inherited --ignored >/dev/null 2>&1\n\
             echo /answer\n",
            report.display(),
            std::env::current_exe().unwrap().display(),
        );
        write_program(&dir.path().join("manager"), &script);
        let path = OsStr::new("/usr/bin:/bin");
        let limit = Duration::from_secs(30);
        let answer = ask(&dir.path().join("manager"), OsStr::new("tool"), path, limit);
        drop(client);
        assert_eq!(answer, Answer::Said(b"/answer\n".to_vec()));
        assert_eq!(fs::read_to_string(&report).unwrap(), "closed\n");
        let mut received = Vec::new();
        let _ = server.read_to_end(&mut received);
        assert_eq!(String::from_utf8_lossy(&received), "");
    }

    /// Child helper for `a_manager_cannot_use_a_socket_px_inherited`: checks
    /// whether inherited `fd` is still an open writable socket.
    #[test]
    #[ignore = "run by a_manager_cannot_use_a_socket_px_inherited"]
    fn write_inherited() {
        let Ok(report) = std::env::var("PX_PROBE_REPORT") else {
            return;
        };
        let fd: libc::c_int = std::env::var("PX_PROBE_INHERITED")
            .unwrap()
            .parse()
            .unwrap();
        let line = b"from the probe\n";
        // SAFETY: `meta` and `line` are valid buffers for `fstat` and `write`.
        let written = unsafe {
            let mut meta: libc::stat = std::mem::zeroed();
            libc::fstat(fd, &mut meta) == 0
                && meta.st_mode & libc::S_IFMT == libc::S_IFSOCK
                && libc::write(fd, line.as_ptr().cast(), line.len()) > 0
        };
        let outcome = if written { "written" } else { "closed" };
        fs::write(report, format!("{outcome}\n")).unwrap();
    }

    #[test]
    fn a_manager_that_leaves_its_group_is_stopped_at_the_limit() {
        let dir = TempDir::new().unwrap();
        let report = dir.path().join("report");
        let script = format!(
            "#!/bin/sh\nexport PX_PROBE_REPORT='{}'\nexec '{}' --exact \
             lock::probe::tests::leave_the_group --ignored >/dev/null 2>&1\n",
            report.display(),
            std::env::current_exe().unwrap().display(),
        );
        write_program(&dir.path().join("manager"), &script);
        let path = OsStr::new("/usr/bin:/bin");
        // Long enough for `sandbox-exec` and the helper to start and move.
        let limit = Duration::from_secs(3);
        let started = Instant::now();
        let answer = ask(&dir.path().join("manager"), OsStr::new("tool"), path, limit);
        let took = started.elapsed();
        assert_eq!(answer, Answer::Stopped);
        assert_eq!(fs::read_to_string(&report).unwrap(), "moved\n");
        assert!(took < limit + Duration::from_secs(5), "{took:?}");
    }

    /// Child helper for `a_manager_that_leaves_its_group_is_stopped_at_the_limit`:
    /// moves into its parent's process group, then sleeps.
    #[test]
    #[ignore = "run by a_manager_that_leaves_its_group_is_stopped_at_the_limit"]
    fn leave_the_group() {
        let Ok(report) = std::env::var("PX_PROBE_REPORT") else {
            return;
        };
        // SAFETY: `getppid`, `getpgid` and `setpgid` only take and return IDs.
        let moved = unsafe { libc::setpgid(0, libc::getpgid(libc::getppid())) } == 0;
        let outcome = if moved { "moved" } else { "stayed" };
        fs::write(report, format!("{outcome}\n")).unwrap();
        std::thread::sleep(Duration::from_secs(30));
    }

    /// A parent that reaps automatically leaves `SIGCHLD` ignored or with
    /// `SA_NOCLDWAIT`; a child process imitates it for `ask`.
    #[test]
    fn a_manager_answers_whatever_px_inherited_for_sigchld() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        write_program(&at("manager"), "#!/bin/sh\necho /answer\n");
        for how in ["ignore", "nocldwait"] {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "lock::probe::tests::ask_with_sigchld",
                    "--ignored",
                ])
                .env("PX_PROBE_MANAGER", at("manager"))
                .env("PX_PROBE_REPORT", at("report"))
                .env("PX_PROBE_SIGCHLD", how)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "{how}");
            let said = format!("{:?}\n{how}\n", Answer::Said(b"/answer\n".to_vec()));
            assert_eq!(fs::read_to_string(at("report")).unwrap(), said);
        }
    }

    /// Child helper for `a_manager_answers_whatever_px_inherited_for_sigchld`:
    /// sets `SIGCHLD` as `PX_PROBE_SIGCHLD` says, asks, and reports the answer
    /// and the `SIGCHLD` action left behind.
    #[test]
    #[ignore = "run by a_manager_answers_whatever_px_inherited_for_sigchld"]
    fn ask_with_sigchld() {
        let Ok(report) = std::env::var("PX_PROBE_REPORT") else {
            return;
        };
        let how = std::env::var("PX_PROBE_SIGCHLD").unwrap();
        // SAFETY: a zeroed `sigaction` is valid; this process runs only this test.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = match how.as_str() {
                "ignore" => libc::SIG_IGN,
                _ => libc::SIG_DFL,
            };
            if how == "nocldwait" {
                action.sa_flags = libc::SA_NOCLDWAIT;
            }
            assert_eq!(
                libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()),
                0
            );
        }
        let manager = std::env::var_os("PX_PROBE_MANAGER").unwrap();
        let path = OsStr::new("/usr/bin:/bin");
        let answer = ask(
            Path::new(&manager),
            OsStr::new("tool"),
            path,
            Duration::from_secs(10),
        );
        // SAFETY: a zeroed `sigaction` is valid; a null new action only queries.
        let after = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action);
            action
        };
        let after = match () {
            _ if after.sa_sigaction == libc::SIG_IGN => "ignore",
            _ if after.sa_flags & libc::SA_NOCLDWAIT != 0 => "nocldwait",
            _ => "default",
        };
        fs::write(report, format!("{answer:?}\n{after}\n")).unwrap();
    }

    /// A kernel without Landlock, imitated in a child process by a seccomp
    /// filter that fails `landlock_create_ruleset` with `ENOSYS`.
    #[cfg(target_os = "linux")]
    #[test]
    fn without_landlock_no_manager_is_asked() {
        let dir = TempDir::new().unwrap();
        let at = |name: &str| dir.path().join(name);
        let script = format!("#!/bin/sh\n: > '{}'\necho /answer\n", at("asked").display());
        write_program(&at("manager"), &script);
        let insn = |code: u32, jf: u8, k: u32| libc::sock_filter {
            code: code as u16,
            jt: 0,
            jf,
            k,
        };
        let ret = libc::BPF_RET | libc::BPF_K;
        let filter = [
            insn(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
            insn(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                1,
                libc::SYS_landlock_create_ruleset as u32,
            ),
            insn(ret, 0, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
            insn(ret, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let mut helper = std::process::Command::new(std::env::current_exe().unwrap());
        helper
            .args(["--exact", "lock::probe::tests::ask_here", "--ignored"])
            .env("PX_PROBE_MANAGER", at("manager"))
            .env("PX_PROBE_REPORT", at("report"))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: only `prctl` and `seccomp` on the filter built above.
        unsafe {
            helper.pre_exec(move || {
                let program = libc::sock_fprog {
                    len: filter.len() as u16,
                    filter: filter.as_ptr().cast_mut(),
                };
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::syscall(
                        libc::SYS_seccomp,
                        libc::SECCOMP_SET_MODE_FILTER,
                        0,
                        &raw const program,
                    ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        assert!(helper.status().unwrap().success());
        assert_eq!(fs::read_to_string(at("report")).unwrap(), "Failed\n");
        assert!(!at("asked").exists(), "the manager ran");
    }

    /// Child helper for `without_landlock_no_manager_is_asked`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run by without_landlock_no_manager_is_asked"]
    fn ask_here() {
        let Ok(report) = std::env::var("PX_PROBE_REPORT") else {
            return;
        };
        let manager = std::env::var_os("PX_PROBE_MANAGER").unwrap();
        let path = OsStr::new("/usr/bin:/bin");
        let answer = ask(
            Path::new(&manager),
            OsStr::new("tool"),
            path,
            Duration::from_secs(10),
        );
        fs::write(report, format!("{answer:?}\n")).unwrap();
    }

    /// Emulate the BPF filter over blocked syscalls, allowed syscalls, and foreign ABIs.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_filter_refuses_those_calls_and_every_other_abi() {
        let Some(native) = NATIVE else {
            eprintln!("SKIPPED: the probe does not run on this architecture");
            return;
        };
        let filter = refusals(native);
        let run = |nr: u32, arch: u32| {
            let mut accumulator = 0;
            let mut at = 0;
            loop {
                let insn = filter[at];
                let code = u32::from(insn.code);
                let skip = |taken: bool| 1 + usize::from(if taken { insn.jt } else { insn.jf });
                match code {
                    _ if code == libc::BPF_LD | libc::BPF_W | libc::BPF_ABS => {
                        accumulator = if insn.k == 0 { nr } else { arch };
                        at += 1;
                    }
                    _ if code == libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K => {
                        at += skip(accumulator == insn.k)
                    }
                    _ if code == libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K => {
                        at += skip(accumulator & insn.k != 0)
                    }
                    _ => return insn.k,
                }
            }
        };
        let refuse = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
        for number in REFUSED {
            assert_eq!(run(number as u32, native), refuse, "{number}");
        }
        let allowed = [
            libc::SYS_read,
            libc::SYS_openat,
            libc::SYS_execve,
            libc::SYS_connect,
        ];
        for number in allowed {
            assert_eq!(
                run(number as u32, native),
                libc::SECCOMP_RET_ALLOW,
                "{number}"
            );
            assert_eq!(run(number as u32 | X32, native), refuse, "x32 {number}");
        }
        // i386 (`AUDIT_ARCH_I386`), where `socketcall` is syscall 102.
        for number in [102, libc::SYS_read as u32] {
            assert_eq!(run(number, 0x4000_0003), refuse, "i386 {number}");
        }
    }

    #[test]
    fn a_manager_can_open_no_socket_but_still_answers() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let unix = UnixListener::bind(root.join("socket")).unwrap();
        tcp.set_nonblocking(true).unwrap();
        unix.set_nonblocking(true).unwrap();
        let report = root.join("report");
        // Run `connect` inside the probe and record `NoNewPrivs` / `Seccomp` from `/proc/self/status`.
        let state = match cfg!(target_os = "linux") {
            true => format!(
                "grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status >> '{}'\n",
                report.display()
            ),
            false => String::new(),
        };
        let script = format!(
            "#!/bin/sh\nPX_PROBE_TCP='{}' PX_PROBE_UNIX='{}' PX_PROBE_REPORT='{}' \
             PX_PROBE_VICTIM={} '{}' --exact lock::probe::tests::connect --ignored \
             >/dev/null 2>&1\n{state}echo /answer\n",
            tcp.local_addr().unwrap(),
            root.join("socket").display(),
            report.display(),
            std::process::id(),
            std::env::current_exe().unwrap().display(),
        );
        write_program(&root.join("manager"), &script);
        let path = OsStr::new("/usr/bin:/bin");
        let answer = ask(
            &root.join("manager"),
            OsStr::new("tool"),
            path,
            Duration::from_secs(60),
        );
        assert_eq!(answer, Answer::Said(b"/answer\n".to_vec()));
        // Check whether the outer host environment already blocks these syscalls.
        #[cfg(target_os = "linux")]
        {
            if reach_into(false) != "process_vm_readv: allowed\npidfd_getfd: allowed\n" {
                eprintln!("SKIPPED as a proof for ptrace and the like: refused here anyway");
            }
            // Probe `/proc/<pid>/mem` from a child process (allowed under Yama `ptrace_scope = 0` without Landlock).
            let open = format!("exec 3<>/proc/{}/mem && echo allowed", std::process::id());
            let mut other = std::process::Command::new("/bin/sh");
            let output = other
                .args(["-c", &open])
                .stderr(Stdio::null())
                .output()
                .unwrap();
            if output.stdout != b"allowed\n" {
                eprintln!("SKIPPED as a proof for /proc/<pid>/mem: refused here anyway");
            }
        }
        let linux = match cfg!(target_os = "linux") {
            true => {
                "mem: refused\nprocess_vm_readv: refused\npidfd_getfd: refused\n\
                 ptrace: refused\nNoNewPrivs:\t1\nSeccomp:\t2\n"
            }
            false => "",
        };
        let expected = format!("tcp: refused\nunix: refused\n{linux}");
        assert_eq!(fs::read_to_string(&report).unwrap(), expected);
        let nobody =
            |result: io::Result<()>| result.unwrap_err().kind() == io::ErrorKind::WouldBlock;
        assert!(nobody(tcp.accept().map(drop)) && nobody(unix.accept().map(drop)));
    }

    /// Child helper for `a_manager_can_open_no_socket_but_still_answers`.
    #[test]
    #[ignore = "run by a_manager_can_open_no_socket_but_still_answers"]
    fn connect() {
        let Ok(report) = std::env::var("PX_PROBE_REPORT") else {
            return;
        };
        let var = |name| std::env::var(name).unwrap();
        let outcome = |result: io::Result<()>| match result {
            Ok(()) => "allowed".to_string(),
            Err(error) if matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES)) => {
                "refused".into()
            }
            Err(error) => error.to_string(),
        };
        let tcp = outcome(TcpStream::connect(var("PX_PROBE_TCP")).map(drop));
        let unix = outcome(UnixStream::connect(var("PX_PROBE_UNIX")).map(drop));
        #[cfg(target_os = "linux")]
        let mem = format!("mem: {}\n", outcome(open_mem(&var("PX_PROBE_VICTIM"))));
        #[cfg(target_os = "linux")]
        let others = mem + &reach_into(true);
        #[cfg(not(target_os = "linux"))]
        let others = "";
        fs::write(report, format!("tcp: {tcp}\nunix: {unix}\n{others}")).unwrap();
    }

    #[cfg(target_os = "linux")]
    fn open_mem(pid: &str) -> io::Result<()> {
        let path = format!("/proc/{pid}/mem");
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map(drop)
    }

    /// Try cross-process inspection syscalls against `getpid()`. Runs
    /// `PTRACE_TRACEME` only when `trace` is true so the parent test runner
    /// does not become a tracer.
    #[cfg(target_os = "linux")]
    fn reach_into(trace: bool) -> String {
        let outcome = |result: libc::c_long| match result {
            0.. => "allowed".to_string(),
            _ => match io::Error::last_os_error() {
                error if error.raw_os_error() == Some(libc::EPERM) => "refused".into(),
                error => error.to_string(),
            },
        };
        let (mut byte, mut copy) = (1u8, 0u8);
        let local = libc::iovec {
            iov_base: (&raw mut copy).cast(),
            iov_len: 1,
        };
        let remote = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        // `libc::syscall` is variadic, so pass full-width `c_ulong` register arguments.
        let (one, zero): (libc::c_ulong, libc::c_ulong) = (1, 0);
        let (local, remote) = (&raw const local, &raw const remote);
        // SAFETY: `getpid` cannot fail.
        let own = libc::c_long::from(unsafe { libc::getpid() });
        let call = |number, args: [libc::c_ulong; 6]| {
            // SAFETY: arguments match each syscall's kernel signature and reference live stack locals.
            let result = unsafe {
                libc::syscall(number, args[0], args[1], args[2], args[3], args[4], args[5])
            };
            (result, outcome(result))
        };
        let (_, read) = call(
            libc::SYS_process_vm_readv,
            [own as _, local as _, one, remote as _, one, zero],
        );
        let (pidfd, _) = call(
            libc::SYS_pidfd_open,
            [own as _, zero, zero, zero, zero, zero],
        );
        let (taken, take) = call(
            libc::SYS_pidfd_getfd,
            [pidfd as _, zero, zero, zero, zero, zero],
        );
        for fd in [pidfd, taken].into_iter().filter(|fd| *fd >= 0) {
            // SAFETY: `fd >= 0` was opened above and is not owned elsewhere.
            unsafe { libc::close(fd as libc::c_int) };
        }
        let mut lines = format!("process_vm_readv: {read}\npidfd_getfd: {take}\n");
        if trace {
            let (_, traced) = call(
                libc::SYS_ptrace,
                [libc::PTRACE_TRACEME as _, zero, zero, zero, zero, zero],
            );
            lines.push_str(&format!("ptrace: {traced}\n"));
        }
        lines
    }
}
