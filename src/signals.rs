//! Signal capture: a handler writes every signal to a pipe that the main
//! thread reads with `poll`, so nothing but `write` runs in signal context.

use std::io::{self, PipeReader, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use anyhow::Context;

use crate::types::Result;

/// Signals that end or stop a program by default. Any of them that was ignored
/// when px started (`nohup`, background jobs) stays ignored, also in the target.
const FORWARDED: [i32; 7] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
    libc::SIGTSTP,
];
/// Signals px needs for itself, whatever it inherited.
const INTERNAL: [i32; 2] = [libc::SIGCHLD, libc::SIGCONT];

/// Write end of the pipe; stays open for the life of the process because the
/// handlers do too.
static PIPE: AtomicI32 = AtomicI32::new(-1);

/// px was told to end before the target was started.
#[derive(Debug)]
pub struct Interrupted(pub i32);

impl std::fmt::Display for Interrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "interrupted by signal {}", self.0)
    }
}

impl std::error::Error for Interrupted {}

#[derive(Debug, Clone, Copy)]
pub struct Received {
    pub number: i32,
    /// What the handler knows about the sender, see `origin::of`.
    origin: i32,
}

impl Received {
    /// Whether a key press caused it. The terminal has then sent it to its
    /// whole foreground process group.
    pub fn from_terminal(&self) -> bool {
        origin::is_terminal(self.origin)
    }
}

pub struct Signals {
    pipe: PipeReader,
}

impl Signals {
    /// Install the handlers. Call once per process.
    pub fn install() -> Result<Self> {
        let (reader, writer) = io::pipe().context("cannot create the signal pipe")?;
        // A full pipe must neither block the handler nor the reader.
        set_nonblocking(reader.as_raw_fd())?;
        set_nonblocking(writer.as_raw_fd())?;
        PIPE.store(writer.into_raw_fd(), Ordering::Relaxed);
        for signal in FORWARDED {
            if !is_ignored(signal)? {
                capture(signal)?;
            }
        }
        for signal in INTERNAL {
            capture(signal)?;
        }
        // An inherited mask that blocks SIGCHLD would make px wait forever.
        change_mask(libc::SIG_UNBLOCK);
        Ok(Self { pipe: reader })
    }

    /// Everything received so far, after waiting up to `timeout` (`None`: no
    /// limit) for the first signal. May return early with nothing.
    pub fn wait(&self, timeout: Option<Duration>) -> Vec<Received> {
        let mut pollfd = libc::pollfd {
            fd: self.pipe.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout = timeout.map_or(-1, |t| t.as_millis().try_into().unwrap_or(i32::MAX));
        // SAFETY: one valid pollfd. EINTR means a handler ran, so the pipe has data.
        unsafe { libc::poll(&mut pollfd, 1, timeout) };

        let mut received = Vec::new();
        let mut buffer = [0u8; 512];
        // Writes this small are atomic, so reads never split an entry.
        while let Ok(length @ 1..) = (&self.pipe).read(&mut buffer) {
            let (entries, _) = buffer[..length].as_chunks::<4>().0.as_chunks::<2>();
            received.extend(entries.iter().map(|&[number, origin]| Received {
                number: i32::from_ne_bytes(number),
                origin: i32::from_ne_bytes(origin),
            }));
        }
        received
    }

    /// Sleep up to `timeout` while no target is running yet: a signal that
    /// would end px becomes an `Interrupted` error.
    pub fn pause(&self, timeout: Duration) -> Result<()> {
        for signal in self.wait(Some(timeout)) {
            match signal.number {
                libc::SIGCHLD | libc::SIGCONT => {}
                libc::SIGTSTP => stop_self(),
                number => return Err(Interrupted(number).into()),
            }
        }
        Ok(())
    }
}

/// Stop px as a shell expects from a suspended job; returns once continued.
pub fn stop_self() {
    // SAFETY: plain system call.
    unsafe { libc::raise(libc::SIGSTOP) };
}

/// Leave signal handling to the main thread. Worker threads call this first,
/// so that their system calls are never interrupted.
pub fn block_in_this_thread() {
    change_mask(libc::SIG_BLOCK);
}

/// End px the way `signal` ended (or would have ended) the target, so that the
/// caller sees the same wait status.
pub fn die_by(signal: i32) -> ! {
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain system calls on local data; the process ends here.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &no_core);
        // A core_pattern that pipes to a program ignores the limit.
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_DUMPABLE, 0);
        libc::signal(signal, libc::SIG_DFL);
        let mut set = MaybeUninit::uninit();
        libc::sigemptyset(set.as_mut_ptr());
        libc::sigaddset(set.as_mut_ptr(), signal);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, set.as_ptr(), ptr::null_mut());
        libc::raise(signal);
    }
    std::process::exit(128 + signal)
}

extern "C" fn record(signal: libc::c_int, info: *mut libc::siginfo_t, _context: *mut libc::c_void) {
    // SAFETY: the kernel passes a valid siginfo; `write` is async-signal-safe
    // and errno is restored for the interrupted code.
    unsafe {
        let entry = [signal, origin::of(&*info)];
        let errno = errno_location();
        let saved = *errno;
        libc::write(
            PIPE.load(Ordering::Relaxed),
            entry.as_ptr().cast(),
            size_of_val(&entry),
        );
        *errno = saved;
    }
}

#[cfg(target_os = "linux")]
mod origin {
    /// Called by the signal handler.
    pub fn of(info: &libc::siginfo_t) -> i32 {
        info.si_code
    }

    pub fn is_terminal(code: i32) -> bool {
        code == libc::SI_KERNEL
    }
}

/// macOS reports a key press like a `kill` by the process that wrote the key to
/// the master side of the terminal: the terminal emulator, sshd, tmux.
#[cfg(target_os = "macos")]
mod origin {
    use std::io;

    /// Device number class of the master side of terminals (`/dev/ptmx`). The
    /// slave side has the same minor number.
    const MASTER: i32 = 15;

    /// `struct vnode_fdinfo`, which libc does not have.
    #[repr(C)]
    struct VnodeFdInfo {
        file: [u64; 3],
        vnode: libc::vnode_info,
    }
    /// `PROC_PIDFDVNODEINFO`.
    const VNODE_INFO: libc::c_int = 1;

    /// Called by the signal handler.
    pub fn of(info: &libc::siginfo_t) -> i32 {
        info.si_pid
    }

    /// A `kill` by the terminal emulator itself looks the same as a key press.
    pub fn is_terminal(sender: i32) -> bool {
        // SAFETY: an all-zero proc_bsdinfo is valid; the size is its own.
        let (own, known) = unsafe {
            let mut own: libc::proc_bsdinfo = std::mem::zeroed();
            let size = size_of_val(&own) as libc::c_int;
            let pid = libc::getpid();
            let pointer = (&raw mut own).cast();
            let length = libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, pointer, size);
            (own, length == size)
        };
        // No terminal, or not one that px gets key presses from.
        if !known || own.e_tpgid != own.pbi_pgid {
            return false;
        }
        let master = libc::makedev(MASTER, libc::minor(own.e_tdev as libc::dev_t));
        match descriptors(sender) {
            Ok(fds) => fds
                .iter()
                .any(|fd| device(sender, fd) == Some(master as u32)),
            // Gone already: that was a `kill`. Otherwise it belongs to somebody
            // else, as terminals may, while such a `kill` is unlikely.
            Err(error) => error.raw_os_error() != Some(libc::ESRCH),
        }
    }

    fn descriptors(pid: i32) -> io::Result<Vec<libc::proc_fdinfo>> {
        let list = |buffer: &mut [libc::proc_fdinfo]| {
            let size = size_of_val(buffer) as libc::c_int;
            let pointer = match size {
                0 => std::ptr::null_mut(),
                _ => buffer.as_mut_ptr().cast(),
            };
            // SAFETY: the buffer has the given size; null only asks for the size.
            match unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, pointer, size) } {
                ..=0 => Err(io::Error::last_os_error()),
                bytes => Ok(bytes as usize / size_of::<libc::proc_fdinfo>()),
            }
        };
        let empty = libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0,
        };
        let mut fds = vec![empty; list(&mut [])?];
        let length = list(&mut fds)?;
        fds.truncate(length);
        Ok(fds)
    }

    /// The device number behind a descriptor of another process.
    fn device(pid: i32, fd: &libc::proc_fdinfo) -> Option<u32> {
        if fd.proc_fdtype != libc::PROX_FDTYPE_VNODE as u32 {
            return None;
        }
        // SAFETY: an all-zero VnodeFdInfo is valid; the size is its own.
        unsafe {
            let mut info: VnodeFdInfo = std::mem::zeroed();
            let size = size_of_val(&info) as libc::c_int;
            let pointer = (&raw mut info).cast();
            let length = libc::proc_pidfdinfo(pid, fd.proc_fd, VNODE_INFO, pointer, size);
            let stat = &info.vnode.vi_stat;
            let character = stat.vst_mode & libc::S_IFMT == libc::S_IFCHR;
            (length == size && character).then_some(stat.vst_rdev)
        }
    }
}

#[cfg(target_os = "linux")]
unsafe fn errno_location() -> *mut libc::c_int {
    // SAFETY: always valid for the calling thread.
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
unsafe fn errno_location() -> *mut libc::c_int {
    // SAFETY: always valid for the calling thread.
    unsafe { libc::__error() }
}

fn is_ignored(signal: i32) -> Result<bool> {
    let mut current = MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: a null new action only queries; `current` is written on success.
    unsafe {
        check(libc::sigaction(signal, ptr::null(), current.as_mut_ptr()))?;
        Ok(current.assume_init().sa_sigaction == libc::SIG_IGN)
    }
}

fn capture(signal: i32) -> Result<()> {
    // SAFETY: an all-zero sigaction is valid; `record` has the SA_SIGINFO signature.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = record as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        check(libc::sigaction(signal, &action, ptr::null_mut()))
    }
}

fn change_mask(how: libc::c_int) {
    let mut set = MaybeUninit::uninit();
    // SAFETY: `set` is initialised by sigemptyset before it is used.
    unsafe {
        libc::sigemptyset(set.as_mut_ptr());
        for signal in FORWARDED.into_iter().chain(INTERNAL) {
            libc::sigaddset(set.as_mut_ptr(), signal);
        }
        libc::pthread_sigmask(how, set.as_ptr(), ptr::null_mut());
    }
}

fn set_nonblocking(fd: RawFd) -> Result<()> {
    // SAFETY: plain system calls on an open descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        check(flags)?;
        check(libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK))
    }
}

fn check(result: libc::c_int) -> Result<()> {
    if result == -1 {
        return Err(io::Error::last_os_error()).context("cannot set up signal handling");
    }
    Ok(())
}
