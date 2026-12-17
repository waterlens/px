//! Decides about the network calls of a target in the host's network namespace.
//!
//! seccomp stops every connect, bind, listen and send of the sandboxed processes
//! until this part of the supervisor has answered. Letting a call continue is
//! only safe if it can do no harm whatever its arguments are: the kernel reads
//! the descriptor and the address again, and another thread may have replaced
//! both. So no `connect`, `listen` or bind to an Internet address ever
//! continues. The broker makes the call itself, on the caller's socket and with
//! an address the caller cannot change. The price is that on Unix sockets the
//! other end sees the supervisor as the peer process (`SO_PEERCRED`), the
//! server behind a connect as well as the client of a listener; user and group
//! are the same.
//!
//! Of the network the target gets the proxy at `127.0.0.1`, and TCP on loopback
//! among its own processes, as in an empty network namespace. TCP sockets are
//! bound to loopback addresses only, and an unbound one that is to listen gets
//! loopback too, where the kernel would take every address. A loopback connect
//! other than to the proxy is made only if every listener at the address is one
//! the broker has started; the host's own services refuse it, as if they were
//! not there.
//!
//! What continues:
//! * sends: without `MSG_FASTOPEN` TCP ignores their address, and neither D-Bus
//!   nor the resolvers take datagrams. That leaves a window to swap the address
//!   only for UDP sockets from outside the sandbox and for datagrams to a hidden
//!   Unix socket, such as systemd's `notify`, which starts nothing.
//! * binds of Unix sockets: swapped for a TCP address, Landlock refuses. Before
//!   ABI 4 the socket gets that address, but the broker does not let it listen.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::os::unix::thread::JoinHandleExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nono::sandbox::{
    SYS_BIND, SYS_CONNECT, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO, SeccompNotif, continue_notif,
    notif_id_valid, read_mmsghdr_dests, read_msghdr_dest, read_notif_sockaddr, recv_notif,
    respond_notif_errno,
};

use super::check;
use super::listeners::listeners;
use crate::types;
use crate::util;

const SYS_LISTEN: i32 = libc::SYS_listen as i32;
/// How often to look after connects that block.
const CHECK: Duration = Duration::from_millis(100);
/// Takes a thread of the broker out of a connect. Ignored by default, so one
/// that comes from elsewhere does no harm either.
const ABANDON: libc::c_int = libc::SIGURG;

/// `Err` is the errno the target gets.
type Verdict<T> = Result<T, i32>;

/// What the broker does instead of the caller, as far as the target's memory
/// tells.
#[derive(Debug)]
enum Request {
    Connect(Peer),
    /// A loopback address.
    Bind(SocketAddr),
    /// The backlog.
    Listen(i32),
}

/// A permitted destination, independent of the target's memory.
#[derive(Debug)]
enum Peer {
    Proxy,
    /// Loopback, if only the sandbox listens there.
    Loopback(SocketAddr),
    /// The socket file itself (`O_PATH`), not its name.
    Path(File),
    /// A complete `sockaddr_un`.
    Abstract(Vec<u8>),
}

/// The TCP listeners the broker has started, by port and socket cookie: unlike
/// an inode number, the kernel never gives a cookie to another socket.
#[derive(Default)]
struct Listening(HashSet<(u16, u64)>);

impl Listening {
    fn add(&mut self, socket: &OwnedFd) {
        let (Ok(local), Ok(cookie)) = (local_address(socket), cookie(socket)) else {
            return;
        };
        let port = local.port();
        // Forget those on this port that have stopped listening; listening again
        // would bring one back here. A dump of every port could skip some.
        if let Ok(now) = listeners(port) {
            let alive = |cookie| now.iter().any(|listener| listener.cookie == cookie);
            self.0.retain(|&(old, cookie)| old != port || alive(cookie));
        }
        self.0.insert((port, cookie));
    }

    /// Whether something listens at `address` and all of it is the sandbox's.
    /// A port shared with the host's listener is not.
    fn own(&self, address: SocketAddr) -> bool {
        let all = match listeners(address.port()) {
            Ok(all) => all,
            Err(error) => {
                util::verbose(format_args!("cannot list the TCP listeners: {error}"));
                return false;
            }
        };
        let ip = address.ip().to_canonical();
        let mut there = all
            .iter()
            .filter(|listener| {
                // `::` may take IPv4 as well, `0.0.0.0` never takes IPv6.
                let own = listener.address.ip().to_canonical();
                own == ip || (own.is_unspecified() && (own.is_ipv6() || ip.is_ipv4()))
            })
            .peekable();
        there.peek().is_some()
            && there.all(|listener| self.0.contains(&(address.port(), listener.cookie)))
    }
}

/// Sockets to refuse, and directories with such sockets.
struct Hidden {
    paths: Vec<PathBuf>,
    /// Everything that has ever been at `paths`: the target can rename some of
    /// it, and a restarted service puts something new there.
    seen: HashSet<(u64, u64)>,
}

impl Hidden {
    fn new(paths: Vec<PathBuf>) -> Self {
        let seen = HashSet::new();
        let mut hidden = Self { paths, seen };
        hidden.refresh();
        hidden
    }

    fn refresh(&mut self) {
        let now = self.paths.iter().filter_map(|path| path.metadata().ok());
        self.seen.extend(now.map(|meta| identity(&meta)));
    }

    /// Whether `file` is hidden itself or in a hidden directory. Identities and
    /// not names, so no link, mount or other spelling makes a difference.
    fn contains(&mut self, file: &File) -> io::Result<bool> {
        self.refresh();
        if self.seen.contains(&identity(&file.metadata()?)) {
            return Ok(true);
        }
        let path = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        for parent in path.ancestors().skip(1) {
            if self.seen.contains(&identity(&parent.metadata()?)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// What the child tells the broker: its filter descriptor and what to refuse.
pub fn handover(filter: i32, hidden: &[PathBuf]) -> types::Result<Vec<u8>> {
    let content = serde_json::to_vec(&(filter, hidden))?;
    let length = u32::try_from(content.len())?;
    Ok([&length.to_ne_bytes()[..], &content].concat())
}

/// Take the notification descriptor over from the child and answer until no
/// sandboxed process is left. On failure the child sees `control` close and
/// gives up; if this thread dies later, the kernel fails the trapped calls.
pub fn serve_connect_broker(child: i32, control: UnixStream, port: u16) {
    match take_over(child, &control) {
        Ok((filter, hidden)) => serve(&Arc::new(filter), port, hidden),
        Err(error) => util::verbose(format_args!("no connection filter from the child: {error}")),
    }
}

fn take_over(child: i32, mut control: &UnixStream) -> types::Result<(OwnedFd, Hidden)> {
    let mut length = [0u8; 4];
    control.read_exact(&mut length)?;
    let mut content = vec![0; u32::from_ne_bytes(length) as usize];
    control.read_exact(&mut content)?;
    let (number, paths) = serde_json::from_slice(&content)?;
    let filter = take_descriptor(child, number)?;
    let hidden = Hidden::new(paths);
    control.write_all(&[1])?;
    Ok((filter, hidden))
}

/// Duplicate descriptor `number` of `process` (a thread group) into this one.
fn take_descriptor(process: i32, number: i32) -> io::Result<OwnedFd> {
    // SAFETY: scalar arguments; on success the result is a new descriptor.
    let process = unsafe { new_fd(libc::syscall(libc::SYS_pidfd_open, process, 0)) }?;
    // SAFETY: as above.
    unsafe {
        new_fd(libc::syscall(
            libc::SYS_pidfd_getfd,
            process.as_raw_fd(),
            number,
            0,
        ))
    }
}

/// # Safety
/// `result` must come from a system call that returns a new descriptor.
unsafe fn new_fd(result: libc::c_long) -> io::Result<OwnedFd> {
    check(result)?;
    // SAFETY: not negative, and owned by nobody else according to the caller.
    Ok(unsafe { OwnedFd::from_raw_fd(result as i32) })
}

fn serve(filter: &Arc<OwnedFd>, port: u16, mut hidden: Hidden) {
    let fd = filter.as_raw_fd();
    prepare_abandoning();
    let mut listening = Listening::default();
    let mut attempts: Vec<Attempt> = Vec::new();
    let mut checked = Instant::now();
    loop {
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // Wakes up by itself only while there are connects to look after.
        let timeout = if attempts.is_empty() {
            -1
        } else {
            CHECK.as_millis() as libc::c_int
        };
        // SAFETY: one live pollfd.
        if let Err(error) = check(unsafe { libc::poll(&raw mut poll, 1, timeout) }) {
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if checked.elapsed() >= CHECK {
            attempts.retain(|attempt| attempt.look_after(fd));
            checked = Instant::now();
        }
        if poll.revents == 0 {
            continue;
        }
        if poll.revents & libc::POLLIN == 0 {
            // POLLHUP: the last process under the filter is gone.
            break;
        }
        let Ok(call) = recv_notif(fd) else {
            // The caller was killed before its call was picked up. The pause
            // keeps an unexpected permanent error from spinning.
            thread::sleep(Duration::from_millis(1));
            continue;
        };
        let verdict = judge(&call, port, &mut hidden).and_then(|request| match request {
            Some(request) => Ok(Some((caller_socket(&call)?, request))),
            None => Ok(None),
        });
        // Was `pid` still the caller while its memory and files were read?
        if !waits(fd, call.id) {
            continue;
        }
        let answer = |errno| respond_notif_errno(fd, call.id, errno);
        let done = |result: Verdict<()>| answer(result.err().unwrap_or(0));
        // Answers fail only if the caller has died since.
        let _ = match verdict {
            Ok(None) => continue_notif(fd, call.id),
            Ok(Some((socket, Request::Connect(peer)))) => {
                attempts.retain(|attempt| !attempt.thread.is_finished());
                let started = match &peer {
                    Peer::Loopback(address) => reachable(&socket, *address, &listening),
                    _ => Ok(()),
                }
                .and_then(|()| {
                    Attempt::start(filter, &call, socket, peer, port).map_err(|_| libc::EAGAIN)
                });
                match started {
                    Ok(attempt) => {
                        attempts.push(attempt);
                        Ok(())
                    }
                    Err(errno) => answer(errno),
                }
            }
            Ok(Some((socket, Request::Bind(address)))) => done(bind(&socket, address)),
            Ok(Some((socket, Request::Listen(backlog)))) => {
                let connecting = |cookie| {
                    let mut running = attempts
                        .iter()
                        .filter(|attempt| !attempt.thread.is_finished());
                    running.any(|attempt| attempt.socket == cookie)
                };
                done(listen(&socket, backlog, &mut listening, connecting))
            }
            Err(errno) => answer(errno),
        };
    }
    while !attempts.is_empty() {
        attempts.retain(|attempt| attempt.look_after(fd));
        thread::sleep(Duration::from_millis(1));
    }
}

/// Whether the caller still waits for the answer to call `id`.
fn waits(filter: i32, id: u64) -> bool {
    matches!(notif_id_valid(filter, id), Ok(true))
}

/// A connect in progress. It has a thread of its own: it may block for as long
/// as the target's call would have, and that must not hold up other callers.
struct Attempt {
    id: u64,
    caller: u32,
    /// The cookie of the socket.
    socket: u64,
    thread: JoinHandle<()>,
}

impl Attempt {
    fn start(
        filter: &Arc<OwnedFd>,
        call: &SeccompNotif,
        socket: OwnedFd,
        peer: Peer,
        port: u16,
    ) -> io::Result<Self> {
        let filter = Arc::clone(filter);
        let (id, caller) = (call.id, call.pid);
        let cookie = cookie(&socket).map_err(io::Error::from_raw_os_error)?;
        let connect = move || {
            let errno = loop {
                match connect(&socket, &peer, port) {
                    Ok(()) => break 0,
                    Err(libc::EINTR) => match pending_signal(caller) {
                        Some(errno) => break errno,
                        // Another thread of the target has taken the signal.
                        None if waits(filter.as_raw_fd(), id) => {}
                        None => return,
                    },
                    // Also EINPROGRESS, for a non-blocking socket.
                    Err(errno) => break errno,
                }
            };
            let _ = respond_notif_errno(filter.as_raw_fd(), id, errno);
        };
        let thread = thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(connect)?;
        Ok(Self {
            id,
            caller,
            socket: cookie,
            thread,
        })
    }

    /// Whether the connect is still in progress. One whose caller was killed is
    /// interrupted, and so is one whose caller has a signal to handle: in the
    /// kernel it waits for the broker and not, as it should, also for signals.
    fn look_after(&self, filter: i32) -> bool {
        if self.thread.is_finished() {
            return false;
        }
        if !waits(filter, self.id) || pending_signal(self.caller).is_some() {
            // Too early if the thread has not reached `connect`; then the next
            // look does it.
            // On musl std has an integer where libc has a pointer.
            let thread = self.thread.as_pthread_t() as libc::pthread_t;
            // SAFETY: not joined or detached yet, so the thread id is valid.
            unsafe { libc::pthread_kill(thread, ABANDON) };
        }
        true
    }
}

/// Make `ABANDON` interrupt instead of being ignored, and block it here and in
/// the threads to come: see `interruptible`.
fn prepare_abandoning() {
    extern "C" fn nothing(_: libc::c_int) {}
    // SAFETY: zero is a valid sigaction without flags (no SA_RESTART); the
    // handler does nothing, so it is async-signal-safe.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = nothing as extern "C" fn(libc::c_int) as usize;
        libc::sigaction(ABANDON, &raw const action, std::ptr::null_mut());
    }
    mask_abandon(libc::SIG_BLOCK);
}

fn mask_abandon(how: libc::c_int) {
    // SAFETY: a live set, emptied before use.
    unsafe {
        let mut signals = std::mem::zeroed();
        libc::sigemptyset(&raw mut signals);
        libc::sigaddset(&raw mut signals, ABANDON);
        libc::pthread_sigmask(how, &raw const signals, std::ptr::null_mut());
    }
}

/// The only place where `ABANDON` gets through. It would interrupt an answer on
/// its way to the caller just as well, and the caller would wait forever.
fn interruptible<T>(call: impl FnOnce() -> T) -> T {
    mask_abandon(libc::SIG_UNBLOCK);
    let result = call();
    mask_abandon(libc::SIG_BLOCK);
    result
}

/// If a signal waits for thread `pid` to leave the kernel: the errno to do it
/// with.
fn pending_signal(pid: u32) -> Option<i32> {
    /// Internal to the kernel, which either starts the call again after the
    /// signal or turns this into EINTR, as it does for its own connect.
    const ERESTARTSYS: i32 = 512;
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |name: &str, radix| {
        let line = status.lines().find_map(|line| line.strip_prefix(name))?;
        u64::from_str_radix(line.trim(), radix).ok()
    };
    let deliverable = !field("SigBlk:", 16)? & !field("SigIgn:", 16)?;
    let own = field("SigPnd:", 16)? & deliverable != 0;
    let shared = field("ShdPnd:", 16)? & deliverable != 0;
    // A signal for the whole process may end up with another thread. This one
    // would then show the internal number to the program.
    let for_this_thread = own || field("Threads:", 10)? == 1;
    (own || shared).then_some(if for_this_thread {
        ERESTARTSYS
    } else {
        libc::EINTR
    })
}

fn errno(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(libc::EACCES)
}

/// The socket `call` is about.
fn caller_socket(call: &SeccompNotif) -> Verdict<OwnedFd> {
    // The notification names a thread, a pidfd needs its process.
    let status =
        fs::read_to_string(format!("/proc/{}/status", call.pid)).map_err(|_| libc::EACCES)?;
    let process = status
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:")?.trim().parse().ok())
        .ok_or(libc::EACCES)?;
    take_descriptor(process, call.data.args[0] as i32).map_err(|error| errno(&error))
}

fn connect(socket: &OwnedFd, peer: &Peer, port: u16) -> Verdict<()> {
    let address = match peer {
        Peer::Proxy => {
            // `127.0.0.1:port` in the form this kind of socket takes.
            let proxy = match option::<i32>(socket, libc::SOL_SOCKET, libc::SO_DOMAIN)? {
                libc::AF_INET => IpAddr::V4(Ipv4Addr::LOCALHOST),
                libc::AF_INET6 => IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
                // What the kernel says about such an address for any other socket.
                _ => return Err(libc::EINVAL),
            };
            sockaddr(SocketAddr::new(proxy, port))
        }
        Peer::Loopback(address) => sockaddr(*address),
        Peer::Path(file) => {
            let mut address = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
            // Leads to this very file, also if its path has changed or is too
            // long for a socket address.
            address.extend(format!("/proc/self/fd/{}\0", file.as_raw_fd()).bytes());
            address
        }
        Peer::Abstract(address) => address.clone(),
    };
    interruptible(|| {
        // SAFETY: pointer and length describe a live buffer.
        check(unsafe {
            libc::connect(
                socket.as_raw_fd(),
                address.as_ptr().cast(),
                address.len() as libc::socklen_t,
            )
        })
    })
    .map_err(|error| errno(&error))
}

/// Whether `socket` may connect to `address`, on loopback but not the proxy:
/// only TCP, to the sandbox's own listeners. The rest refuses as an empty
/// network namespace would, so that a client goes on from `::1` to `127.0.0.1`.
fn reachable(socket: &OwnedFd, address: SocketAddr, listening: &Listening) -> Verdict<()> {
    if !is_tcp(socket)? {
        Err(libc::EACCES)
    } else if listening.own(address) {
        Ok(())
    } else {
        Err(libc::ECONNREFUSED)
    }
}

/// Bind `socket`, if it is a TCP socket, to `address`, which is on loopback.
/// The kernel's own errors (port in use, privileged, already bound) pass.
fn bind(socket: &OwnedFd, address: SocketAddr) -> Verdict<()> {
    if !is_tcp(socket)? {
        return Err(libc::EACCES);
    }
    let address = sockaddr(address);
    // SAFETY: pointer and length describe a live buffer.
    check(unsafe {
        libc::bind(
            socket.as_raw_fd(),
            address.as_ptr().cast(),
            address.len() as libc::socklen_t,
        )
    })
    .map_err(|error| errno(&error))
}

/// `listen` on `socket`. An Internet socket has to be bound to loopback; an
/// unbound one is bound there first, where the kernel would take every address.
/// A new TCP listener is the sandbox's own from now on. `connecting` tells
/// whether a connect of the broker's is in progress on a socket.
fn listen(
    socket: &OwnedFd,
    backlog: i32,
    listening: &mut Listening,
    connecting: impl Fn(u64) -> bool,
) -> Verdict<()> {
    /// From linux/tcp_states.h.
    const TCP_CLOSE: u8 = 7;
    let domain = option::<i32>(socket, libc::SOL_SOCKET, libc::SO_DOMAIN)?;
    let internet = matches!(domain, libc::AF_INET | libc::AF_INET6);
    // Listening again only changes the backlog. Such a socket is the sandbox's,
    // bound by the broker, or came from outside.
    let new = internet && option::<i32>(socket, libc::SOL_SOCKET, libc::SO_ACCEPTCONN)? == 0;
    if new {
        if !is_tcp(socket)? {
            return Err(libc::EACCES);
        }
        // A connect gives the socket an address that a failure or `shutdown`
        // takes away again, and then `listen` takes every address. So no
        // connect may be under way, in the broker or in the kernel; none can
        // start before this returns, and only a bind fixes the address. In this
        // order, or a connect that ends between the two looks escapes both.
        if connecting(cookie(socket)?)
            || option::<u8>(socket, libc::IPPROTO_TCP, libc::TCP_INFO)? != TCP_CLOSE
        {
            return Err(libc::EINVAL);
        }
        let local = local_address(socket)?;
        if local.ip().is_unspecified() {
            let loopback: IpAddr = match domain {
                libc::AF_INET => Ipv4Addr::LOCALHOST.into(),
                _ => Ipv6Addr::LOCALHOST.into(),
            };
            // EINVAL: bound to every address already.
            bind(socket, SocketAddr::new(loopback, 0)).map_err(|errno| {
                if errno == libc::EINVAL {
                    libc::EACCES
                } else {
                    errno
                }
            })?;
        } else if !is_loopback(local.ip()) {
            return Err(libc::EACCES);
        }
    }
    // SAFETY: scalar arguments.
    check(unsafe { libc::listen(socket.as_raw_fd(), backlog) }).map_err(|error| errno(&error))?;
    if new {
        listening.add(socket);
    }
    Ok(())
}

fn is_tcp(socket: &OwnedFd) -> Verdict<bool> {
    let domain = option::<i32>(socket, libc::SOL_SOCKET, libc::SO_DOMAIN)?;
    Ok(matches!(domain, libc::AF_INET | libc::AF_INET6)
        && option::<i32>(socket, libc::SOL_SOCKET, libc::SO_TYPE)? == libc::SOCK_STREAM
        && option::<i32>(socket, libc::SOL_SOCKET, libc::SO_PROTOCOL)? == libc::IPPROTO_TCP)
}

/// IPv4 `127.0.0.0/8`, also mapped to IPv6, and `::1`.
fn is_loopback(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

fn option<T: Default>(socket: &OwnedFd, level: libc::c_int, name: libc::c_int) -> Verdict<T> {
    let mut value = T::default();
    let mut length = size_of::<T>() as libc::socklen_t;
    // SAFETY: both pointers are to live values of the stated size.
    check(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw mut value).cast(),
            &raw mut length,
        )
    })
    .map_err(|error| errno(&error))?;
    Ok(value)
}

/// Unique for the lifetime of the system, unlike descriptors and inodes.
fn cookie(socket: &OwnedFd) -> Verdict<u64> {
    option(socket, libc::SOL_SOCKET, libc::SO_COOKIE)
}

fn local_address(socket: &OwnedFd) -> Verdict<SocketAddr> {
    let mut address = [0u8; size_of::<libc::sockaddr_storage>()];
    let mut length = address.len() as libc::socklen_t;
    // SAFETY: both pointers are to live buffers of the stated size.
    check(unsafe {
        libc::getsockname(
            socket.as_raw_fd(),
            address.as_mut_ptr().cast(),
            &raw mut length,
        )
    })
    .map_err(|error| errno(&error))?;
    internet_address(&address[..(length as usize).min(address.len())])
}

/// An `AF_INET` or `AF_INET6` socket address. One that is too short gets the
/// kernel's EINVAL. Flow label and scope are left out; the kernel uses the scope
/// only for link-local addresses.
fn internet_address(raw: &[u8]) -> Verdict<SocketAddr> {
    let Some(family) = raw.get(..2) else {
        return Err(libc::EINVAL);
    };
    let port = || u16::from_be_bytes([raw[2], raw[3]]);
    match i32::from(u16::from_ne_bytes([family[0], family[1]])) {
        libc::AF_INET if raw.len() >= size_of::<libc::sockaddr_in>() => {
            let ip: [u8; 4] = raw[4..8].try_into().unwrap();
            Ok(SocketAddr::new(Ipv4Addr::from(ip).into(), port()))
        }
        // `SIN6_LEN_RFC2133`: without the scope.
        libc::AF_INET6 if raw.len() >= 24 => {
            let ip: [u8; 16] = raw[8..24].try_into().unwrap();
            Ok(SocketAddr::new(Ipv6Addr::from(ip).into(), port()))
        }
        libc::AF_INET | libc::AF_INET6 => Err(libc::EINVAL),
        _ => Err(libc::EACCES),
    }
}

/// `address` as a `sockaddr` of its own family.
fn sockaddr(address: SocketAddr) -> Vec<u8> {
    let port = address.port().to_be_bytes();
    let family = |family: libc::c_int| (family as u16).to_ne_bytes();
    match address.ip() {
        IpAddr::V4(ip) => [&family(libc::AF_INET)[..], &port, &ip.octets(), &[0; 8]].concat(),
        // Flow label and scope are zero.
        IpAddr::V6(ip) => {
            let family = family(libc::AF_INET6);
            [&family[..], &port, &[0; 4], &ip.octets(), &[0; 4]].concat()
        }
    }
}

/// `length` bytes at `pointer` in the memory of `pid`: the broker's own copy.
fn read_memory(pid: u32, pointer: u64, length: u64) -> Verdict<Vec<u8>> {
    let mut raw = vec![0; usize::try_from(length).map_err(|_| libc::EINVAL)?];
    File::open(format!("/proc/{pid}/mem"))
        .and_then(|memory| memory.read_exact_at(&mut raw, pointer))
        .map_err(|_| libc::EACCES)?;
    Ok(raw)
}

/// An Internet address in the memory of `pid`. nono's reading only chooses the
/// family; this copy is the one that counts.
fn read_internet_address(pid: u32, pointer: u64, length: u64) -> Verdict<SocketAddr> {
    // As `move_addr_to_kernel` in the kernel.
    if length > size_of::<libc::sockaddr_storage>() as u64 {
        return Err(libc::EINVAL);
    }
    internet_address(&read_memory(pid, pointer, length.min(28))?)
}

/// What to do instead of letting the call continue, if anything.
fn judge(call: &SeccompNotif, port: u16, hidden: &mut Hidden) -> Verdict<Option<Request>> {
    let args = call.data.args;
    // C `int`s: the upper half of the register is undefined.
    let int = |index: usize| u64::from(args[index] as u32);
    let unreadable = |_| libc::EACCES;
    let (flags, destinations) = match call.data.nr {
        SYS_CONNECT => {
            let peer = peer(call.pid, args[1], int(2), port, hidden)?;
            return Ok(Some(Request::Connect(peer)));
        }
        SYS_BIND => {
            let address = read_notif_sockaddr(call.pid, args[1], int(2)).map_err(unreadable)?;
            if i32::from(address.family) == libc::AF_UNIX {
                return Ok(None);
            }
            let address = read_internet_address(call.pid, args[1], int(2))?;
            // Wildcards too: the network could reach them.
            if !is_loopback(address.ip()) {
                return Err(libc::EACCES);
            }
            return Ok(Some(Request::Bind(address)));
        }
        SYS_LISTEN => return Ok(Some(Request::Listen(args[1] as i32))),
        SYS_SENDTO => (int(3), vec![(args[4] != 0).then(|| (args[4], int(5)))]),
        SYS_SENDMSG => {
            let destination = read_msghdr_dest(call.pid, args[1]).map_err(unreadable)?;
            (int(2), vec![destination])
        }
        SYS_SENDMMSG => {
            let destinations = read_mmsghdr_dests(call.pid, args[1], int(2)).map_err(unreadable)?;
            (int(3), destinations)
        }
        _ => return Err(libc::EACCES),
    };
    // Connects to an address in the target's memory. This is the kernel's own
    // answer where Fast Open is disabled; clients then use `connect`.
    if flags & libc::MSG_FASTOPEN as u64 != 0 {
        return Err(libc::EOPNOTSUPP);
    }
    for (pointer, length) in destinations.into_iter().flatten() {
        // For the kernel no length is the same as no destination. A datagram
        // to loopback could reach a host's service, whoever listens on TCP.
        if length != 0
            && let Peer::Loopback(_) = peer(call.pid, pointer, length, port, hidden)?
        {
            return Err(libc::EACCES);
        }
    }
    Ok(None)
}

/// Read an address from the memory of `pid` and find what it may lead to.
fn peer(pid: u32, pointer: u64, length: u64, port: u16, hidden: &mut Hidden) -> Verdict<Peer> {
    let address = read_notif_sockaddr(pid, pointer, length).map_err(|_| libc::EACCES)?;
    match i32::from(address.family) {
        libc::AF_UNIX => match address.unix_path.as_deref() {
            Some(path) => open_socket(pid, path, hidden).map(Peer::Path),
            None => {
                // nono has checked the length. The memory may have changed since
                // it read the address, so only this copy counts.
                let raw = read_memory(pid, pointer, length)?;
                let unix = raw.starts_with(&(libc::AF_UNIX as u16).to_ne_bytes());
                if unix && raw.get(2).is_none_or(|first| *first == 0) {
                    Ok(Peer::Abstract(raw))
                } else {
                    Err(libc::EACCES)
                }
            }
        },
        libc::AF_INET | libc::AF_INET6 => {
            destination(read_internet_address(pid, pointer, length)?, port)
        }
        _ => Err(libc::EACCES),
    }
}

/// The policy for the network: the proxy, and loopback, where the listener has
/// to be the sandbox's own. Only mihomo's own address is the proxy: on `::1`
/// or `127.0.0.2` with the same port number the sandbox may listen itself.
fn destination(address: SocketAddr, port: u16) -> Verdict<Peer> {
    let proxy = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
    if SocketAddr::new(address.ip().to_canonical(), address.port()) == proxy {
        Ok(Peer::Proxy)
    } else if is_loopback(address.ip()) {
        Ok(Peer::Loopback(address))
    } else {
        Err(libc::EACCES)
    }
}

/// The socket file `path` means for `pid`, unless it is hidden.
fn open_socket(pid: u32, path: &Path, hidden: &mut Hidden) -> Verdict<File> {
    let process = PathBuf::from(format!("/proc/{pid}"));
    // Another root would give every path below a different meaning.
    let root = process.join("root").metadata().map_err(|_| libc::EACCES)?;
    if !Path::new("/")
        .metadata()
        .is_ok_and(|own| identity(&own) == identity(&root))
    {
        return Err(libc::EACCES);
    }
    let path = match path.strip_prefix("/proc/self") {
        Ok(rest) => process.join(rest),
        // An absolute path replaces what it is joined to.
        Err(_) => process.join("cwd").join(path),
    };
    // Not `OpenOptions`: with musl it takes `O_PATH` for an access mode and
    // drops it. A socket cannot be opened without it.
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EACCES)?;
    // Same user, same files: the target would run into the same error.
    // SAFETY: a live string; on success the result is a new descriptor.
    let file = unsafe { new_fd(libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC).into()) }
        .map(File::from)
        .map_err(|error| errno(&error))?;
    match hidden.contains(&file) {
        Ok(false) => Ok(file),
        _ => Err(libc::EACCES),
    }
}

/// Device and inode: the same for every path, link or mount that leads there.
fn identity(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener};
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    const PORT: u16 = 23456;

    fn pid() -> u32 {
        std::process::id()
    }

    fn nothing_hidden() -> Hidden {
        Hidden::new(Vec::new())
    }

    /// What an address in this process's memory leads to.
    fn peer_at(raw: &[u8]) -> Verdict<Peer> {
        let pointer = raw.as_ptr() as u64;
        peer(
            pid(),
            pointer,
            raw.len() as u64,
            PORT,
            &mut nothing_hidden(),
        )
    }

    #[test]
    fn the_network_is_the_proxy_and_loopback() {
        for (address, expected) in [
            ("127.0.0.1:23456", Some(true)),
            ("[::ffff:127.0.0.1]:23456", Some(true)),
            // The proxy's port number, but the sandbox's own listeners.
            ("127.1.2.3:23456", Some(false)),
            ("[::1]:23456", Some(false)),
            ("[::ffff:127.0.0.2]:23456", Some(false)),
            ("127.0.0.1:23457", Some(false)),
            ("127.0.0.53:53", Some(false)),
            ("[::1]:0", Some(false)),
            ("[::ffff:127.0.0.1]:23457", Some(false)),
            ("0.0.0.0:23456", None),
            ("[::]:23457", None),
            ("[::127.0.0.1]:23457", None),
            ("192.168.1.2:23456", None),
            ("1.1.1.1:443", None),
            ("[::ffff:1.1.1.1]:23456", None),
            ("[2606:4700:4700::1111]:23456", None),
        ] {
            let address: SocketAddr = address.parse().unwrap();
            let found = match peer_at(&sockaddr(address)) {
                Ok(Peer::Proxy) => Some(true),
                Ok(Peer::Loopback(copy)) => (copy == address).then_some(false),
                Ok(peer) => panic!("{address}: {peer:?}"),
                Err(errno) => {
                    assert_eq!(errno, libc::EACCES, "{address}");
                    None
                }
            };
            assert_eq!(found, expected, "{address}");
        }
    }

    #[test]
    fn unknown_families_are_refused() {
        for family in [libc::AF_UNSPEC, libc::AF_NETLINK, libc::AF_VSOCK] {
            let mut raw = sockaddr("127.0.0.1:23456".parse().unwrap());
            raw[..2].copy_from_slice(&(family as u16).to_ne_bytes());
            assert_eq!(peer_at(&raw).err(), Some(libc::EACCES), "{family}");
        }
    }

    #[test]
    fn short_or_long_internet_addresses_get_the_kernels_answer() {
        let v4 = sockaddr("127.0.0.1:1".parse().unwrap());
        let v6 = sockaddr("[::1]:1".parse().unwrap());
        assert_eq!(internet_address(&v4[..15]), Err(libc::EINVAL));
        assert_eq!(internet_address(&v6[..23]), Err(libc::EINVAL));
        assert_eq!(internet_address(&v4[..1]), Err(libc::EINVAL));
        assert!(internet_address(&v6[..24]).is_ok());
        let long = [&v4[..], &[0; 120]].concat();
        let pointer = long.as_ptr() as u64;
        assert!(read_internet_address(pid(), pointer, 128).is_ok());
        assert_eq!(
            read_internet_address(pid(), pointer, 129),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn the_proxy_address_is_fixed_for_either_kind_of_socket() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        for domain in [libc::AF_INET, libc::AF_INET6] {
            // SAFETY: scalar arguments; on success a new descriptor.
            let socket = unsafe {
                new_fd(libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0).into())
            }
            .unwrap();
            connect(&socket, &Peer::Proxy, port).unwrap();
            let (_, client) = listener.accept().unwrap();
            assert!(client.ip().is_loopback());
        }
        let (unix, _other) = UnixStream::pair().unwrap();
        let verdict = connect(&unix.into(), &Peer::Proxy, port);
        assert_eq!(verdict, Err(libc::EINVAL));
    }

    fn call(nr: i32, args: [u64; 6]) -> SeccompNotif {
        SeccompNotif {
            id: 0,
            pid: pid(),
            flags: 0,
            data: nono::sandbox::SeccompData {
                nr,
                args,
                ..Default::default()
            },
        }
    }

    /// The errno, or whether the call may continue.
    fn verdict(nr: i32, args: [u64; 6]) -> Verdict<bool> {
        judge(&call(nr, args), PORT, &mut nothing_hidden()).map(|peer| peer.is_none())
    }

    #[test]
    fn sends_are_judged_by_their_destination() {
        assert_eq!(verdict(SYS_SENDTO, [3, 1, 1, 0, 0, 0]), Ok(true));
        // Upper register halves are garbage, unreadable pointers are refused.
        let garbage = 7 << 32;
        assert_eq!(verdict(SYS_SENDTO, [3, 1, 1, 0, 8, garbage]), Ok(true));
        let bad_pointer = [3, 1, 1, 0, 8, garbage | 16];
        assert_eq!(verdict(SYS_SENDTO, bad_pointer), Err(libc::EACCES));
        for nr in [SYS_CONNECT, SYS_BIND, SYS_SENDMSG] {
            assert_eq!(verdict(nr, [3, 8, 16, 0, 0, 0]), Err(libc::EACCES), "{nr}");
        }
        assert_eq!(verdict(SYS_SENDMMSG, [3, 8, 1, 0, 0, 0]), Err(libc::EACCES));
        let accept = libc::SYS_accept as i32;
        assert_eq!(verdict(accept, [0; 6]), Err(libc::EACCES));
        // Datagrams may go to the proxy's port, not to the rest of loopback.
        for (address, expected) in [
            ("127.0.0.1:23456", Ok(true)),
            ("127.0.0.1:23457", Err(libc::EACCES)),
            ("[::1]:23456", Err(libc::EACCES)),
        ] {
            let raw = sockaddr(address.parse().unwrap());
            let args = [3, 1, 1, 0, raw.as_ptr() as u64, raw.len() as u64];
            assert_eq!(verdict(SYS_SENDTO, args), expected, "{address}");
        }
    }

    #[test]
    fn fast_open_is_refused_wherever_it_is_asked_for() {
        // SAFETY: plain data, for which zero is a valid value.
        let message: libc::mmsghdr = unsafe { std::mem::zeroed() };
        let message = &raw const message as u64;
        for flag in [0, libc::MSG_FASTOPEN as u64] {
            let expected = if flag == 0 {
                Ok(true)
            } else {
                Err(libc::EOPNOTSUPP)
            };
            let flags = flag | libc::MSG_NOSIGNAL as u64;
            for (nr, args) in [
                (SYS_SENDTO, [3, 1, 1, flags, 0, 0]),
                (SYS_SENDMSG, [3, message, flags, 0, 0, 0]),
                (SYS_SENDMMSG, [3, message, 1, flags, 0, 0]),
            ] {
                assert_eq!(verdict(nr, args), expected, "{nr}");
            }
        }
    }

    #[test]
    fn no_connect_continues() {
        for path in [&b"\0px-abstract"[..], b"/proc/self/exe\0"] {
            let mut raw = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
            raw.extend(path);
            let args = [3, raw.as_ptr() as u64, raw.len() as u64, 0, 0, 0];
            assert_eq!(verdict(SYS_CONNECT, args), Ok(false));
            assert_eq!(verdict(SYS_BIND, args), Ok(true));
        }
    }

    fn socket(domain: libc::c_int, kind: libc::c_int) -> OwnedFd {
        // SAFETY: scalar arguments; on success a new descriptor.
        unsafe { new_fd(libc::socket(domain, kind | libc::SOCK_CLOEXEC, 0).into()) }.unwrap()
    }

    fn reuse_port(socket: &OwnedFd) {
        let on: libc::c_int = 1;
        // SAFETY: a live integer of the stated size.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&raw const on).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(result, 0);
    }

    /// Stop listening. Dropping is not enough: a child that another test has
    /// just forked holds every descriptor until it executes its program.
    fn stop(socket: impl AsRawFd) {
        // SAFETY: scalar arguments on an open socket.
        assert_eq!(
            unsafe { libc::shutdown(socket.as_raw_fd(), libc::SHUT_RDWR) },
            0
        );
    }

    /// Bind as the target does without the broker.
    fn bind_outside(socket: &OwnedFd, address: SocketAddr) {
        let raw = sockaddr(address);
        let length = raw.len() as libc::socklen_t;
        // SAFETY: a live buffer of the stated length.
        let bound = unsafe { libc::bind(socket.as_raw_fd(), raw.as_ptr().cast(), length) };
        assert_eq!(bound, 0, "{address}: {}", io::Error::last_os_error());
    }

    fn listen_outside(socket: &OwnedFd, address: SocketAddr) {
        bind_outside(socket, address);
        // SAFETY: scalar arguments.
        assert_eq!(unsafe { libc::listen(socket.as_raw_fd(), 8) }, 0);
    }

    /// No connect of the broker's is in progress.
    fn idle(_: u64) -> bool {
        false
    }

    fn requested(nr: i32, address: SocketAddr) -> Verdict<Option<Request>> {
        let raw = sockaddr(address);
        let args = [3, raw.as_ptr() as u64, raw.len() as u64, 0, 0, 0];
        judge(&call(nr, args), PORT, &mut nothing_hidden())
    }

    #[test]
    fn binds_are_made_by_the_broker_and_only_on_loopback() {
        for address in [
            "127.0.0.1:0",
            "127.0.0.53:53",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:0",
        ] {
            let address: SocketAddr = address.parse().unwrap();
            let request = requested(SYS_BIND, address);
            assert!(
                matches!(request, Ok(Some(Request::Bind(copy))) if copy == address),
                "{address}: {request:?}"
            );
        }
        for address in [
            "0.0.0.0:0",
            "[::]:0",
            "[::ffff:0.0.0.0]:0",
            "192.168.1.2:0",
            "[fe80::1]:0",
        ] {
            let request = requested(SYS_BIND, address.parse().unwrap());
            assert!(matches!(request, Err(libc::EACCES)), "{address}");
        }
        // The kernel takes this for 0.0.0.0 on an IPv4 socket.
        let mut unspecified = sockaddr("0.0.0.0:0".parse().unwrap());
        unspecified[..2].copy_from_slice(&(libc::AF_UNSPEC as u16).to_ne_bytes());
        let args = [3, unspecified.as_ptr() as u64, 16, 0, 0, 0];
        assert_eq!(verdict(SYS_BIND, args), Err(libc::EACCES));
        let request = judge(
            &call(SYS_LISTEN, [3, 7 << 32 | 5, 0, 0, 0, 0]),
            PORT,
            &mut nothing_hidden(),
        );
        assert!(matches!(request, Ok(Some(Request::Listen(5)))));
    }

    #[test]
    fn the_kernel_decides_the_rest_of_a_bind() {
        let local = |socket: &OwnedFd| local_address(socket).unwrap();
        let tcp = socket(libc::AF_INET, libc::SOCK_STREAM);
        bind(&tcp, "127.0.0.1:0".parse().unwrap()).unwrap();
        let bound = local(&tcp);
        assert!(bound.ip().is_loopback() && bound.port() != 0);
        assert_eq!(
            bind(&tcp, "127.0.0.1:0".parse().unwrap()),
            Err(libc::EINVAL)
        );
        let other = socket(libc::AF_INET, libc::SOCK_STREAM);
        assert_eq!(bind(&other, bound), Err(libc::EADDRINUSE));
        let v6 = socket(libc::AF_INET6, libc::SOCK_STREAM);
        assert_eq!(bind(&v6, bound), Err(libc::EINVAL));
        bind(&v6, "[::ffff:127.0.0.1]:0".parse().unwrap()).unwrap();
        let start = fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start");
        let privileged =
            start.is_ok_and(|start| start.trim().parse().is_ok_and(|start: u16| start > 1));
        // SAFETY: cannot fail.
        if unsafe { libc::geteuid() } != 0 && privileged {
            assert_eq!(
                bind(&other, "127.0.0.1:1".parse().unwrap()),
                Err(libc::EACCES)
            );
        }
        let udp = socket(libc::AF_INET, libc::SOCK_DGRAM);
        assert_eq!(
            bind(&udp, "127.0.0.1:0".parse().unwrap()),
            Err(libc::EACCES)
        );
        assert_eq!(local(&udp).port(), 0);
    }

    #[test]
    fn listening_keeps_to_loopback() {
        let mut listening = Listening::default();
        let accepting = |socket: &OwnedFd| {
            option::<i32>(socket, libc::SOL_SOCKET, libc::SO_ACCEPTCONN).unwrap()
        };
        let cookie =
            |socket: &OwnedFd| option::<u64>(socket, libc::SOL_SOCKET, libc::SO_COOKIE).unwrap();
        let has = |listening: &Listening, cookie| listening.0.iter().any(|&(_, own)| own == cookie);
        for (domain, loopback) in [
            (libc::AF_INET, IpAddr::from(Ipv4Addr::LOCALHOST)),
            (libc::AF_INET6, Ipv6Addr::LOCALHOST.into()),
        ] {
            let unbound = socket(domain, libc::SOCK_STREAM);
            listen(&unbound, 8, &mut listening, idle).unwrap();
            let address = local_address(&unbound).unwrap();
            assert_eq!(address.ip(), loopback);
            assert_ne!(address.port(), 0);
            assert_eq!(accepting(&unbound), 1);
            assert!(has(&listening, cookie(&unbound)));
        }

        let wildcard = socket(libc::AF_INET, libc::SOCK_STREAM);
        let raw = sockaddr("0.0.0.0:0".parse().unwrap());
        // SAFETY: a live buffer of the stated length.
        let bound = unsafe { libc::bind(wildcard.as_raw_fd(), raw.as_ptr().cast(), 16) };
        assert_eq!(bound, 0);
        assert_eq!(
            listen(&wildcard, 8, &mut listening, idle),
            Err(libc::EACCES)
        );
        assert_eq!(accepting(&wildcard), 0);

        let udp = socket(libc::AF_INET, libc::SOCK_DGRAM);
        assert_eq!(listen(&udp, 8, &mut listening, idle), Err(libc::EACCES));
        let (unix, _) = UnixStream::pair().unwrap();
        assert_eq!(
            listen(&unix.into(), 8, &mut listening, idle),
            Err(libc::EINVAL)
        );

        // One that listened before it came to the sandbox.
        let outside: OwnedFd = TcpListener::bind("127.0.0.1:0").unwrap().into();
        listen(&outside, 8, &mut listening, idle).unwrap();
        assert!(!has(&listening, cookie(&outside)));

        // A closed listener is forgotten when the next one on its port starts.
        // The port stays bound in between, out of reach of other processes.
        let closed = socket(libc::AF_INET, libc::SOCK_STREAM);
        reuse_port(&closed);
        listen(&closed, 8, &mut listening, idle).unwrap();
        let (gone, address) = (cookie(&closed), local_address(&closed).unwrap());
        let next = socket(libc::AF_INET, libc::SOCK_STREAM);
        reuse_port(&next);
        bind(&next, address).unwrap();
        stop(closed);
        listen(&next, 8, &mut listening, idle).unwrap();
        assert!(!has(&listening, gone));
        assert!(has(&listening, cookie(&next)));
    }

    /// A connect that is under way could undo the check before `listen`.
    #[test]
    fn a_connecting_socket_does_not_listen() {
        let mut listening = Listening::default();
        // Takes no more connections, so a connect stays in SYN_SENT.
        let full = TcpListener::bind("127.0.0.1:0").unwrap();
        // SAFETY: scalar arguments on an open listener.
        assert_eq!(unsafe { libc::listen(full.as_raw_fd(), 0) }, 0);
        let address = full.local_addr().unwrap();
        let nonblocking = || socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_NONBLOCK);
        let queued = [(); 3].map(|()| nonblocking());
        for socket in &queued {
            let _ = connect(socket, &Peer::Loopback(address), PORT);
        }
        let client = nonblocking();
        let state = option::<u8>(&client, libc::IPPROTO_TCP, libc::TCP_INFO);
        assert_eq!(
            connect(&client, &Peer::Loopback(address), PORT),
            Err(libc::EINPROGRESS)
        );
        assert_ne!(
            state,
            option::<u8>(&client, libc::IPPROTO_TCP, libc::TCP_INFO)
        );
        assert_eq!(listen(&client, 8, &mut listening, idle), Err(libc::EINVAL));
        // Back to unbound, as `shutdown` makes it at any moment.
        // SAFETY: scalar arguments on an open socket.
        assert_eq!(
            unsafe { libc::shutdown(client.as_raw_fd(), libc::SHUT_RDWR) },
            0
        );
        listen(&client, 8, &mut listening, idle).unwrap();
        assert!(local_address(&client).unwrap().ip().is_loopback());

        let other = socket(libc::AF_INET, libc::SOCK_STREAM);
        let busy = cookie(&other).unwrap();
        let connecting = |cookie| cookie == busy;
        assert_eq!(
            listen(&other, 8, &mut listening, connecting),
            Err(libc::EINVAL)
        );
        assert_eq!(local_address(&other).unwrap().port(), 0);
    }

    #[test]
    fn only_the_sandboxs_own_listeners_are_reachable() {
        let mut listening = Listening::default();
        let reach = |address: SocketAddr, listening: &Listening| {
            reachable(
                &socket(libc::AF_INET6, libc::SOCK_STREAM),
                address,
                listening,
            )
        };
        let own = socket(libc::AF_INET, libc::SOCK_STREAM);
        reuse_port(&own);
        listen(&own, 8, &mut listening, idle).unwrap();
        let address = local_address(&own).unwrap();
        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), address.port());
        assert_eq!(reach(address, &listening), Ok(()));
        assert_eq!(reach(mapped, &listening), Ok(()));
        let client = socket(libc::AF_INET, libc::SOCK_STREAM);
        connect(&client, &Peer::Loopback(address), PORT).unwrap();
        let elsewhere = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), address.port());
        assert_eq!(reach(elsewhere, &listening), Err(libc::ECONNREFUSED));
        let udp = socket(libc::AF_INET, libc::SOCK_DGRAM);
        assert_eq!(reachable(&udp, address, &listening), Err(libc::EACCES));

        // The host's listener shares the port.
        let host = socket(libc::AF_INET, libc::SOCK_STREAM);
        reuse_port(&host);
        listen_outside(&host, address);
        assert_eq!(reach(address, &listening), Err(libc::ECONNREFUSED));
        stop(host);
        assert_eq!(reach(address, &listening), Ok(()));

        // Gone, and taken over by the host; the port stays bound throughout.
        let host = socket(libc::AF_INET, libc::SOCK_STREAM);
        reuse_port(&host);
        bind_outside(&host, address);
        stop(own);
        assert_eq!(reach(address, &listening), Err(libc::ECONNREFUSED));
        // SAFETY: scalar arguments.
        assert_eq!(unsafe { libc::listen(host.as_raw_fd(), 8) }, 0);
        assert_eq!(reach(address, &listening), Err(libc::ECONNREFUSED));
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let other = other.local_addr().unwrap();
        assert_eq!(reach(other, &listening), Err(libc::ECONNREFUSED));

        // The host's `0.0.0.0` does not take IPv6, its `::` does. Another
        // process may hold [::1] on the port that IPv4 had free.
        let (own, v4) = (0..20)
            .find_map(|_| {
                let v4 = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
                let own = socket(libc::AF_INET6, libc::SOCK_STREAM);
                let port = v4.local_addr().unwrap().port();
                bind(&own, SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port)).ok()?;
                Some((own, v4))
            })
            .unwrap();
        listen(&own, 8, &mut listening, idle).unwrap();
        let address = local_address(&own).unwrap();
        assert_eq!(reach(address, &listening), Ok(()));
        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), address.port());
        assert_eq!(reach(mapped, &listening), Err(libc::ECONNREFUSED));
        drop(v4);
        let v6 = socket(libc::AF_INET6, libc::SOCK_STREAM);
        listen_outside(&v6, SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0));
        let port = local_address(&v6).unwrap().port();
        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
        assert_eq!(reach(mapped, &listening), Err(libc::ECONNREFUSED));
    }

    #[test]
    fn hidden_sockets_are_recognized_by_identity() {
        let dir = std::env::temp_dir().join(format!("px-broker-{}", std::process::id()));
        fs::create_dir_all(dir.join("services/deep")).unwrap();
        let sockets = ["services/deep/private", "bus", "gpg"].map(|name| dir.join(name));
        let listen = |path: &PathBuf| UnixListener::bind(path).unwrap();
        let _listeners = sockets.each_ref().map(listen);
        let paths = vec![dir.join("services"), dir.join("bus"), dir.join("later")];
        let mut hidden = Hidden::new(paths);
        let mut error = |path: &str| open_socket(pid(), &dir.join(path), &mut hidden).err();

        assert_eq!(error("gpg"), None);
        assert_eq!(error("none"), Some(libc::ENOENT));
        assert_eq!(error("bus"), Some(libc::EACCES));
        assert_eq!(error("services/deep/private"), Some(libc::EACCES));
        symlink(&sockets[1], dir.join("link")).unwrap();
        assert_eq!(error("link"), Some(libc::EACCES));
        fs::hard_link(&sockets[1], dir.join("hard")).unwrap();
        assert_eq!(error("hard"), Some(libc::EACCES));
        // Out of the way of the name that is hidden.
        fs::rename(&sockets[1], dir.join("moved")).unwrap();
        assert_eq!(error("moved"), Some(libc::EACCES));
        fs::rename(dir.join("services"), dir.join("renamed")).unwrap();
        assert_eq!(error("renamed/deep/private"), Some(libc::EACCES));
        // A service that was started, or restarted, after the target.
        let _new = ["bus", "later"].map(|name| listen(&dir.join(name)));
        assert_eq!(error("bus"), Some(libc::EACCES));
        assert_eq!(error("later"), Some(libc::EACCES));
        assert_eq!(error("gpg"), None);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Otherwise it could hit the answer to the caller, which then hangs. Too
    /// rare to be caught by watching the whole.
    #[test]
    fn abandoning_interrupts_nothing_but_the_connect() {
        let is_pending = || {
            // SAFETY: `sigpending` fills the live set.
            unsafe {
                let mut signals = std::mem::zeroed();
                libc::sigpending(&raw mut signals);
                libc::sigismember(&raw const signals, ABANDON) == 1
            }
        };
        prepare_abandoning();
        let blocked = move || {
            // SAFETY: the calling thread exists.
            unsafe { libc::pthread_kill(libc::pthread_self(), ABANDON) };
            is_pending()
        };
        let thread = thread::spawn(move || {
            let before = blocked();
            let during = interruptible(blocked);
            (before, during, blocked())
        });
        assert_eq!(thread.join().unwrap(), (true, false, true));
    }

    #[test]
    fn a_child_that_dies_before_the_handshake_ends_the_broker() {
        let (control, child_end) = UnixStream::pair().unwrap();
        drop(child_end);
        serve_connect_broker(pid() as i32, control, PORT);
        // Nor does a made-up descriptor number get an acknowledgement.
        let (control, mut child_end) = UnixStream::pair().unwrap();
        child_end
            .write_all(&handover(i32::MAX, &[]).unwrap())
            .unwrap();
        serve_connect_broker(pid() as i32, control, PORT);
        assert_eq!(child_end.read(&mut [0u8; 1]).unwrap(), 0);
    }
}
