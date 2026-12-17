//! Decides about the network calls of a target in the host's network namespace.
//!
//! seccomp stops every connect, bind and send of the sandboxed processes until
//! this part of the supervisor has answered. Letting a call continue is only
//! safe if it can do no harm whatever its arguments are: the kernel reads the
//! descriptor and the address again, and another thread may have replaced both.
//! So no `connect` ever continues. The broker makes it itself, on the caller's
//! socket and to an address the caller cannot change. The price is that the
//! server behind a Unix socket sees the supervisor as its peer process; user
//! and group are the same.
//!
//! What continues:
//! * sends: without `MSG_FASTOPEN` TCP ignores their address, and neither D-Bus
//!   nor the resolvers take datagrams. That leaves a window to swap the address
//!   only for UDP sockets from outside the sandbox and for datagrams to a hidden
//!   Unix socket, such as systemd's `notify`, which starts nothing.
//! * binds of Unix sockets: swapped for a TCP address, Landlock refuses. Before
//!   ABI 4 the target gets a TCP server, which `listen` alone gives it as well.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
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
    SYS_BIND, SYS_CONNECT, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO, SeccompNotif, SockaddrInfo,
    continue_notif, notif_id_valid, read_mmsghdr_dests, read_msghdr_dest, read_notif_sockaddr,
    recv_notif, respond_notif_errno,
};

use super::check;
use crate::types;
use crate::util;

/// How often to look after connects that block.
const CHECK: Duration = Duration::from_millis(100);
/// Takes a thread of the broker out of a connect. Ignored by default, so one
/// that comes from elsewhere does no harm either.
const ABANDON: libc::c_int = libc::SIGURG;

/// `Err` is the errno the target gets.
type Verdict<T> = Result<T, i32>;

/// A permitted destination, independent of the target's memory.
#[derive(Debug)]
enum Peer {
    Proxy,
    /// The socket file itself (`O_PATH`), not its name.
    Path(File),
    /// A complete `sockaddr_un`.
    Abstract(Vec<u8>),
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
        let verdict = judge(&call, port, &mut hidden).and_then(|peer| match peer {
            Some(peer) => Ok(Some((caller_socket(&call)?, peer))),
            None => Ok(None),
        });
        // Was `pid` still the caller while its memory and files were read?
        if !waits(fd, call.id) {
            continue;
        }
        // Answers fail only if the caller has died since.
        let _ = match verdict {
            Ok(None) => continue_notif(fd, call.id),
            Ok(Some((socket, peer))) => {
                attempts.retain(|attempt| !attempt.thread.is_finished());
                match Attempt::start(filter, &call, socket, peer, port) {
                    Ok(attempt) => {
                        attempts.push(attempt);
                        Ok(())
                    }
                    Err(_) => respond_notif_errno(fd, call.id, libc::EAGAIN),
                }
            }
            Err(errno) => respond_notif_errno(fd, call.id, errno),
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
        Ok(Self { id, caller, thread })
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

/// The socket `call`, a connect, is about.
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
        Peer::Proxy => proxy_address(socket, port)?,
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

/// `127.0.0.1:port` as a `sockaddr` for this kind of socket.
fn proxy_address(socket: &OwnedFd, port: u16) -> Verdict<Vec<u8>> {
    let mut domain = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: both pointers are to live integers of the stated size.
    check(unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&raw mut domain).cast(),
            &raw mut length,
        )
    })
    .map_err(|error| errno(&error))?;
    let mut address = (domain as u16).to_ne_bytes().to_vec();
    address.extend(port.to_be_bytes());
    match domain {
        libc::AF_INET => {
            address.extend(Ipv4Addr::LOCALHOST.octets());
            address.extend([0; 8]);
        }
        libc::AF_INET6 => {
            address.extend([0; 4]); // flow label
            address.extend(Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets());
            address.extend([0; 4]); // scope
        }
        // What the kernel says about such an address for any other socket.
        _ => return Err(libc::EINVAL),
    }
    Ok(address)
}

/// `Some` for a connect, which the broker has to make, `None` to let the call
/// continue.
fn judge(call: &SeccompNotif, port: u16, hidden: &mut Hidden) -> Verdict<Option<Peer>> {
    let args = call.data.args;
    // C `int`s: the upper half of the register is undefined.
    let int = |index: usize| u64::from(args[index] as u32);
    let unreadable = |_| libc::EACCES;
    let (flags, destinations) = match call.data.nr {
        SYS_CONNECT => return peer(call.pid, args[1], int(2), port, hidden).map(Some),
        SYS_BIND => {
            let address = read_notif_sockaddr(call.pid, args[1], int(2)).map_err(unreadable)?;
            let unix = i32::from(address.family) == libc::AF_UNIX;
            return if unix { Ok(None) } else { Err(libc::EACCES) };
        }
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
        // For the kernel no length is the same as no destination.
        if length != 0 {
            peer(call.pid, pointer, length, port, hidden)?;
        }
    }
    Ok(None)
}

/// Read an address from the memory of `pid` and find what it may lead to.
fn peer(pid: u32, pointer: u64, length: u64, port: u16, hidden: &mut Hidden) -> Verdict<Peer> {
    let address = read_notif_sockaddr(pid, pointer, length).map_err(|_| libc::EACCES)?;
    match decide(&address, port)? {
        Destination::Proxy => Ok(Peer::Proxy),
        Destination::Path(path) => open_socket(pid, path, hidden).map(Peer::Path),
        Destination::Abstract => {
            // nono has checked the length. The memory may have changed since it
            // read the address, so only this copy counts.
            let mut raw = vec![0; length as usize];
            File::open(format!("/proc/{pid}/mem"))
                .and_then(|memory| memory.read_exact_at(&mut raw, pointer))
                .map_err(|_| libc::EACCES)?;
            let unix = raw.starts_with(&(libc::AF_UNIX as u16).to_ne_bytes());
            if unix && raw.get(2).is_none_or(|first| *first == 0) {
                Ok(Peer::Abstract(raw))
            } else {
                Err(libc::EACCES)
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum Destination<'a> {
    Proxy,
    Path(&'a Path),
    Abstract,
}

/// The policy: of the network only the proxy; Unix sockets by their own check.
fn decide(address: &SockaddrInfo, port: u16) -> Verdict<Destination<'_>> {
    match i32::from(address.family) {
        libc::AF_UNIX => Ok(address
            .unix_path
            .as_deref()
            .map_or(Destination::Abstract, Destination::Path)),
        libc::AF_INET | libc::AF_INET6 if address.is_loopback && address.port == port => {
            Ok(Destination::Proxy)
        }
        _ => Err(libc::EACCES),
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

    /// Have nono parse a real sockaddr in this process, as it would the target's.
    fn parse(address: &SocketAddr) -> SockaddrInfo {
        let mut raw = [0u8; 28];
        let length = match address {
            SocketAddr::V4(v4) => {
                raw[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
                raw[4..8].copy_from_slice(&v4.ip().octets());
                16
            }
            SocketAddr::V6(v6) => {
                raw[..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
                raw[8..24].copy_from_slice(&v6.ip().octets());
                28
            }
        };
        raw[2..4].copy_from_slice(&address.port().to_be_bytes());
        read_notif_sockaddr(pid(), raw.as_ptr() as u64, length).unwrap()
    }

    #[test]
    fn only_the_proxy_is_reachable_over_tcp() {
        for (address, allowed) in [
            ("127.0.0.1:23456", true),
            ("[::1]:23456", true),
            ("[::ffff:127.0.0.1]:23456", true),
            ("127.0.0.1:23457", false),
            ("0.0.0.0:23456", false),
            ("192.168.1.2:23456", false),
            ("1.1.1.1:443", false),
            ("[::ffff:1.1.1.1]:23456", false),
            ("[2606:4700:4700::1111]:23456", false),
        ] {
            let info = parse(&address.parse().unwrap());
            let expected = if allowed {
                Ok(Destination::Proxy)
            } else {
                Err(libc::EACCES)
            };
            assert_eq!(decide(&info, PORT), expected, "{address}");
        }
    }

    #[test]
    fn unknown_families_are_refused() {
        for family in [libc::AF_UNSPEC, libc::AF_NETLINK, libc::AF_VSOCK] {
            let info = SockaddrInfo {
                family: family as u16,
                port: PORT,
                is_loopback: true,
                unix_kind: None,
                unix_path: None,
            };
            assert_eq!(decide(&info, PORT), Err(libc::EACCES));
        }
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
        let listen = libc::SYS_listen as i32;
        assert_eq!(verdict(listen, [0; 6]), Err(libc::EACCES));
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
