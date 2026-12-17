//! The TCP listeners of the broker's network namespace, from the kernel's socket
//! diagnostics. Unlike /proc/net/tcp they come filtered by state and port, and
//! with the socket's cookie, which the kernel never gives to another socket.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::check;

/// From linux/sock_diag.h and linux/tcp_states.h.
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const TCP_LISTEN: u8 = 10;
/// `struct nlmsghdr`.
const HEADER: usize = 16;
/// `struct inet_diag_msg`.
const MESSAGE: usize = 72;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Listener {
    pub address: SocketAddr,
    pub cookie: u64,
}

/// The TCP listeners on `port`, or on every port for 0.
pub fn listeners(port: u16) -> io::Result<Vec<Listener>> {
    // SAFETY: scalar arguments; on success the result is a new descriptor.
    let socket = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    check(socket)?;
    // SAFETY: a new descriptor that nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(socket) };
    // The broker answers nothing while it waits here: never for long.
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: a live value of the stated size.
    check(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    })?;
    // The kernel fills at most 32 KiB at a time.
    let mut buffer = vec![0u8; 32 << 10];
    let mut found = Vec::new();
    // IPv4 first: the module that answers it, loaded on demand, answers IPv6
    // too, with nothing where IPv6 is off. Asked first, IPv6 would get ENOENT.
    for family in [libc::AF_INET, libc::AF_INET6] {
        request(&socket, family as u8, port)?;
        receive(&socket, &mut buffer, &mut found)?;
    }
    // The kernel's port filter is only a shortcut.
    found.retain(|listener| port == 0 || listener.address.port() == port);
    Ok(found)
}

/// Ask for a dump of the listeners of `family` (`struct inet_diag_req_v2`).
fn request(socket: &OwnedFd, family: u8, port: u16) -> io::Result<()> {
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    let mut request = Vec::with_capacity(HEADER + 56);
    request.extend(((HEADER + 56) as u32).to_ne_bytes());
    request.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request.extend(flags.to_ne_bytes());
    request.extend([0; 8]); // sequence number and port id
    request.extend([family, libc::IPPROTO_TCP as u8, 0, 0]);
    request.extend((1u32 << TCP_LISTEN).to_ne_bytes());
    request.extend(port.to_be_bytes());
    request.extend([0; 46]); // the rest of `struct inet_diag_sockid`
    // SAFETY: pointer and length describe a live buffer.
    let sent = unsafe {
        libc::send(
            socket.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
        )
    };
    check(sent as i64)
}

fn receive(socket: &OwnedFd, buffer: &mut [u8], found: &mut Vec<Listener>) -> io::Result<()> {
    let invalid = || io::Error::from_raw_os_error(libc::EIO);
    loop {
        // SAFETY: pointer and length describe a live buffer.
        let length = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
            )
        };
        check(length as i64)?;
        // Empty, or cut off: the end of the dump would never come.
        let mut rest = match buffer.get(..length as usize) {
            Some(rest) if !rest.is_empty() => rest,
            _ => return Err(invalid()),
        };
        while !rest.is_empty() {
            let word = |at: usize| u32::from_ne_bytes(rest[at..at + 4].try_into().unwrap());
            let half = |at: usize| u16::from_ne_bytes(rest[at..at + 2].try_into().unwrap());
            let size = word(0) as usize;
            if size < HEADER + 4 || size > rest.len() {
                return Err(invalid());
            }
            // Set if the sockets changed while the kernel went through them.
            if half(6) & libc::NLM_F_DUMP_INTR as u16 != 0 {
                return Err(io::Error::from_raw_os_error(libc::EAGAIN));
            }
            match i32::from(half(4)) {
                libc::NLMSG_DONE | libc::NLMSG_ERROR => {
                    return match word(HEADER) as i32 {
                        0 => Ok(()),
                        error => Err(io::Error::from_raw_os_error(-error)),
                    };
                }
                _ if half(4) == SOCK_DIAG_BY_FAMILY && size >= HEADER + MESSAGE => {
                    found.extend(listener(&rest[HEADER..size]));
                }
                _ => return Err(invalid()),
            }
            // Messages are aligned to four bytes.
            rest = rest.get(size.next_multiple_of(4)..).unwrap_or_default();
        }
    }
}

/// From a `struct inet_diag_msg`.
fn listener(message: &[u8]) -> Option<Listener> {
    let (family, state) = (i32::from(message[0]), message[1]);
    let port = u16::from_be_bytes([message[4], message[5]]);
    let source = &message[8..24];
    let ip = match family {
        libc::AF_INET => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&source[..4]).ok()?)),
        libc::AF_INET6 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(source).ok()?)),
        _ => return None,
    };
    let word = |at: usize| u32::from_ne_bytes(message[at..at + 4].try_into().unwrap());
    let cookie = u64::from(word(44)) | u64::from(word(48)) << 32;
    (state == TCP_LISTEN).then_some(Listener {
        address: SocketAddr::new(ip, port),
        cookie,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    fn cookie(socket: &impl AsRawFd) -> u64 {
        let mut cookie = 0u64;
        let mut length = size_of::<u64>() as libc::socklen_t;
        // SAFETY: both pointers are to live values of the stated size.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_COOKIE,
                (&raw mut cookie).cast(),
                &raw mut length,
            )
        };
        assert_eq!(result, 0);
        cookie
    }

    /// Replies the kernel should never give must not keep the broker waiting.
    #[test]
    fn odd_replies_end_the_dump() {
        let message = |kind: u16, payload: &[u8]| {
            let size = (HEADER + payload.len()) as u32;
            let header = [&size.to_ne_bytes()[..], &kind.to_ne_bytes(), &[0; 10]].concat();
            [&header[..], payload].concat()
        };
        let mut listener = [0u8; MESSAGE];
        listener[..2].copy_from_slice(&[libc::AF_INET as u8, TCP_LISTEN]);
        listener[4..6].copy_from_slice(&80u16.to_be_bytes());
        listener[8..12].copy_from_slice(&[127, 0, 0, 1]);
        listener[44] = 7;
        let done = message(libc::NLMSG_DONE as u16, &0i32.to_ne_bytes());
        let failed = message(libc::NLMSG_ERROR as u16, &(-libc::EPERM).to_ne_bytes());
        let reply = message(SOCK_DIAG_BY_FAMILY, &listener);
        for (datagrams, expected) in [
            (vec![[&reply[..], &done].concat()], Ok(1)),
            (vec![reply.clone(), done], Ok(1)),
            (vec![failed], Err(libc::EPERM)),
            (vec![reply.clone(), Vec::new()], Err(libc::EIO)),
            (vec![vec![0; 40 << 10]], Err(libc::EIO)),
            (vec![reply[..20].to_vec()], Err(libc::EIO)),
        ] {
            let (ours, kernel) = std::os::unix::net::UnixDatagram::pair().unwrap();
            for datagram in &datagrams {
                kernel.send(datagram).unwrap();
            }
            let mut found = Vec::new();
            let result = receive(&ours.into(), &mut [0; 32 << 10], &mut found);
            let result = result
                .map(|()| found.len())
                .map_err(|error| error.raw_os_error().unwrap());
            let sizes: Vec<usize> = datagrams.iter().map(Vec::len).collect();
            assert_eq!(result, expected, "{sizes:?}");
        }
    }

    #[test]
    fn listeners_are_found_by_port_with_their_cookie() {
        let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = v4.local_addr().unwrap();
        let v6 = TcpListener::bind(("::1", address.port())).ok();
        // Neither a connection nor the accepted end is a listener.
        let client = TcpStream::connect(address).unwrap();
        let (server, _) = v4.accept().unwrap();

        // Other processes may listen on the same port at other addresses.
        let found = listeners(address.port()).unwrap();
        assert!(
            found
                .iter()
                .all(|listener| listener.address.port() == address.port())
        );
        let mut expected = vec![Listener {
            address,
            cookie: cookie(&v4),
        }];
        if let Some(v6) = &v6 {
            expected.push(Listener {
                address: v6.local_addr().unwrap(),
                cookie: cookie(v6),
            });
        }
        assert!(expected.iter().all(|listener| found.contains(listener)));

        let all = listeners(0).unwrap();
        assert!(expected.iter().all(|listener| all.contains(listener)));
        let others = [cookie(&client), cookie(&server)];
        assert!(!all.iter().any(|listener| others.contains(&listener.cookie)));
        // Not just dropped: a child that another test has just forked holds
        // every descriptor until it executes its program.
        for listener in [Some(&v4), v6.as_ref()].into_iter().flatten() {
            // SAFETY: scalar arguments on an open socket.
            assert_eq!(
                unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) },
                0
            );
        }
        let after = listeners(address.port()).unwrap();
        assert!(!after.iter().any(|listener| expected.contains(listener)));
    }
}
