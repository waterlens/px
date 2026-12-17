//! `px __connect`: the `ProxyCommand` of ssh inside the sandbox. Asks mihomo
//! for a tunnel with HTTP `CONNECT` and joins it to stdin and stdout.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::thread;

use anyhow::{Context, bail, ensure};

use crate::relay;
use crate::types::{CONNECT, Outcome, Result};

/// More than any proxy needs to say yes.
const REPLY_MAX: usize = 16 * 1024;

/// `args`: `<proxy port> <host> <port>`.
pub fn run(args: &[OsString]) -> Result<Outcome> {
    let [proxy, host, port] = args else {
        bail!("usage: px {CONNECT} <proxy port> <host> <port>");
    };
    let proxy = port_number(proxy).context("invalid proxy port")?;
    let target = authority(host.as_bytes(), port_number(port).context("invalid port")?)?;
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy))
        .with_context(|| format!("cannot connect to the proxy on port {proxy}"))?;
    handshake(&mut stream, &target)?;
    join(stream)?;
    Ok(Outcome::Exited(0))
}

fn port_number(arg: &OsString) -> Result<u16> {
    let port: u16 = arg.to_str().context("not a number")?.parse()?;
    ensure!(port != 0, "port 0");
    Ok(port)
}

/// `host:port`, with an IPv6 address in brackets.
fn authority(host: &[u8], port: u16) -> Result<String> {
    let host = std::str::from_utf8(host).context("the host name is not UTF-8")?;
    ensure!(
        !host.is_empty() && !host.contains(|c: char| c.is_control() || c == ' '),
        "invalid host name {host:?}"
    );
    if host.contains(':') && !host.starts_with('[') {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

/// Read the reply one byte at a time: whatever follows it is the server's.
fn handshake(stream: &mut TcpStream, target: &str) -> Result<()> {
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .context("cannot talk to the proxy")?;
    let mut reply = Vec::new();
    let mut byte = [0u8];
    while !(reply.ends_with(b"\r\n\r\n") || reply.ends_with(b"\n\n")) {
        ensure!(reply.len() < REPLY_MAX, "the proxy's reply is too long");
        match stream.read(&mut byte) {
            Ok(0) => bail!("the proxy closed the connection to {target}"),
            Ok(_) => reply.push(byte[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error).context("cannot read the proxy's reply"),
        }
    }
    let status = String::from_utf8_lossy(&reply);
    let status = status.lines().next().unwrap_or_default();
    let code = status
        .strip_prefix("HTTP/1.")
        .and_then(|rest| rest.get(1..).and_then(|rest| rest.strip_prefix(' ')))
        .and_then(|rest| rest.get(..3));
    ensure!(
        code.is_some_and(|code| code.starts_with('2') && code.bytes().all(|b| b.is_ascii_digit())),
        "the proxy refused {target}: {}",
        status.escape_debug()
    );
    Ok(())
}

/// Until the proxy ends the connection. End of input is passed on, but ssh may
/// keep its end open after the server has gone.
fn join(stream: TcpStream) -> Result<()> {
    let upstream = stream.try_clone()?;
    let stdin = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    thread::Builder::new().spawn(move || {
        let _ = relay::pump(&mut &stdin, &mut &upstream);
        let _ = upstream.shutdown(Shutdown::Write);
    })?;
    // Not `io::stdout()`: that one buffers lines.
    let mut stdout = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    relay::pump(&mut &stream, &mut stdout).context("connection lost")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn hosts_are_checked_and_ipv6_gets_brackets() {
        assert_eq!(authority(b"example.com", 22).unwrap(), "example.com:22");
        assert_eq!(authority(b"::1", 2222).unwrap(), "[::1]:2222");
        assert_eq!(authority(b"[::1]", 22).unwrap(), "[::1]:22");
        assert_eq!(authority(b"10.0.0.1", 22).unwrap(), "10.0.0.1:22");
        for bad in [&b""[..], b"a b", b"a\r\nX: y", b"a\0", b"\xff"] {
            assert!(authority(bad, 22).is_err(), "{bad:?}");
        }
        assert!(port_number(&"0".into()).is_err());
        assert!(port_number(&"65536".into()).is_err());
        assert_eq!(port_number(&"65535".into()).unwrap(), 65535);
    }

    /// A proxy that answers `reply` and then sends `banner` right behind it.
    fn proxy(
        reply: &'static [u8],
        banner: &'static [u8],
    ) -> (TcpStream, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8];
            while !request.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let mut answer = reply.to_vec();
            answer.extend(banner);
            let _ = client.write_all(&answer);
            request
        });
        (TcpStream::connect(address).unwrap(), server)
    }

    #[test]
    fn the_reply_is_consumed_and_nothing_more() {
        let (mut stream, server) = proxy(
            b"HTTP/1.1 200 Connection established\r\nX: y\r\n\r\n",
            b"SSH-2.0-test\r\n",
        );
        handshake(&mut stream, "[::1]:22").unwrap();
        assert_eq!(
            server.join().unwrap(),
            b"CONNECT [::1]:22 HTTP/1.1\r\nHost: [::1]:22\r\n\r\n"
        );
        let mut banner = String::new();
        stream.read_to_string(&mut banner).unwrap();
        assert_eq!(banner, "SSH-2.0-test\r\n");
    }

    #[test]
    fn only_2xx_is_success() {
        for reply in [
            &b"HTTP/1.1 502 Bad Gateway\r\n\r\n"[..],
            b"HTTP/1.0 403 Forbidden\r\n\r\n",
            b"SSH-2.0-not-a-proxy\r\n\r\n",
            b"HTTP/1.1 2\r\n\r\n",
            b"HTTP/1.1 20x\r\n\r\n",
            b"HTTP/1.1 200",
        ] {
            let (mut stream, server) = proxy(reply, b"");
            assert!(handshake(&mut stream, "h:22").is_err(), "{reply:?}");
            server.join().unwrap();
        }
        let (mut stream, server) = proxy(b"HTTP/1.0 204 OK\n\n", b"");
        handshake(&mut stream, "h:22").unwrap();
        server.join().unwrap();
    }

    #[test]
    fn an_endless_reply_is_cut_off() {
        static LONG: [u8; REPLY_MAX + 10] = [b'x'; REPLY_MAX + 10];
        let (mut stream, server) = proxy(&LONG, b"");
        let error = handshake(&mut stream, "h:22").unwrap_err().to_string();
        assert!(error.contains("too long"), "{error}");
        drop(stream);
        server.join().unwrap();
    }
}
