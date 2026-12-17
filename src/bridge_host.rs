//! Host end of the Linux bridge: connections that arrive on `bridge.sock` from
//! the isolated network namespace continue to mihomo on the host's loopback.

use std::net::TcpStream;
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;
use std::time::Duration;

use crate::relay;
use crate::types::LISTEN_HOST;

/// Accept until the process ends.
pub fn serve(listener: UnixListener, port: u16) {
    loop {
        match listener.accept() {
            Ok((guest, _)) => relay::spawn_connection(move || connect(&guest, port)),
            // Typically out of descriptors: let running connections finish.
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn connect(guest: &UnixStream, port: u16) {
    // On failure the guest sees its connection closed, as without the bridge.
    if let Ok(proxy) = TcpStream::connect((LISTEN_HOST, port)) {
        // Only an optimisation.
        let _ = proxy.set_nodelay(true);
        relay::relay(guest, &proxy);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};

    use super::*;
    use crate::tempdir::TempDir;

    #[test]
    fn relays_to_the_host_port() {
        let proxy = TcpListener::bind((LISTEN_HOST, 0)).unwrap();
        let port = proxy.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut stream, _) = proxy.accept().unwrap();
            let mut request = String::new();
            stream.read_to_string(&mut request).unwrap();
            stream.write_all(request.to_uppercase().as_bytes()).unwrap();
        });
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("bridge.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        thread::spawn(move || serve(listener, port));

        let mut guest = UnixStream::connect(&socket).unwrap();
        guest.write_all(b"hello").unwrap();
        guest.shutdown(Shutdown::Write).unwrap();
        let mut reply = String::new();
        guest.read_to_string(&mut reply).unwrap();
        assert_eq!(reply, "HELLO");
    }
}
