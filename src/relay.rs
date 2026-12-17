//! Bidirectional byte relay between two stream sockets, used on both ends of
//! the Linux bridge (TCP <-> Unix).

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::thread;

const STACK: usize = 128 * 1024;

pub trait Duplex: Send + Sync + 'static {
    fn pump_to(&self, to: &mut dyn Write) -> io::Result<()>;
    fn writer(&self) -> Box<dyn Write + '_>;
    fn shutdown(&self, how: Shutdown);
}

/// Copy until the end of `from`. Not `io::copy`: on Linux that splices, and a
/// splice from a pipe into a socket blocks the other direction until it ends.
pub fn pump(from: &mut dyn Read, to: &mut dyn Write) -> io::Result<()> {
    let mut buffer = [0u8; 32 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => to.write_all(&buffer[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

macro_rules! duplex {
    ($($stream:ty),*) => {$(
        impl Duplex for $stream {
            fn pump_to(&self, to: &mut dyn Write) -> io::Result<()> {
                let mut from: &$stream = self;
                pump(&mut from, to)
            }
            fn writer(&self) -> Box<dyn Write + '_> {
                Box::new(self)
            }
            fn shutdown(&self, how: Shutdown) {
                // Fails only if the peer is already gone.
                let _ = <$stream>::shutdown(self, how);
            }
        }
    )*};
}
duplex!(TcpStream, UnixStream);

/// Relay until both directions are finished. Half-closes are propagated; an
/// error in either direction tears down both.
pub fn relay(a: &dyn Duplex, b: &dyn Duplex) {
    let one_way = |from: &dyn Duplex, to: &dyn Duplex| match from.pump_to(&mut *to.writer()) {
        Ok(()) => to.shutdown(Shutdown::Write),
        Err(_) => {
            from.shutdown(Shutdown::Both);
            to.shutdown(Shutdown::Both);
        }
    };
    thread::scope(|scope| {
        let spawned = thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(scope, || one_way(a, b));
        if spawned.is_err() {
            a.shutdown(Shutdown::Both);
            b.shutdown(Shutdown::Both);
            return;
        }
        one_way(b, a);
    });
}

/// Run `handle` on its own small thread; dropping it (closing the connection)
/// is the right response if the thread cannot be created.
pub fn spawn_connection(handle: impl FnOnce() + Send + 'static) {
    let _ = thread::Builder::new().stack_size(STACK).spawn(handle);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relays_both_ways_and_propagates_half_close() {
        let (mut client, inner_a) = UnixStream::pair().unwrap();
        let (inner_b, mut server) = UnixStream::pair().unwrap();
        let relay_thread = thread::spawn(move || relay(&inner_a, &inner_b));
        client.write_all(b"ping").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        server.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"ping");
        server.write_all(b"pong").unwrap();
        drop(server);
        got.clear();
        client.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"pong");
        relay_thread.join().unwrap();
    }
}
