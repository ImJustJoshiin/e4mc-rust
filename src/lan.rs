//! Finds the port of this window's LAN world.
//!
//! The Fabric e4mc hooks the server's TCP listener with a mixin. Horizon's typed mod API
//! doesn't expose the LAN port, but Horizon announces an open LAN world exactly as vanilla
//! does: `[MOTD]text[/MOTD][AD]port[/AD]` on the multicast group 224.0.2.60:4445 every 1.5 s.
//! This watcher listens for those announcements while the player hosts their own world, and
//! only accepts a port that a TCP connection on this machine actually reaches.
//!
//! Horizon's own LAN world list binds 4445 without address reuse, so the watcher holds the
//! port only while it runs (the player is in their own world, not on the multiplayer
//! screen) and lets it go as soon as it is stopped.

use socket2::{Domain, Protocol, Socket, Type};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 2, 60);
const PORT: u16 = 4445;
/// Announcements come every 1.5 s; after this long without one the world counts as closed.
pub const FRESH: Duration = Duration::from_secs(6);

#[derive(Default)]
struct Seen {
    port: Option<u16>,
    at: Option<Instant>,
}

pub struct Watcher {
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Seen>>,
    thread: Option<JoinHandle<()>>,
}

impl Watcher {
    pub fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Seen::default()));
        let thread = {
            let (stop, seen) = (stop.clone(), seen.clone());
            std::thread::Builder::new()
                .name("e4mc-lan-watch".into())
                .spawn(move || watch(&stop, &seen))
                .ok()
        };
        Self { stop, seen, thread }
    }

    /// The port of a LAN world on this machine announced within `FRESH`.
    pub fn port(&self) -> Option<u16> {
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        match (seen.port, seen.at) {
            (Some(port), Some(at)) if at.elapsed() < FRESH => Some(port),
            _ => None,
        }
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn bind() -> std::io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT)).into())?;
    socket.join_multicast_v4(&GROUP, &Ipv4Addr::UNSPECIFIED)?;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    Ok(socket)
}

fn watch(stop: &AtomicBool, seen: &Mutex<Seen>) {
    let mut socket: Option<std::net::UdpSocket> = None;
    let mut buf = [0u8; 1024];
    // Ports already confirmed reachable on this machine, so a TCP probe runs once per port.
    let mut confirmed: Option<u16> = None;
    while !stop.load(Ordering::Relaxed) {
        let Some(sock) = socket.as_ref() else {
            match bind() {
                Ok(s) => socket = Some(s.into()),
                // The multiplayer screen may hold the port for a moment: try again shortly.
                Err(_) => std::thread::sleep(Duration::from_millis(750)),
            }
            continue;
        };
        let Ok((len, _from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let Some(port) = std::str::from_utf8(&buf[..len]).ok().and_then(parse_port) else {
            continue;
        };
        if confirmed != Some(port) {
            let local = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            if TcpStream::connect_timeout(&local, Duration::from_millis(300)).is_err() {
                continue;
            }
            confirmed = Some(port);
        }
        let mut seen = seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.port = Some(port);
        seen.at = Some(Instant::now());
    }
}

/// LanServerPinger.parseAddress, then the port: `[AD]25565[/AD]` or `[AD]host:25565[/AD]`.
fn parse_port(s: &str) -> Option<u16> {
    let motd_end = s.find("[/MOTD]")? + "[/MOTD]".len();
    let rest = s.get(motd_end..)?;
    let start = rest.find("[AD]")? + "[AD]".len();
    let end = start + rest.get(start..)?.find("[/AD]")?;
    let address = rest[start..end].trim();
    let port = address.rsplit(':').next()?;
    port.parse().ok().filter(|p| *p != 0)
}

#[cfg(test)]
mod tests {
    use super::parse_port;

    #[test]
    fn parses_vanilla_announcements() {
        assert_eq!(parse_port("[MOTD]Alex - World[/MOTD][AD]51234[/AD]"), Some(51234));
        assert_eq!(parse_port("[MOTD]x[/MOTD][AD]192.168.1.4:25565[/AD]"), Some(25565));
        assert_eq!(parse_port("[MOTD]x[/MOTD][AD]nope[/AD]"), None);
        assert_eq!(parse_port("[AD]25565[/AD]"), None);
    }
}
