//! The e4mc relay client ("quiclime"), ported from e4mc's `QuiclimeSession`.
//!
//! 1. Ask the broker (`https://broker.e4mc.link/getBestRelay`) for the nearest relay (`https.rs`).
//! 2. Connect to it over QUIC with ALPN `quiclime`.
//! 3. Open one bidirectional control stream and send `request_domain_assignment`; every
//!    control message is JSON prefixed with its length as a VarInt.
//! 4. The relay answers `domain_assignment_complete` with the public address.
//! 5. Each player who joins that address arrives as a new bidirectional stream opened by the
//!    relay, carrying the raw Minecraft connection. The Java mod hands that stream to the
//!    server's channel pipeline; here it is piped into the LAN world's TCP port.
//!
//! Dialtone (e4mc's optional peer-to-peer upgrade through iroh) is not ported: every player
//! goes through the relay, which is what e4mc falls back to anyway.

use serde::Deserialize;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, mpsc},
    thread::JoinHandle,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
};

const BROKER_HOST: &str = "broker.e4mc.link";
const BROKER_PATH: &str = "/getBestRelay";
const ALPN: &[u8] = b"quiclime";

/// What the session tells the game thread.
pub enum Event {
    Domain(String),
    Broadcast(String),
    Failed(String),
    Stopped,
}

/// The broker's answer: the relay to use.
#[derive(Deserialize)]
struct Broker {
    id: String,
    host: String,
    port: u16,
}

impl Broker {
    fn fetch() -> Result<Self, String> {
        let (status, body) = crate::https::get(BROKER_HOST, BROKER_PATH).map_err(|e| format!("e4mc's broker: {e}"))?;
        if status != 200 {
            return Err(format!("e4mc's broker answered HTTP {status}"));
        }
        serde_json::from_slice(&body).map_err(|e| format!("e4mc's broker answer unreadable: {e}"))
    }
}

#[derive(Deserialize)]
struct Control {
    kind: String,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

pub struct Session {
    pub port: u16,
    stop: watch::Sender<bool>,
    events: mpsc::Receiver<Event>,
    thread: Option<JoinHandle<()>>,
}

impl Session {
    /// Starts sharing the LAN world listening on `port` (on this machine).
    pub fn start(port: u16) -> Self {
        let (stop, stop_rx) = watch::channel(false);
        let (tx, events) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("e4mc-session".into())
            .spawn(move || {
                let result = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_name("e4mc-io")
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())
                    .and_then(|rt| rt.block_on(run(port, &tx, stop_rx)));
                match result {
                    Ok(()) => {
                        let _ = tx.send(Event::Stopped);
                    }
                    Err(e) => {
                        log::error!("e4mc: {e}");
                        let _ = tx.send(Event::Failed(e));
                    }
                }
            })
            .ok();
        Self { port, stop, events, thread }
    }

    /// Events since the last call, oldest first.
    pub fn drain(&self) -> Vec<Event> {
        self.events.try_iter().collect()
    }

    /// Closes the relay connection; players on it are disconnected.
    pub fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(thread) = self.thread.take() {
            // The session closes within a second or two; don't hold the game thread for it.
            std::thread::spawn(move || {
                let _ = thread.join();
            });
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

fn client_config() -> Result<quinn::ClientConfig, String> {
    let crypto = crate::tls13::ClientConfig::new(ALPN);
    // The Java client's transport parameters.
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(512u32.into())
        .max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(10)).map_err(|e| e.to_string())?,
        ))
        .keep_alive_interval(Some(Duration::from_secs(3)))
        .stream_receive_window(1_250_000u32.into())
        .receive_window(quinn::VarInt::MAX);
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

async fn run(port: u16, tx: &mpsc::Sender<Event>, mut stop: watch::Receiver<bool>) -> Result<(), String> {
    let relay = tokio::task::spawn_blocking(Broker::fetch).await.map_err(|e| e.to_string())??;
    log::info!("e4mc: using relay {} ({}:{})", relay.id, relay.host, relay.port);
    let addr = tokio::net::lookup_host((relay.host.as_str(), relay.port))
        .await
        .map_err(|e| format!("cannot resolve {}: {e}", relay.host))?
        .next()
        .ok_or_else(|| format!("{} has no address", relay.host))?;
    let bind: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        "[::]:0".parse().expect("valid address")
    };
    let socket = std::net::UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    let endpoint_config =
        quinn::EndpointConfig::new(Arc::new(crate::quic_crypto::ResetKey::random()));
    let runtime = Arc::new(quinn::TokioRuntime);
    let mut endpoint = quinn::Endpoint::new(endpoint_config, None, socket, runtime)
        .map_err(|e| e.to_string())?;
    endpoint.set_default_client_config(client_config()?);
    let conn = endpoint
        .connect(addr, &relay.host)
        .map_err(|e| e.to_string())?
        .await
        .map_err(|e| format!("cannot reach the relay: {e}"))?;

    let (mut control_tx, mut control_rx) = conn.open_bi().await.map_err(|e| e.to_string())?;
    write_message(&mut control_tx, r#"{"kind":"request_domain_assignment"}"#)
        .await
        .map_err(|e| e.to_string())?;

    let control_events = tx.clone();
    let control = tokio::spawn(async move {
        loop {
            let message = match read_message(&mut control_rx).await {
                Ok(Some(m)) => m,
                Ok(None) | Err(_) => break,
            };
            let Ok(msg) = serde_json::from_slice::<Control>(&message) else {
                log::warn!("e4mc: unreadable control message");
                continue;
            };
            match msg.kind.as_str() {
                "domain_assignment_complete" => {
                    if let Some(domain) = msg.domain {
                        log::info!("e4mc: domain assigned: {domain}");
                        let _ = control_events.send(Event::Domain(domain));
                    }
                }
                "request_message_broadcast" => {
                    if let Some(message) = msg.message {
                        let _ = control_events.send(Event::Broadcast(message));
                    }
                }
                other => log::debug!("e4mc: control message {other}"),
            }
        }
    });

    let result = loop {
        tokio::select! {
            _ = stop.changed() => {
                conn.close(0u32.into(), b"stopped");
                break Ok(());
            }
            incoming = conn.accept_bi() => match incoming {
                Ok((send, recv)) => {
                    tokio::spawn(pipe(send, recv, port));
                }
                Err(quinn::ConnectionError::LocallyClosed) => break Ok(()),
                Err(e) => break Err(format!("relay connection lost: {e}")),
            },
        }
    };
    control.abort();
    endpoint.wait_idle().await;
    result
}

/// One player: the relay's stream to and from the LAN world's TCP port.
async fn pipe(mut to_player: quinn::SendStream, mut from_player: quinn::RecvStream, port: u16) {
    let tcp = match TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
        Ok(tcp) => tcp,
        Err(e) => {
            log::warn!("e4mc: LAN world not reachable on port {port}: {e}");
            let _ = to_player.reset(0u32.into());
            return;
        }
    };
    let _ = tcp.set_nodelay(true);
    let (mut tcp_rx, mut tcp_tx) = tcp.into_split();
    let up = async {
        let _ = tokio::io::copy(&mut from_player, &mut tcp_tx).await;
        let _ = tcp_tx.shutdown().await;
    };
    let down = async {
        let _ = tokio::io::copy(&mut tcp_rx, &mut to_player).await;
        let _ = to_player.finish();
    };
    tokio::join!(up, down);
}

async fn write_message(stream: &mut quinn::SendStream, json: &str) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(json.len() + 5);
    let mut value = json.len() as u32;
    loop {
        if value & !0x7f == 0 {
            frame.push(value as u8);
            break;
        }
        frame.push((value & 0x7f | 0x80) as u8);
        value >>= 7;
    }
    frame.extend_from_slice(json.as_bytes());
    AsyncWriteExt::write_all(stream, &frame).await?;
    Ok(())
}

/// One length-prefixed control message, or `None` at the end of the stream.
async fn read_message(stream: &mut quinn::RecvStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut len: u32 = 0;
    for shift in (0..35).step_by(7) {
        let mut byte = [0u8; 1];
        match AsyncReadExt::read_exact(stream, &mut byte).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && shift == 0 => return Ok(None),
            Err(e) => return Err(e),
        }
        len |= u32::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            if len > 1 << 20 {
                return Err(std::io::Error::other("control message too large"));
            }
            let mut buf = vec![0u8; len as usize];
            AsyncReadExt::read_exact(stream, &mut buf).await?;
            return Ok(Some(buf));
        }
    }
    Err(std::io::Error::other("VarInt too long"))
}
