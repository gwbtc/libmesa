//! The async server (doc/26 §6.2): pre-upgrade caps, the upgrade check, and
//! one task per session that owns one connected UDP socket.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{interval_at, timeout, Instant, MissedTickBehavior};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{error::ProtocolError, Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

use crate::config::{allows, default_target, Allow};
use crate::gate::{self, MAX_PACT};
use crate::log::json_str;
use crate::{client_addr, Config, Log, PortPool, TokenBucket, PATH, SUBPROTOCOL};

/// A bound relay, ready to serve. Binding first lets callers learn the
/// listening address before any client connects.
pub struct Relay {
    listener: TcpListener,
    inner: Arc<Inner>,
}

/// Bind `config.listen`, log JSON lines to stdout, and serve until `shutdown`
/// resolves. Open sessions are then closed with reason `shutdown`.
pub async fn run(config: Config, shutdown: impl Future<Output = ()>) -> io::Result<()> {
    Relay::bind(config, Log::stdout())
        .await?
        .serve(shutdown)
        .await
}

struct Inner {
    config: Config,
    log: Log,
    start: Instant,
    state: Mutex<State>,
    global: Mutex<TokenBucket>,
    pending: Arc<Semaphore>,
    /// The allowlist in force: `--allow` plus the last good read of
    /// `--allow-file`. Swapped whole by [`Reload::reload`].
    allow: Mutex<Vec<Allow>>,
    /// Bumped after every swap, so each session re-checks its own target.
    allow_rev: watch::Sender<u64>,
}

/// Re-reads `--allow-file` for a running relay (doc/26 §6.1). Cheap to clone.
/// `mesa-ws-relay` calls it on SIGHUP.
#[derive(Clone)]
pub struct Reload(Arc<Inner>);

impl Reload {
    /// Read `--allow-file` again and put the result in force, with the
    /// `--allow` entries. New sessions are judged by the new list at once.
    /// Open sessions whose target is still listed are not touched; a session
    /// whose target is no longer listed is closed (reason `allow`), because
    /// the allowlist is the security boundary. If the file cannot be read,
    /// parsed or accepted, the list in force stays as it was.
    ///
    /// Returns the number of entries now in force. Logs one `allow` event.
    pub fn reload(&self) -> Result<usize, String> {
        match self.0.config.load_allow() {
            Ok(list) => {
                let n = list.len();
                *self.0.allow.lock().unwrap() = list;
                self.0.allow_rev.send_modify(|rev| *rev += 1);
                self.0.log_allow("reload", n);
                Ok(n)
            }
            Err(e) => {
                self.0.log.line(&format!(
                    "{{\"event\":\"allow\",\"source\":\"reload\",\"ok\":false,\"reason\":{}}}",
                    json_str(&e)
                ));
                Err(e)
            }
        }
    }
}

#[derive(Default)]
struct State {
    sessions: usize,
    per_ip: HashMap<IpAddr, usize>,
    pending_per_ip: HashMap<IpAddr, usize>,
    pool: Option<PortPool>,
    /// Lanes of open sessions. A session may never target another's lane.
    lanes: HashSet<SocketAddrV4>,
    next_session: u64,
}

impl Relay {
    /// Validate `config`, bind the listener and log the `listen` event.
    pub async fn bind(config: Config, log: Log) -> io::Result<Self> {
        config
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let allow = config
            .load_allow()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let listener = TcpListener::bind(config.listen).await?;
        let addr = listener.local_addr()?;
        log.line(&format!(
            "{{\"event\":\"listen\",\"addr\":{}}}",
            json_str(&addr.to_string())
        ));
        let pool = config
            .udp_ports
            .map(|r| PortPool::new(r, config.port_quarantine_secs.saturating_mul(1000)));
        let inner = Inner {
            global: Mutex::new(TokenBucket::new(
                config.global_rate_pps,
                config.global_rate_bytes,
            )),
            pending: Arc::new(Semaphore::new(config.max_pending)),
            state: Mutex::new(State {
                pool,
                ..State::default()
            }),
            allow_rev: watch::channel(0).0,
            start: Instant::now(),
            log,
            config,
            allow: Mutex::new(allow),
        };
        if inner.config.allow_file.is_some() {
            inner.log_allow("start", inner.allow.lock().unwrap().len());
        }
        Ok(Self {
            listener,
            inner: Arc::new(inner),
        })
    }

    /// A handle that re-reads `--allow-file` while the relay serves.
    pub fn reload_handle(&self) -> Reload {
        Reload(self.inner.clone())
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accept connections until `shutdown` resolves, then close every session
    /// (reason `shutdown`) and return.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = self.listener.accept() => match accepted {
                    Ok((tcp, peer)) => {
                        if let Some(pending) = self.inner.pre_upgrade(peer) {
                            tasks.spawn(connection(
                                self.inner.clone(),
                                tcp,
                                peer,
                                pending,
                                stop_rx.clone(),
                            ));
                        }
                    }
                    // EMFILE and friends: back off instead of spinning.
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
        let _ = stop_tx.send(true);
        let _ = timeout(Duration::from_secs(5), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        tasks.abort_all();
        Ok(())
    }
}

impl Inner {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn log_allow(&self, source: &str, entries: usize) {
        self.log.line(&format!(
            "{{\"event\":\"allow\",\"source\":\"{source}\",\"ok\":true,\"entries\":{entries}}}"
        ));
    }

    fn allows(&self, target: SocketAddrV4) -> bool {
        allows(&self.allow.lock().unwrap(), target)
    }

    fn refuse(&self, client: &str, status: u16, reason: &str) {
        self.log.line(&format!(
            "{{\"event\":\"refuse\",\"client\":{},\"status\":{status},\"reason\":{}}}",
            json_str(client),
            json_str(reason)
        ));
    }

    /// Take a pre-upgrade permit and a per-IP pre-upgrade slot, or refuse.
    fn pre_upgrade(self: &Arc<Self>, peer: SocketAddr) -> Option<PendingGuard> {
        let ip = cap_key(peer.ip());
        let Ok(permit) = self.pending.clone().try_acquire_owned() else {
            self.refuse(&peer.to_string(), 0, "pending");
            return None;
        };
        {
            let mut state = self.state.lock().unwrap();
            let n = state.pending_per_ip.entry(ip).or_insert(0);
            if *n >= self.config.max_pending_per_ip {
                drop(state);
                self.refuse(&peer.to_string(), 0, "pending");
                return None;
            }
            *n += 1;
        }
        Some(PendingGuard {
            inner: self.clone(),
            ip,
            _permit: permit,
        })
    }

    /// The upgrade check (doc/26 §6.2.3), run inside the WebSocket handshake.
    /// On success it reserves the session slot, allocates the lane and
    /// connects the UDP socket.
    fn admit(
        self: &Arc<Self>,
        peer: SocketAddr,
        request: &Request,
        mut response: Response,
        out: &mut Outcome,
    ) -> Result<Response, ErrorResponse> {
        let config = &self.config;
        let client_ip = client_addr(peer, request.headers(), &config.trusted_proxy);
        let cap_ip = cap_key(client_ip);
        let client = if client_ip == peer.ip().to_canonical() {
            SocketAddr::new(client_ip, peer.port()).to_string()
        } else {
            client_ip.to_string()
        };
        let mut refuse = |status: StatusCode, reason: &str| {
            self.refuse(&client, status.as_u16(), reason);
            *out = Outcome::Refused;
            let mut r = ErrorResponse::new(Some(format!("{reason}\n")));
            *r.status_mut() = status;
            Err(r)
        };

        if request.uri().path() != PATH {
            return refuse(StatusCode::NOT_FOUND, "path");
        }
        let offered = request
            .headers()
            .get_all("sec-websocket-protocol")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|p| p.trim() == SUBPROTOCOL);
        if !offered {
            return refuse(StatusCode::BAD_REQUEST, "subprotocol");
        }
        let target = {
            let allow = self.allow.lock().unwrap();
            match query_target(request.uri().query()) {
                Ok(Some(t)) => Some(t),
                Ok(None) => default_target(&allow),
                Err(()) => None,
            }
            .filter(|t| allows(&allow, *t))
        };
        let Some(target) = target else {
            return refuse(StatusCode::FORBIDDEN, "allow");
        };
        if !config.allow_origin.is_empty() {
            let origin = request
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !config
                .allow_origin
                .iter()
                .any(|o| o.eq_ignore_ascii_case(origin))
            {
                return refuse(StatusCode::FORBIDDEN, "origin");
            }
        }

        let (id, port) = {
            let mut state = self.state.lock().unwrap();
            if state.lanes.contains(&target) {
                drop(state);
                return refuse(StatusCode::FORBIDDEN, "allow");
            }
            if state.sessions >= config.max_sessions {
                drop(state);
                return refuse(StatusCode::SERVICE_UNAVAILABLE, "sessions");
            }
            if state.per_ip.get(&cap_ip).copied().unwrap_or(0) >= config.max_per_ip {
                drop(state);
                return refuse(StatusCode::SERVICE_UNAVAILABLE, "per-ip");
            }
            let now = self.now_ms();
            let port = match state.pool.as_mut() {
                Some(pool) => match pool.alloc(now) {
                    Some(p) => Some(p),
                    None => {
                        drop(state);
                        return refuse(StatusCode::SERVICE_UNAVAILABLE, "ports");
                    }
                },
                None => None,
            };
            state.sessions += 1;
            *state.per_ip.entry(cap_ip).or_insert(0) += 1;
            state.next_session += 1;
            (state.next_session, port)
        };
        let mut slot = SessionSlot {
            inner: self.clone(),
            ip: cap_ip,
            port,
            lane: None,
        };

        let socket = match lane_socket(config.udp_bind, port.unwrap_or(0), target) {
            Ok(s) => s,
            Err(_) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "ports"),
        };
        let lane = match socket.local_addr() {
            Ok(SocketAddr::V4(lane)) if lane != target => lane,
            _ => return refuse(StatusCode::SERVICE_UNAVAILABLE, "ports"),
        };
        {
            let mut state = self.state.lock().unwrap();
            // A target that became another session's lane meanwhile, or a lane
            // that is some session's target, would let two sessions talk.
            if !state.lanes.insert(lane) {
                drop(state);
                return refuse(StatusCode::SERVICE_UNAVAILABLE, "ports");
            }
            slot.lane = Some(lane);
            if state.lanes.contains(&target) {
                drop(state);
                return refuse(StatusCode::FORBIDDEN, "allow");
            }
        }
        let udp = match UdpSocket::from_std(socket) {
            Ok(u) => u,
            Err(_) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "ports"),
        };
        response.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_static(SUBPROTOCOL),
        );
        *out = Outcome::Admitted(Box::new(Admitted {
            id,
            client,
            target,
            lane,
            udp,
            slot,
        }));
        Ok(response)
    }
}

/// The key the per-IP caps count under: the IPv4 address itself, or the /64
/// an IPv6 address belongs to. One IPv6 subscriber usually holds a whole /64,
/// so counting single addresses would make `--max-per-ip` and
/// `--max-pending-per-ip` unlimited for them.
fn cap_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let prefix = u128::from(v6) & !((1u128 << 64) - 1);
            IpAddr::V6(prefix.into())
        }
        v4 => v4,
    }
}

/// Parse `to=A.B.C.D:PORT` from the query. `Ok(None)` when absent; `Err` when
/// present but malformed or repeated.
fn query_target(query: Option<&str>) -> Result<Option<SocketAddrV4>, ()> {
    let mut found = None;
    for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key != "to" {
            continue;
        }
        if found.is_some() {
            return Err(());
        }
        let value = percent_decode(value).ok_or(())?;
        found = Some(value.parse::<SocketAddrV4>().map_err(|_| ())?);
    }
    Ok(found)
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// One UDP socket bound to `bind:port` (0 = ephemeral) and connected to
/// `target`, so the kernel drops datagrams from any other source.
fn lane_socket(
    bind: std::net::Ipv4Addr,
    port: u16,
    target: SocketAddrV4,
) -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(SocketAddrV4::new(bind, port))?;
    socket.connect(target)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_PACT))
        .max_frame_size(Some(MAX_PACT))
        .read_buffer_size(8 * 1024)
        .write_buffer_size(0)
        .max_write_buffer_size(64 * 1024)
}

/// Releases the pre-upgrade permit and per-IP pre-upgrade slot.
struct PendingGuard {
    inner: Arc<Inner>,
    ip: IpAddr,
    _permit: OwnedSemaphorePermit,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut state = self.inner.state.lock().unwrap();
        if let Some(n) = state.pending_per_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                state.pending_per_ip.remove(&self.ip);
            }
        }
    }
}

/// A reserved session slot: the global and per-IP counts, the pool port and
/// the lane. Dropping it releases all of them; the port enters quarantine.
struct SessionSlot {
    inner: Arc<Inner>,
    ip: IpAddr,
    port: Option<u16>,
    lane: Option<SocketAddrV4>,
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        let now = self.inner.now_ms();
        let mut state = self.inner.state.lock().unwrap();
        state.sessions -= 1;
        if let Some(n) = state.per_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                state.per_ip.remove(&self.ip);
            }
        }
        if let Some(lane) = self.lane {
            state.lanes.remove(&lane);
        }
        if let (Some(port), Some(pool)) = (self.port, state.pool.as_mut()) {
            pool.free(port, now);
        }
    }
}

struct Admitted {
    id: u64,
    client: String,
    target: SocketAddrV4,
    lane: SocketAddrV4,
    udp: UdpSocket,
    slot: SessionSlot,
}

enum Outcome {
    Pending,
    Refused,
    Admitted(Box<Admitted>),
}

async fn connection(
    inner: Arc<Inner>,
    tcp: TcpStream,
    peer: SocketAddr,
    pending: PendingGuard,
    stop: watch::Receiver<bool>,
) {
    let _ = tcp.set_nodelay(true);
    let mut outcome = Outcome::Pending;
    let secs = inner.config.handshake_secs;
    let handshake = {
        let inner = inner.clone();
        let outcome = &mut outcome;
        let callback = move |req: &Request, resp: Response| inner.admit(peer, req, resp, outcome);
        timeout(
            Duration::from_secs(secs),
            tokio_tungstenite::accept_hdr_async_with_config(tcp, callback, Some(ws_config())),
        )
        .await
    };
    drop(pending);
    match (handshake, outcome) {
        (Ok(Ok(ws)), Outcome::Admitted(adm)) => session(inner, ws, *adm, stop).await,
        (Err(_), _) => inner.refuse(&peer.to_string(), 0, "handshake-timeout"),
        (_, Outcome::Refused) => {}
        // Not a WebSocket upgrade, or the client vanished mid-handshake.
        (_, _) => inner.refuse(&peer.to_string(), 0, "handshake"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseReason {
    Client,
    Idle,
    Pong,
    Text,
    Oversize,
    Error,
    Shutdown,
    /// A reload took the session's target off the allowlist.
    Allow,
}

impl CloseReason {
    fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Idle => "idle",
            Self::Pong => "pong",
            Self::Text => "text",
            Self::Oversize => "oversize",
            Self::Error => "error",
            Self::Shutdown => "shutdown",
            Self::Allow => "allow",
        }
    }

    fn frame(self) -> Option<CloseFrame> {
        let code = match self {
            Self::Client => return None,
            Self::Idle | Self::Pong | Self::Shutdown => CloseCode::Away,
            Self::Text => CloseCode::Unsupported,
            Self::Oversize => CloseCode::Size,
            Self::Error => CloseCode::Error,
            Self::Allow => CloseCode::Policy,
        };
        Some(CloseFrame {
            code,
            reason: self.name().into(),
        })
    }
}

const DROP_KINDS: [(gate::Drop, &str); 8] = [
    (gate::Drop::Shape, "shape"),
    (gate::Drop::Size, "size"),
    (gate::Drop::Rate, "rate"),
    (gate::Drop::GlobalRate, "global_rate"),
    (gate::Drop::Queue, "queue"),
    (gate::Drop::UdpSend, "udp_send"),
    (gate::Drop::UdpRefused, "udp_refused"),
    (gate::Drop::Test, "test"),
];

#[derive(Default)]
struct Counters {
    ws_in: u64,
    udp_out: u64,
    udp_in: u64,
    drops: [u64; 8],
    /// Datagrams seen past the gates, per direction, for `--test-drop-every`.
    test_seq: [u64; 2],
}

impl Counters {
    fn drop(&mut self, kind: gate::Drop) {
        let i = DROP_KINDS.iter().position(|(k, _)| *k == kind).unwrap();
        self.drops[i] += 1;
    }
}

fn hex8(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

struct Session {
    inner: Arc<Inner>,
    id: u64,
    udp: UdpSocket,
    bucket: TokenBucket,
    counters: Counters,
    data_tx: mpsc::Sender<Vec<u8>>,
}

impl Session {
    fn trace(&self, dir: &str, bytes: &[u8]) {
        if self.inner.config.trace {
            self.inner.log.line(&format!(
                "{{\"event\":\"dgram\",\"session\":{},\"dir\":\"{dir}\",\"len\":{},\"head\":\"{}\"}}",
                self.id,
                bytes.len(),
                hex8(bytes)
            ));
        }
    }

    /// `--test-drop-every N`: drop every Nth datagram in direction `dir`.
    fn test_drop(&mut self, dir: usize) -> bool {
        let Some(n) = self.inner.config.test_drop_every else {
            return false;
        };
        self.counters.test_seq[dir] += 1;
        if self.counters.test_seq[dir].is_multiple_of(n) {
            self.counters.drop(gate::Drop::Test);
            true
        } else {
            false
        }
    }

    /// Browser to UDP (doc/26 §6.2.4). Drops are counted; never fatal.
    /// Returns whether the datagram reached the UDP socket: only that counts
    /// as traffic for `--idle-secs`, so junk the gates drop cannot keep a
    /// session alive.
    fn ws_to_udp(&mut self, bytes: &[u8]) -> bool {
        self.counters.ws_in += 1;
        self.trace("ws>udp", bytes);
        if let Err(d) = gate::shape_ok(bytes) {
            self.counters.drop(d);
            return false;
        }
        if self.test_drop(0) {
            return false;
        }
        let now = self.inner.now_ms();
        if !self.bucket.take(now, bytes.len()) {
            self.counters.drop(gate::Drop::Rate);
            return false;
        }
        if !self.inner.global.lock().unwrap().take(now, bytes.len()) {
            self.counters.drop(gate::Drop::GlobalRate);
            return false;
        }
        match self.udp.try_send(bytes) {
            Ok(_) => {
                self.counters.udp_out += 1;
                true
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                self.counters.drop(gate::Drop::UdpRefused);
                false
            }
            Err(_) => {
                self.counters.drop(gate::Drop::UdpSend);
                false
            }
        }
    }

    /// UDP to browser (doc/26 §6.2.5). `Ok(true)` when the datagram was
    /// queued for the browser; `Err` when the writer is gone.
    fn udp_to_ws(&mut self, bytes: &[u8]) -> Result<bool, ()> {
        self.counters.udp_in += 1;
        self.trace("udp>ws", bytes);
        if let Err(d) = gate::size_ok(bytes) {
            self.counters.drop(d);
            return Ok(false);
        }
        if self.test_drop(1) {
            return Ok(false);
        }
        match self.data_tx.try_send(bytes.to_vec()) {
            Ok(()) => Ok(true),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.counters.drop(gate::Drop::Queue);
                Ok(false)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(()),
        }
    }
}

async fn session(
    inner: Arc<Inner>,
    ws: WebSocketStream<TcpStream>,
    adm: Admitted,
    mut stop: watch::Receiver<bool>,
) {
    let config = &inner.config;
    inner.log.line(&format!(
        "{{\"event\":\"open\",\"session\":{},\"client\":{},\"lane\":\"{}\",\"to\":\"{}\"}}",
        adm.id,
        json_str(&adm.client),
        adm.lane,
        adm.target
    ));
    let Admitted {
        id,
        udp,
        slot,
        target,
        ..
    } = adm;
    // Marked changed, so the first pass of the loop re-checks the target: a
    // reload may have landed between the upgrade check and this line.
    let mut allow_rev = inner.allow_rev.subscribe();
    allow_rev.mark_changed();
    let (mut sink, mut stream) = ws.split();
    let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(config.queue);
    let (ctl_tx, mut ctl_rx) = mpsc::channel::<Message>(4);
    let ws_out = Arc::new(AtomicU64::new(0));

    // The writer owns the sink. Control frames go first; data is bounded by
    // `--queue` and dropped by the session when full.
    let mut writer = {
        let ws_out = ws_out.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    ctl = ctl_rx.recv() => match ctl {
                        Some(m @ Message::Close(_)) => {
                            let _ = sink.send(m).await;
                            break;
                        }
                        Some(m) => {
                            if sink.send(m).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                    data = data_rx.recv() => match data {
                        Some(d) => {
                            if sink.send(Message::binary(d)).await.is_err() {
                                break;
                            }
                            ws_out.fetch_add(1, Ordering::Relaxed);
                        }
                        None => break,
                    },
                }
            }
            let _ = timeout(Duration::from_secs(1), sink.close()).await;
        })
    };
    let mut writer_done = false;

    let mut s = Session {
        bucket: TokenBucket::new(config.rate_pps, config.rate_bytes),
        inner: inner.clone(),
        id,
        udp,
        counters: Counters::default(),
        data_tx,
    };
    // A fresh socket's readiness is unknown to the reactor until polled; make
    // sure `try_send` is not refused spuriously for the first datagram.
    let _ = timeout(Duration::from_secs(1), s.udp.writable()).await;

    let ping = Duration::from_secs(config.ping_secs);
    let idle = Duration::from_secs(config.idle_secs);
    let mut ticker = interval_at(Instant::now() + ping, ping);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last_pong = Instant::now();
    let mut last_traffic = Instant::now();
    let mut buf = vec![0u8; MAX_PACT + 1];

    let reason = loop {
        tokio::select! {
            _ = stop.changed() => break CloseReason::Shutdown,
            // The sender lives in `inner`, which this task holds.
            Ok(()) = allow_rev.changed() => {
                if !inner.allows(target) {
                    break CloseReason::Allow;
                }
            },
            msg = stream.next() => match msg {
                None => break CloseReason::Client,
                Some(Ok(Message::Binary(b))) => {
                    if s.ws_to_udp(&b) {
                        last_traffic = Instant::now();
                    }
                }
                Some(Ok(Message::Text(_))) => break CloseReason::Text,
                Some(Ok(Message::Pong(_))) => last_pong = Instant::now(),
                // tungstenite queues the pong reply itself.
                Some(Ok(Message::Ping(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) => break CloseReason::Client,
                Some(Err(WsError::Capacity(_))) => break CloseReason::Oversize,
                Some(Err(
                    WsError::ConnectionClosed
                    | WsError::AlreadyClosed
                    | WsError::Io(_)
                    | WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake),
                )) => break CloseReason::Client,
                Some(Err(_)) => break CloseReason::Error,
            },
            r = s.udp.recv(&mut buf) => match r {
                Ok(n) => match s.udp_to_ws(&buf[..n]) {
                    Ok(true) => last_traffic = Instant::now(),
                    Ok(false) => {}
                    Err(()) => break CloseReason::Error,
                },
                // A connected socket reports ICMP port-unreachable here. A
                // target that is briefly down must not kill the session.
                Err(e) if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::WouldBlock
                ) => s.counters.drop(gate::Drop::UdpRefused),
                Err(_) => break CloseReason::Error,
            },
            _ = ticker.tick() => {
                let now = Instant::now();
                if now.duration_since(last_pong) > ping * 2 {
                    break CloseReason::Pong;
                }
                if now.duration_since(last_traffic) >= idle {
                    break CloseReason::Idle;
                }
                let _ = ctl_tx.try_send(Message::Ping(Default::default()));
            },
            _ = &mut writer, if !writer_done => {
                writer_done = true;
                break CloseReason::Error;
            },
        }
    };

    // Close handshake: our frame (if any) goes ahead of queued data; then give
    // the client a moment to answer before the TCP stream is dropped.
    if let Some(frame) = reason.frame() {
        let _ = timeout(
            Duration::from_secs(1),
            ctl_tx.send(Message::Close(Some(frame))),
        )
        .await;
    }
    drop(ctl_tx);
    let Session {
        udp,
        counters,
        data_tx,
        ..
    } = s;
    drop(data_tx);
    if !writer_done {
        let _ = timeout(Duration::from_secs(2), &mut writer).await;
    }
    writer.abort();
    let _ = timeout(Duration::from_secs(1), async {
        while let Some(Ok(_)) = stream.next().await {}
    })
    .await;
    drop(stream);
    // Release the socket, then the port and lane, then announce the close, so
    // a harness that waits for `close` finds the lane free.
    drop(udp);
    drop(slot);
    let drops = DROP_KINDS
        .iter()
        .zip(counters.drops)
        .map(|((_, name), n)| format!("\"{name}\":{n}"))
        .collect::<Vec<_>>()
        .join(",");
    inner.log.line(&format!(
        "{{\"event\":\"close\",\"session\":{id},\"reason\":\"{}\",\"ws_in\":{},\"udp_out\":{},\"udp_in\":{},\"ws_out\":{},\"drops\":{{{drops}}}}}",
        reason.name(),
        counters.ws_in,
        counters.udp_out,
        counters.udp_in,
        ws_out.load(Ordering::Relaxed),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_key_groups_ipv6_by_64() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(cap_key(ip("203.0.113.7")), ip("203.0.113.7"));
        assert_ne!(cap_key(ip("203.0.113.7")), cap_key(ip("203.0.113.8")));
        assert_eq!(cap_key(ip("::ffff:203.0.113.7")), ip("203.0.113.7"));
        assert_eq!(
            cap_key(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
            ip("2001:db8:1:2::")
        );
        assert_eq!(
            cap_key(ip("2001:db8:1:2::1")),
            cap_key(ip("2001:db8:1:2:ffff::9"))
        );
        assert_ne!(
            cap_key(ip("2001:db8:1:2::1")),
            cap_key(ip("2001:db8:1:3::1"))
        );
    }

    #[test]
    fn query_target_parsing() {
        let t: SocketAddrV4 = "127.0.0.1:39320".parse().unwrap();
        assert_eq!(query_target(Some("to=127.0.0.1:39320")), Ok(Some(t)));
        assert_eq!(query_target(Some("to=127.0.0.1%3A39320")), Ok(Some(t)));
        assert_eq!(query_target(Some("x=1&to=127.0.0.1:39320&y")), Ok(Some(t)));
        assert_eq!(query_target(None), Ok(None));
        assert_eq!(query_target(Some("x=1")), Ok(None));
        assert_eq!(query_target(Some("to=example.com:1")), Err(()));
        assert_eq!(query_target(Some("to=[::1]:1")), Err(()));
        assert_eq!(query_target(Some("to=127.0.0.1")), Err(()));
        assert_eq!(query_target(Some("to=%zz")), Err(()));
        assert_eq!(
            query_target(Some("to=127.0.0.1:39320&to=127.0.0.1:39321")),
            Err(())
        );
    }
}
