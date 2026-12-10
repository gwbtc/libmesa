//! In-process integration tests for the relay (doc/26 §9, `mesa-ws-relay`).
//! Each test runs its own relay on its own port block inside 39100–39199,
//! a tokio-tungstenite client and a std UDP echo.

use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use mesa_wire::mesa_v1::{self, Body, Checksum, Fragment, Limits, Name, Packet};
use mesa_ws_relay::{Config, Log, Relay, Reload};
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout, Instant};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{client_async_with_config, WebSocketStream};

type Ws = WebSocketStream<TcpStream>;

// ---------------------------------------------------------------------------
// Harness

struct Harness {
    addr: SocketAddr,
    reload: Reload,
    lines: Arc<Mutex<Vec<String>>>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn relay(args: &[&str]) -> Harness {
    let config = Config::parse(args).expect("test config parses");
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = lines.clone();
    let log = Log::new(move |l: &str| sink.lock().unwrap().push(l.to_owned()));
    let relay = Relay::bind(config, log).await.expect("bind relay");
    let addr = relay.local_addr().unwrap();
    let reload = relay.reload_handle();
    let (stop, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(relay.serve(async {
        let _ = rx.await;
    }));
    Harness {
        addr,
        reload,
        lines,
        stop: Some(stop),
        task,
    }
}

impl Harness {
    fn events(&self, kind: &str) -> Vec<Value> {
        self.lines
            .lock()
            .unwrap()
            .iter()
            .map(|l| serde_json::from_str::<Value>(l).expect("every log line is JSON"))
            .filter(|v| v["event"] == kind)
            .collect()
    }

    async fn wait_event(&self, kind: &str, pred: impl Fn(&Value) -> bool, secs: u64) -> Value {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(v) = self.events(kind).into_iter().find(&pred) {
                return v;
            }
            assert!(
                Instant::now() < deadline,
                "no matching {kind:?} event within {secs}s; log: {:#?}",
                self.lines.lock().unwrap()
            );
            sleep(Duration::from_millis(20)).await;
        }
    }

    async fn close_of(&self, session: u64) -> Value {
        self.wait_event("close", |v| v["session"] == session, 10)
            .await
    }

    /// The `open` event whose client port is `port`.
    async fn open_for(&self, local: SocketAddr) -> Value {
        let client = local.to_string();
        self.wait_event("open", |v| v["client"] == client.as_str(), 5)
            .await
    }

    async fn shutdown(mut self) {
        let _ = self.stop.take().unwrap().send(());
        timeout(Duration::from_secs(10), &mut self.task)
            .await
            .expect("relay stops")
            .unwrap()
            .unwrap();
    }
}

fn proto() -> Vec<(&'static str, String)> {
    vec![("sec-websocket-protocol", "mesa-pact.v1".to_string())]
}

async fn try_connect(
    addr: SocketAddr,
    path_query: &str,
    headers: &[(&'static str, String)],
) -> Result<(Ws, SocketAddr), WsError> {
    let tcp = TcpStream::connect(addr).await?;
    handshake(tcp, addr, path_query, headers).await
}

async fn handshake(
    tcp: TcpStream,
    addr: SocketAddr,
    path_query: &str,
    headers: &[(&'static str, String)],
) -> Result<(Ws, SocketAddr), WsError> {
    let local = tcp.local_addr()?;
    let mut req = format!("ws://{addr}{path_query}").into_client_request()?;
    for (k, v) in headers {
        req.headers_mut().append(*k, v.parse().unwrap());
    }
    let (ws, _) = client_async_with_config(req, tcp, None).await?;
    Ok((ws, local))
}

async fn connect(addr: SocketAddr, to: SocketAddrV4) -> (Ws, SocketAddr) {
    try_connect(addr, &format!("/mesa?to={to}"), &proto())
        .await
        .expect("upgrade accepted")
}

fn status_of(r: Result<(Ws, SocketAddr), WsError>) -> u16 {
    match r {
        Err(WsError::Http(resp)) => resp.status().as_u16(),
        Err(e) => panic!("expected an HTTP refusal, got {e:?}"),
        Ok(_) => panic!("expected an HTTP refusal, got an upgrade"),
    }
}

/// Next binary message within `ms`, skipping pings and pongs.
async fn recv_binary(ws: &mut Ws, ms: u64) -> Option<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_millis(ms);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match timeout(left, ws.next()).await {
            Err(_) => return None,
            Ok(Some(Ok(Message::Binary(b)))) => return Some(b.to_vec()),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            Ok(other) => panic!("unexpected {other:?}"),
        }
    }
}

/// The close code the relay sends, or `None` if the stream just ended.
async fn recv_close(ws: &mut Ws, secs: u64) -> Option<CloseCode> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match timeout(left, ws.next()).await.expect("session closes") {
            Some(Ok(Message::Close(frame))) => return frame.map(|f| f.code),
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return None,
        }
    }
}

/// A UDP target. Echoes every datagram to its source and records it.
struct Echo {
    addr: SocketAddrV4,
    got: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Echo {
    fn start(port: u16) -> Self {
        let addr = SocketAddrV4::new([127, 0, 0, 1].into(), port);
        let socket = UdpSocket::bind(addr).expect("bind echo");
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (got, stop) = (got.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while !stop.load(Ordering::Relaxed) {
                    if let Ok((n, from)) = socket.recv_from(&mut buf) {
                        got.lock().unwrap().push(buf[..n].to_vec());
                        let _ = socket.send_to(&buf[..n], from);
                    }
                }
            })
        };
        Self {
            addr,
            got,
            stop,
            thread: Some(thread),
        }
    }

    fn received(&self) -> Vec<Vec<u8>> {
        self.got.lock().unwrap().clone()
    }

    async fn wait_count(&self, n: usize, secs: u64) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while self.received().len() < n {
            assert!(
                Instant::now() < deadline,
                "echo got {} of {n}",
                self.received().len()
            );
            sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn peek(path: &[u8]) -> Vec<u8> {
    let packet = Packet {
        hop: 0,
        body: Body::Peek(Name {
            ship: 0x1234,
            rift: 0,
            bloq: 13,
            fragment: Fragment::Init,
            path,
        }),
    };
    mesa_v1::encode(&packet, Checksum::VereBytes, Limits::DATAGRAM).unwrap()
}

/// The smallest shape-valid pact: a peek with a one-byte path.
fn smallest_pact() -> usize {
    peek(b"a").len()
}

/// A shape-valid Mesa-v1 peek of exactly `len` bytes; `seed` varies the bytes.
fn pact(len: usize, seed: u8) -> Vec<u8> {
    let overhead = smallest_pact() - 1;
    assert!(len > overhead, "smallest pact is {} bytes", overhead + 1);
    let path: Vec<u8> = (0..len - overhead)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect();
    let bytes = peek(&path);
    assert_eq!(bytes.len(), len);
    assert!(mesa_ws_relay::shape_ok(&bytes).is_ok());
    bytes
}

fn addr(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new([127, 0, 0, 1].into(), port)
}

fn drops(close: &Value, kind: &str) -> u64 {
    close["drops"][kind].as_u64().unwrap()
}

// ---------------------------------------------------------------------------
// Tests

#[tokio::test]
async fn round_trip_byte_identical() {
    let echo = Echo::start(39101);
    let h = relay(&["--listen", "127.0.0.1:39100", "--allow", "127.0.0.1:39101"]).await;
    let (mut ws, local) = connect(h.addr, echo.addr).await;
    let open = h.open_for(local).await;
    let sizes = [smallest_pact(), 1000, 1472];
    for (i, &n) in sizes.iter().enumerate() {
        let p = pact(n, i as u8);
        ws.send(Message::binary(p.clone())).await.unwrap();
        let back = recv_binary(&mut ws, 2000).await.expect("echo comes back");
        assert_eq!(back, p, "{n}-byte pact round-trips byte-identical");
    }
    assert_eq!(
        echo.received(),
        sizes
            .iter()
            .enumerate()
            .map(|(i, &n)| pact(n, i as u8))
            .collect::<Vec<_>>()
    );
    ws.close(None).await.unwrap();
    let close = h.close_of(open["session"].as_u64().unwrap()).await;
    assert_eq!(close["reason"], "client");
    for k in ["ws_in", "udp_out", "udp_in", "ws_out"] {
        assert_eq!(close[k], 3, "{k}");
    }
    h.shutdown().await;
}

#[tokio::test]
async fn oversize_closes_and_nothing_reaches_udp() {
    let echo = Echo::start(39106);
    let h = relay(&["--listen", "127.0.0.1:39105", "--allow", "127.0.0.1:39106"]).await;
    let (mut ws, local) = connect(h.addr, echo.addr).await;
    let open = h.open_for(local).await;
    ws.send(Message::binary(vec![0u8; 1473])).await.unwrap();
    assert_eq!(recv_close(&mut ws, 5).await, Some(CloseCode::Size));
    let close = h.close_of(open["session"].as_u64().unwrap()).await;
    assert_eq!(close["reason"], "oversize");
    assert_eq!(close["udp_out"], 0);
    sleep(Duration::from_millis(100)).await;
    assert!(echo.received().is_empty());
    h.shutdown().await;
}

#[tokio::test]
async fn seven_bytes_dropped_for_size_session_survives() {
    let echo = Echo::start(39111);
    let h = relay(&["--listen", "127.0.0.1:39110", "--allow", "127.0.0.1:39111"]).await;
    let (mut ws, local) = connect(h.addr, echo.addr).await;
    let open = h.open_for(local).await;
    ws.send(Message::binary(vec![1u8; 7])).await.unwrap();
    let p = pact(64, 7);
    ws.send(Message::binary(p.clone())).await.unwrap();
    assert_eq!(recv_binary(&mut ws, 2000).await, Some(p.clone()));
    assert_eq!(echo.received(), vec![p]);
    ws.close(None).await.unwrap();
    let close = h.close_of(open["session"].as_u64().unwrap()).await;
    assert_eq!(drops(&close, "size"), 1);
    assert_eq!(
        (close["ws_in"].as_u64(), close["udp_out"].as_u64()),
        (Some(2), Some(1))
    );
    h.shutdown().await;
}

/// Teeth for the shape gate: without it, random bytes would reach the ship.
#[tokio::test]
async fn shape_gate_drops_random_bytes() {
    let echo = Echo::start(39176);
    let h = relay(&["--listen", "127.0.0.1:39175", "--allow", "127.0.0.1:39176"]).await;
    let (mut ws, local) = connect(h.addr, echo.addr).await;
    let open = h.open_for(local).await;
    let mut x: u32 = 0x1234_5678;
    for len in [8usize, 100, 1472] {
        let junk: Vec<u8> = (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        ws.send(Message::binary(junk)).await.unwrap();
    }
    assert_eq!(recv_binary(&mut ws, 300).await, None);
    ws.close(None).await.unwrap();
    let close = h.close_of(open["session"].as_u64().unwrap()).await;
    assert_eq!(drops(&close, "shape"), 3);
    assert_eq!(close["udp_out"], 0);
    assert!(echo.received().is_empty(), "random bytes reached UDP");
    h.shutdown().await;
}

#[tokio::test]
async fn text_frame_closes_1003() {
    let echo = Echo::start(39116);
    let h = relay(&["--listen", "127.0.0.1:39115", "--allow", "127.0.0.1:39116"]).await;
    let (mut ws, local) = connect(h.addr, echo.addr).await;
    let open = h.open_for(local).await;
    ws.send(Message::text("hello")).await.unwrap();
    assert_eq!(recv_close(&mut ws, 5).await, Some(CloseCode::Unsupported));
    let close = h.close_of(open["session"].as_u64().unwrap()).await;
    assert_eq!(close["reason"], "text");
    h.shutdown().await;
}

#[tokio::test]
async fn handshake_refusals() {
    let _echo = Echo::start(39121);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39120",
        "--allow",
        "127.0.0.1:39121-39122",
    ])
    .await;
    // Not allowlisted.
    assert_eq!(
        status_of(try_connect(h.addr, "/mesa?to=127.0.0.1:39123", &proto()).await),
        403
    );
    assert_eq!(
        status_of(try_connect(h.addr, "/mesa?to=10.9.9.9:39121", &proto()).await),
        403
    );
    // A range allowlist needs `to`.
    assert_eq!(status_of(try_connect(h.addr, "/mesa", &proto()).await), 403);
    // Missing subprotocol.
    assert_eq!(
        status_of(try_connect(h.addr, "/mesa?to=127.0.0.1:39121", &[]).await),
        400
    );
    let wrong = vec![("sec-websocket-protocol", "chat".to_string())];
    assert_eq!(
        status_of(try_connect(h.addr, "/mesa?to=127.0.0.1:39121", &wrong).await),
        400
    );
    // Wrong path.
    assert_eq!(
        status_of(try_connect(h.addr, "/other?to=127.0.0.1:39121", &proto()).await),
        404
    );
    // Allowed.
    let (_ws, _) = connect(h.addr, addr(39121)).await;
    let refusals: Vec<_> = h
        .events("refuse")
        .iter()
        .map(|v| v["reason"].clone())
        .collect();
    assert_eq!(
        refusals,
        [
            "allow",
            "allow",
            "allow",
            "subprotocol",
            "subprotocol",
            "path"
        ]
    );
    h.shutdown().await;
}

#[tokio::test]
async fn origin_allowlist() {
    let echo = Echo::start(39124);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39123",
        "--allow",
        "127.0.0.1:39124",
        "--allow-origin",
        "http://127.0.0.1:39330",
    ])
    .await;
    let with_origin = |o: &str| {
        let mut hs = proto();
        hs.push(("origin", o.to_string()));
        hs
    };
    let q = "/mesa?to=127.0.0.1:39124";
    assert_eq!(
        status_of(try_connect(h.addr, q, &with_origin("http://evil.example")).await),
        403
    );
    assert_eq!(
        status_of(try_connect(h.addr, q, &proto()).await),
        403,
        "missing Origin"
    );
    // `to` may be omitted: the allowlist is one address.
    let (mut ws, _) = try_connect(h.addr, "/mesa", &with_origin("http://127.0.0.1:39330"))
        .await
        .expect("allowed origin upgrades");
    let p = pact(40, 1);
    ws.send(Message::binary(p.clone())).await.unwrap();
    assert_eq!(recv_binary(&mut ws, 2000).await, Some(p));
    assert_eq!(echo.received().len(), 1);
    let reasons: Vec<_> = h
        .events("refuse")
        .iter()
        .map(|v| v["reason"].clone())
        .collect();
    assert_eq!(reasons, ["origin", "origin"]);
    h.shutdown().await;
}

/// Per-session return routing: each session's lane gets only its own echo.
#[tokio::test]
async fn two_sessions_distinct_lanes() {
    let echo = Echo::start(39126);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39125",
        "--allow",
        "127.0.0.1:39126",
        "--udp-bind",
        "127.0.0.1",
        "--udp-ports",
        "39127-39128",
    ])
    .await;
    let (mut a, la) = connect(h.addr, echo.addr).await;
    let (mut b, lb) = connect(h.addr, echo.addr).await;
    let (oa, ob) = (h.open_for(la).await, h.open_for(lb).await);
    assert_ne!(oa["lane"], ob["lane"]);
    for lane in [&oa["lane"], &ob["lane"]] {
        assert!(["127.0.0.1:39127", "127.0.0.1:39128"].contains(&lane.as_str().unwrap()));
    }
    for round in 0..5u8 {
        let (pa, pb) = (pact(50, round), pact(60, 100 + round));
        a.send(Message::binary(pa.clone())).await.unwrap();
        b.send(Message::binary(pb.clone())).await.unwrap();
        assert_eq!(recv_binary(&mut a, 2000).await, Some(pa));
        assert_eq!(recv_binary(&mut b, 2000).await, Some(pb));
    }
    assert_eq!(recv_binary(&mut a, 200).await, None);
    assert_eq!(recv_binary(&mut b, 200).await, None);
    // The pool is exhausted: a third session gets 503 (`ports`).
    assert_eq!(status_of(try_connect(h.addr, "/mesa", &proto()).await), 503);
    assert_eq!(h.events("refuse")[0]["reason"], "ports");
    h.shutdown().await;
}

#[tokio::test]
async fn session_and_per_ip_caps() {
    let _echo = Echo::start(39131);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39130",
        "--allow",
        "127.0.0.1:39131",
        "--max-sessions",
        "2",
        "--max-per-ip",
        "3",
    ])
    .await;
    let (_a, _) = connect(h.addr, addr(39131)).await;
    let (_b, _) = connect(h.addr, addr(39131)).await;
    assert_eq!(status_of(try_connect(h.addr, "/mesa", &proto()).await), 503);
    assert_eq!(h.events("refuse")[0]["reason"], "sessions");
    h.shutdown().await;

    let h = relay(&[
        "--listen",
        "127.0.0.1:39132",
        "--allow",
        "127.0.0.1:39131",
        "--max-per-ip",
        "2",
    ])
    .await;
    let (_a, _) = connect(h.addr, addr(39131)).await;
    let (b, lb) = connect(h.addr, addr(39131)).await;
    assert_eq!(status_of(try_connect(h.addr, "/mesa", &proto()).await), 503);
    assert_eq!(h.events("refuse")[0]["reason"], "per-ip");
    // Closing one frees its per-IP slot.
    let ob = h.open_for(lb).await;
    drop(b);
    h.close_of(ob["session"].as_u64().unwrap()).await;
    let (_c, _) = connect(h.addr, addr(39131)).await;
    h.shutdown().await;
}

#[tokio::test]
async fn trusted_proxy_xff_separates_per_ip_caps() {
    let _echo = Echo::start(39136);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39135",
        "--allow",
        "127.0.0.1:39136",
        "--max-per-ip",
        "1",
        "--trusted-proxy",
        "127.0.0.1",
        "--any-origin",
    ])
    .await;
    let xff = |ip: &str| {
        let mut hs = proto();
        hs.push(("x-forwarded-for", ip.to_string()));
        hs
    };
    let (_a, _) = try_connect(h.addr, "/mesa", &xff("203.0.113.1"))
        .await
        .unwrap();
    let (_b, _) = try_connect(h.addr, "/mesa", &xff("203.0.113.2"))
        .await
        .unwrap();
    // A client-supplied entry to the left is ignored; the proxy's right-most one counts.
    assert_eq!(
        status_of(try_connect(h.addr, "/mesa", &xff("198.51.100.7, 203.0.113.1")).await),
        503
    );
    let clients: Vec<_> = h
        .events("open")
        .iter()
        .map(|v| v["client"].clone())
        .collect();
    assert_eq!(clients, ["203.0.113.1", "203.0.113.2"]);
    let refuse = &h.events("refuse")[0];
    assert_eq!(
        (refuse["client"].as_str(), refuse["reason"].as_str()),
        (Some("203.0.113.1"), Some("per-ip"))
    );
    h.shutdown().await;

    // Untrusted peer: X-Forwarded-For is ignored, so both count as 127.0.0.1.
    let h = relay(&[
        "--listen",
        "127.0.0.1:39137",
        "--allow",
        "127.0.0.1:39136",
        "--max-per-ip",
        "1",
    ])
    .await;
    let (_a, _) = try_connect(h.addr, "/mesa", &xff("203.0.113.1"))
        .await
        .unwrap();
    assert_eq!(
        status_of(try_connect(h.addr, "/mesa", &xff("203.0.113.2")).await),
        503
    );
    h.shutdown().await;
}

#[tokio::test]
async fn silent_tcp_is_closed_and_pending_capped() {
    let h = relay(&[
        "--listen",
        "127.0.0.1:39140",
        "--allow",
        "127.0.0.1:39141",
        "--handshake-secs",
        "1",
        "--max-pending",
        "2",
        "--max-sessions",
        "2",
    ])
    .await;
    let started = Instant::now();
    let mut s1 = TcpStream::connect(h.addr).await.unwrap();
    let mut s2 = TcpStream::connect(h.addr).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    // The third silent connection is closed at once.
    let mut s3 = TcpStream::connect(h.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let t3 = Instant::now();
    let n = timeout(Duration::from_millis(500), s3.read(&mut buf))
        .await
        .expect("third connection closed at once");
    assert!(matches!(n, Ok(0) | Err(_)));
    assert!(t3.elapsed() < Duration::from_millis(500));
    // The first two are closed after --handshake-secs.
    for s in [&mut s1, &mut s2] {
        let n = timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .expect("closed after the handshake timeout");
        assert!(matches!(n, Ok(0) | Err(_)));
    }
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(900),
        "closed too early: {waited:?}"
    );
    let reasons: Vec<_> = h
        .events("refuse")
        .iter()
        .map(|v| v["reason"].clone())
        .collect();
    assert_eq!(
        reasons,
        ["pending", "handshake-timeout", "handshake-timeout"]
    );
    // Permits are back: an upgrade now works.
    let _echo = Echo::start(39141);
    let (_ws, _) = connect(h.addr, addr(39141)).await;
    h.shutdown().await;
}

/// The connected socket drops datagrams from any source but the target.
/// Teeth: an unconnected socket with `send_to` would deliver the hijacker's
/// datagram to the browser.
#[tokio::test]
async fn anti_hijack_connected_socket() {
    let echo = Echo::start(39146);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39145",
        "--allow",
        "127.0.0.1:39146",
        "--udp-bind",
        "127.0.0.1",
        "--udp-ports",
        "39147-39147",
    ])
    .await;
    let (mut ws, local) = connect(h.addr, echo.addr).await;
    let open = h.open_for(local).await;
    assert_eq!(open["lane"], "127.0.0.1:39147");
    let p = pact(48, 3);
    ws.send(Message::binary(p.clone())).await.unwrap();
    assert_eq!(recv_binary(&mut ws, 2000).await, Some(p));

    let attacker = UdpSocket::bind("127.0.0.1:39148").unwrap();
    for i in 0..5 {
        attacker
            .send_to(&pact(48, 200 + i), "127.0.0.1:39147")
            .unwrap();
    }
    assert_eq!(
        recv_binary(&mut ws, 500).await,
        None,
        "hijacker reached the browser"
    );
    ws.close(None).await.unwrap();
    let close = h.close_of(open["session"].as_u64().unwrap()).await;
    assert_eq!(
        close["udp_in"], 1,
        "only the target's datagram was received"
    );
    assert_eq!(close["ws_out"], 1);
    h.shutdown().await;
}

#[tokio::test]
async fn refused_target_keeps_session() {
    let h = relay(&["--listen", "127.0.0.1:39150", "--allow", "127.0.0.1:39151"]).await;
    let (mut ws, local) = connect(h.addr, addr(39151)).await;
    let open = h.open_for(local).await;
    // Nothing listens on 39151: the kernel answers with port-unreachable.
    for i in 0..10 {
        ws.send(Message::binary(pact(40, i))).await.unwrap();
        sleep(Duration::from_millis(30)).await;
    }
    assert!(
        h.events("close").is_empty(),
        "session must survive a refused target"
    );
    // Start the target; round trips now succeed on the same session.
    let _echo = Echo::start(39151);
    let p = pact(40, 99);
    ws.send(Message::binary(p.clone())).await.unwrap();
    assert_eq!(recv_binary(&mut ws, 2000).await, Some(p));
    ws.close(None).await.unwrap();
    let close = h.close_of(open["session"].as_u64().unwrap()).await;
    assert_eq!(close["reason"], "client");
    assert!(drops(&close, "udp_refused") > 0, "{close}");
    h.shutdown().await;
}

#[tokio::test]
async fn liveness_idle_and_pong() {
    let _echo = Echo::start(39156);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39155",
        "--allow",
        "127.0.0.1:39156",
        "--ping-secs",
        "1",
        "--idle-secs",
        "3",
    ])
    .await;
    // A answers pings (keeps polling its stream) but sends nothing.
    let (mut a, la) = connect(h.addr, addr(39156)).await;
    // B stops answering pings: it never polls its stream.
    let (b, lb) = connect(h.addr, addr(39156)).await;
    let (oa, ob) = (h.open_for(la).await, h.open_for(lb).await);
    let opened = Instant::now();
    let reader = tokio::spawn(async move {
        let mut pings = 0;
        loop {
            match a.next().await {
                Some(Ok(Message::Ping(_))) => pings += 1,
                Some(Ok(Message::Close(f))) => return (pings, f.map(|f| f.code)),
                Some(Ok(_)) => {}
                Some(Err(_)) | None => return (pings, None),
            }
        }
    });
    let cb = h.close_of(ob["session"].as_u64().unwrap()).await;
    assert_eq!(cb["reason"], "pong");
    let ca = h.close_of(oa["session"].as_u64().unwrap()).await;
    let closed_after = opened.elapsed();
    assert_eq!(ca["reason"], "idle");
    assert!(
        closed_after >= Duration::from_millis(2900),
        "closed before --idle-secs: {closed_after:?}"
    );
    let (pings, code) = reader.await.unwrap();
    assert!(pings >= 2, "A answered {pings} pings");
    assert_eq!(code, Some(CloseCode::Away));
    drop(b);
    h.shutdown().await;
}

#[tokio::test]
async fn queue_overflow_drops() {
    let h = relay(&[
        "--listen",
        "127.0.0.1:39160",
        "--allow",
        "127.0.0.1:39161",
        "--queue",
        "1",
        "--rate-pps",
        "100000",
        "--rate-bytes",
        "100000000",
    ])
    .await;
    // The target: answers the browser's first datagram, then floods the lane.
    // (tokio socket: a blocking recv would stall the in-process relay.)
    let target = tokio::net::UdpSocket::bind("127.0.0.1:39161")
        .await
        .unwrap();

    // A stalled client with a small receive buffer, so loopback buffers do not
    // absorb the flood.
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(2048).unwrap();
    let tcp = socket.connect(h.addr).await.unwrap();
    let (mut ws, local) = handshake(tcp, h.addr, "/mesa", &proto()).await.unwrap();
    let open = h.open_for(local).await;
    ws.send(Message::binary(pact(40, 0))).await.unwrap();
    let mut buf = [0u8; 2048];
    let (_, lane) = timeout(Duration::from_secs(2), target.recv_from(&mut buf))
        .await
        .expect("first datagram reaches the target")
        .unwrap();
    assert_eq!(lane.to_string(), open["lane"].as_str().unwrap());

    let flood = vec![0x5a; 1400];
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sent = 0;
    while Instant::now() < deadline && sent < 20_000 {
        for _ in 0..50 {
            let _ = target.try_send_to(&flood, lane);
            sent += 1;
        }
        sleep(Duration::from_millis(1)).await;
    }
    drop(ws);
    let close = h.close_of(open["session"].as_u64().unwrap()).await;
    assert!(drops(&close, "queue") > 0, "{close}");
    h.shutdown().await;
}

#[tokio::test]
async fn test_drop_every_two_drops_exactly_half() {
    let echo = Echo::start(39166);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39165",
        "--allow",
        "127.0.0.1:39166",
        "--test-drop-every",
        "2",
    ])
    .await;
    let (mut ws, local) = connect(h.addr, echo.addr).await;
    let open = h.open_for(local).await;
    let sent: Vec<_> = (0..10).map(|i| pact(40, i)).collect();
    for p in &sent {
        ws.send(Message::binary(p.clone())).await.unwrap();
    }
    echo.wait_count(5, 2).await;
    // Every 2nd ws>udp datagram was dropped: 1st, 3rd, 5th... arrive.
    let odd: Vec<_> = sent.iter().step_by(2).cloned().collect();
    assert_eq!(echo.received(), odd);
    // Every 2nd of the 5 echoes is dropped on the way back.
    let mut back = Vec::new();
    while let Some(b) = recv_binary(&mut ws, 500).await {
        back.push(b);
    }
    assert_eq!(back, vec![odd[0].clone(), odd[2].clone(), odd[4].clone()]);
    ws.close(None).await.unwrap();
    let close = h.close_of(open["session"].as_u64().unwrap()).await;
    assert_eq!(drops(&close, "test"), 5 + 2);
    assert_eq!(
        (close["ws_in"].as_u64(), close["udp_out"].as_u64()),
        (Some(10), Some(5))
    );
    assert_eq!(
        (close["udp_in"].as_u64(), close["ws_out"].as_u64()),
        (Some(5), Some(3))
    );
    h.shutdown().await;
}

#[tokio::test]
async fn trace_logs_each_datagram_and_shutdown_closes() {
    let echo = Echo::start(39171);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39170",
        "--allow",
        "127.0.0.1:39171",
        "--trace",
    ])
    .await;
    let (mut ws, local) = connect(h.addr, echo.addr).await;
    let open = h.open_for(local).await;
    let session = open["session"].as_u64().unwrap();
    let pacts = [pact(40, 1), pact(200, 2)];
    for p in &pacts {
        ws.send(Message::binary(p.clone())).await.unwrap();
        assert_eq!(recv_binary(&mut ws, 2000).await.as_ref(), Some(p));
    }
    let dgrams = h.events("dgram");
    assert_eq!(dgrams.len(), 4, "{dgrams:#?}");
    let hex = |p: &[u8]| {
        p[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    for (i, p) in pacts.iter().enumerate() {
        for (j, dir) in ["ws>udp", "udp>ws"].iter().enumerate() {
            let d = &dgrams[2 * i + j];
            assert_eq!(d["session"], session);
            assert_eq!(d["dir"], *dir);
            assert_eq!(d["len"], p.len());
            assert_eq!(d["head"], hex(p));
        }
    }
    // Shutdown closes open sessions with reason `shutdown` (1001).
    let mut h = h;
    let _ = h.stop.take().unwrap().send(());
    assert_eq!(recv_close(&mut ws, 5).await, Some(CloseCode::Away));
    timeout(Duration::from_secs(10), &mut h.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let close = h.close_of(session).await;
    assert_eq!(close["reason"], "shutdown");
}

#[tokio::test]
async fn identity_control_passes_shape_gate() {
    let echo = Echo::start(39181);
    let h = relay(&["--listen", "127.0.0.1:39180", "--allow", "127.0.0.1:39181"]).await;
    let (mut ws, _) = connect(h.addr, echo.addr).await;
    let keys = mesa_urbit::identity_control::keys((1 << 100) + 1, (1 << 100) + 2, 1)
        .unwrap()
        .to_vec();
    ws.send(Message::binary(keys.clone())).await.unwrap();
    assert_eq!(recv_binary(&mut ws, 2000).await, Some(keys));
    h.shutdown().await;
}

/// Only forwarded datagrams count as traffic for `--idle-secs`. A client that
/// answers pings and sends junk the shape gate drops must still be closed as
/// idle, or one attacker could hold every session slot for free. A session
/// with real traffic stays open.
#[tokio::test]
async fn dropped_junk_does_not_reset_the_idle_timer() {
    let echo = Echo::start(39186);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39185",
        "--allow",
        "127.0.0.1:39186",
        "--ping-secs",
        "1",
        "--idle-secs",
        "3",
    ])
    .await;
    let (junk_ws, lj) = connect(h.addr, echo.addr).await;
    let (real_ws, lr) = connect(h.addr, echo.addr).await;
    let (oj, or) = (h.open_for(lj).await, h.open_for(lr).await);
    // Each client keeps reading (so pings are answered) and sends every 300 ms.
    let pump = |ws: Ws, frame: Vec<u8>| {
        tokio::spawn(async move {
            let (mut tx, mut rx) = ws.split();
            let reader = tokio::spawn(async move { while let Some(Ok(_)) = rx.next().await {} });
            while tx.send(Message::binary(frame.clone())).await.is_ok() {
                sleep(Duration::from_millis(300)).await;
                if reader.is_finished() {
                    break;
                }
            }
        })
    };
    let junk = pump(junk_ws, vec![0xee; 8]);
    let real = pump(real_ws, pact(40, 1));
    let opened = Instant::now();
    let cj = h.close_of(oj["session"].as_u64().unwrap()).await;
    assert_eq!(cj["reason"], "idle", "{cj}");
    assert!(opened.elapsed() >= Duration::from_millis(2900));
    assert!(drops(&cj, "shape") >= 5, "{cj}");
    assert_eq!(cj["udp_out"], 0);
    // The real session forwarded datagrams all along and is still open.
    sleep(Duration::from_millis(1500)).await;
    let sr = or["session"].as_u64().unwrap();
    assert!(
        h.events("close").iter().all(|c| c["session"] != sr),
        "a session with forwarded traffic was closed"
    );
    assert!(echo.received().len() >= 10);
    junk.abort();
    real.abort();
    h.shutdown().await;
}

/// `--max-per-ip` counts an IPv6 client by its /64, so one subscriber cannot
/// take every session by rotating addresses inside its prefix.
#[tokio::test]
async fn ipv6_clients_share_a_per_ip_cap_per_64() {
    let _echo = Echo::start(39188);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39187",
        "--allow",
        "127.0.0.1:39188",
        "--max-per-ip",
        "1",
        "--trusted-proxy",
        "127.0.0.1",
        "--any-origin",
    ])
    .await;
    let xff = |ip: &str| {
        let mut hs = proto();
        hs.push(("x-forwarded-for", ip.to_string()));
        hs
    };
    let (_a, _) = try_connect(h.addr, "/mesa", &xff("2001:db8:1:2::1"))
        .await
        .unwrap();
    assert_eq!(
        status_of(try_connect(h.addr, "/mesa", &xff("2001:db8:1:2:ffff::7")).await),
        503,
        "a second address in the same /64"
    );
    let (_b, _) = try_connect(h.addr, "/mesa", &xff("2001:db8:1:3::1"))
        .await
        .expect("another /64 has its own cap");
    let refuse = &h.events("refuse")[0];
    assert_eq!(
        (refuse["client"].as_str(), refuse["reason"].as_str()),
        (Some("2001:db8:1:2:ffff::7"), Some("per-ip"))
    );
    h.shutdown().await;
}

/// doc/26 §3.4 end to end: a lane port freed by one session is not handed to
/// the next before `--port-quarantine-secs`.
#[tokio::test]
async fn freed_port_is_quarantined() {
    let echo = Echo::start(39190);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39189",
        "--allow",
        "127.0.0.1:39190",
        "--udp-bind",
        "127.0.0.1",
        "--udp-ports",
        "39191-39191",
        "--port-quarantine-secs",
        "2",
    ])
    .await;
    let (mut ws, local) = connect(h.addr, echo.addr).await;
    let open = h.open_for(local).await;
    assert_eq!(open["lane"], "127.0.0.1:39191");
    ws.close(None).await.unwrap();
    h.close_of(open["session"].as_u64().unwrap()).await;
    let freed = Instant::now();
    assert_eq!(
        status_of(try_connect(h.addr, "/mesa", &proto()).await),
        503,
        "the freed port was handed out at once"
    );
    assert_eq!(h.events("refuse")[0]["reason"], "ports");
    sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        status_of(try_connect(h.addr, "/mesa", &proto()).await),
        503,
        "still quarantined after 1.2 s"
    );
    sleep(Duration::from_millis(2100).saturating_sub(freed.elapsed())).await;
    let (mut ws, local) = try_connect(h.addr, "/mesa", &proto())
        .await
        .expect("the port is usable after the quarantine");
    let open = h.open_for(local).await;
    assert_eq!(open["lane"], "127.0.0.1:39191");
    let p = pact(40, 2);
    ws.send(Message::binary(p.clone())).await.unwrap();
    assert_eq!(recv_binary(&mut ws, 2000).await, Some(p));
    h.shutdown().await;
}

/// The per-session token bucket limits what one session forwards.
#[tokio::test]
async fn per_session_rate_limit_drops() {
    let echo = Echo::start(39193);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39192",
        "--allow",
        "127.0.0.1:39193",
        "--rate-pps",
        "5",
    ])
    .await;
    let (mut ws, local) = connect(h.addr, echo.addr).await;
    let open = h.open_for(local).await;
    for i in 0..20 {
        ws.send(Message::binary(pact(40, i))).await.unwrap();
    }
    sleep(Duration::from_millis(200)).await;
    ws.close(None).await.unwrap();
    let close = h.close_of(open["session"].as_u64().unwrap()).await;
    let out = close["udp_out"].as_u64().unwrap();
    assert!((5..=6).contains(&out), "{close}");
    assert_eq!(drops(&close, "rate"), 20 - out, "{close}");
    assert_eq!(drops(&close, "global_rate"), 0);
    assert_eq!(echo.received().len() as u64, out);
    h.shutdown().await;
}

/// The global bucket is shared: two sessions together stay inside it.
#[tokio::test]
async fn global_rate_limit_is_shared_by_sessions() {
    let echo = Echo::start(39195);
    let h = relay(&[
        "--listen",
        "127.0.0.1:39194",
        "--allow",
        "127.0.0.1:39195",
        "--rate-pps",
        "100",
        "--global-rate-pps",
        "6",
    ])
    .await;
    let (mut a, la) = connect(h.addr, echo.addr).await;
    let (mut b, lb) = connect(h.addr, echo.addr).await;
    let (oa, ob) = (h.open_for(la).await, h.open_for(lb).await);
    for i in 0..10 {
        a.send(Message::binary(pact(40, i))).await.unwrap();
        b.send(Message::binary(pact(40, 100 + i))).await.unwrap();
    }
    sleep(Duration::from_millis(200)).await;
    a.close(None).await.unwrap();
    b.close(None).await.unwrap();
    let ca = h.close_of(oa["session"].as_u64().unwrap()).await;
    let cb = h.close_of(ob["session"].as_u64().unwrap()).await;
    let out = ca["udp_out"].as_u64().unwrap() + cb["udp_out"].as_u64().unwrap();
    assert!((6..=7).contains(&out), "{ca} {cb}");
    assert_eq!(
        drops(&ca, "global_rate") + drops(&cb, "global_rate"),
        20 - out
    );
    assert!(drops(&ca, "global_rate") > 0 && drops(&cb, "global_rate") > 0);
    assert_eq!(drops(&ca, "rate") + drops(&cb, "rate"), 0);
    h.shutdown().await;
}

/// `--max-pending-per-ip`: one address cannot hold every pre-upgrade slot.
#[tokio::test]
async fn pending_per_ip_cap() {
    let h = relay(&[
        "--listen",
        "127.0.0.1:39196",
        "--allow",
        "127.0.0.1:39197",
        "--handshake-secs",
        "2",
        "--max-pending",
        "4",
        "--max-sessions",
        "4",
        "--max-pending-per-ip",
        "1",
    ])
    .await;
    let mut s1 = TcpStream::connect(h.addr).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    let mut s2 = TcpStream::connect(h.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = timeout(Duration::from_millis(500), s2.read(&mut buf))
        .await
        .expect("the second pending connection from one IP is closed at once");
    assert!(matches!(n, Ok(0) | Err(_)));
    let reasons: Vec<_> = h
        .events("refuse")
        .iter()
        .map(|v| v["reason"].clone())
        .collect();
    assert_eq!(reasons, ["pending"]);
    // The first is still waiting for its handshake; once it is gone the slot
    // is free again.
    let n = timeout(Duration::from_secs(4), s1.read(&mut buf))
        .await
        .expect("closed after the handshake timeout");
    assert!(matches!(n, Ok(0) | Err(_)));
    let _echo = Echo::start(39197);
    let (_ws, _) = connect(h.addr, addr(39197)).await;
    h.shutdown().await;
}

// ---------------------------------------------------------------------------
// --allow-file and reload (doc/26 §6.1)

/// An allow file under the system temporary directory, removed on drop.
/// `write` replaces it atomically, as a deployment script should.
struct AllowFile(std::path::PathBuf);

impl AllowFile {
    fn new(name: &str, text: &str) -> Self {
        let f = Self(std::env::temp_dir().join(format!(
            "mesa-ws-relay-test-{}-{name}.allow",
            std::process::id()
        )));
        f.write(text);
        f
    }

    fn write(&self, text: &str) {
        let tmp = self.0.with_extension("pending");
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, &self.0).unwrap();
    }

    fn arg(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for AllowFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn round_trip(ws: &mut Ws, len: usize, seed: u8) {
    let p = pact(len, seed);
    ws.send(Message::binary(p.clone())).await.unwrap();
    assert_eq!(recv_binary(ws, 2000).await, Some(p));
}

async fn status_to(addr: SocketAddr, to: SocketAddrV4) -> u16 {
    status_of(try_connect(addr, &format!("/mesa?to={to}"), &proto()).await)
}

#[tokio::test]
async fn allow_file_reload_keeps_listed_sessions_and_closes_delisted_ones() {
    let a = Echo::start(39103);
    let b = Echo::start(39104);
    let file = AllowFile::new("reload", &format!("# hosts\n{}\n", a.addr));
    let h = relay(&["--listen", "127.0.0.1:39102", "--allow-file", file.arg()]).await;
    let start = h.wait_event("allow", |v| v["source"] == "start", 5).await;
    assert_eq!((&start["ok"], &start["entries"]), (&true.into(), &1.into()));

    // Before any reload: A is listed, B is not.
    let (mut ws_a, local_a) = connect(h.addr, a.addr).await;
    let session_a = h.open_for(local_a).await["session"].as_u64().unwrap();
    round_trip(&mut ws_a, 60, 1).await;
    assert_eq!(status_to(h.addr, b.addr).await, 403);

    // Changing the file alone changes nothing.
    file.write(&format!("{}\n{}\n", a.addr, b.addr));
    assert_eq!(status_to(h.addr, b.addr).await, 403);

    // Reload: B is admitted; the session to A is the same session, still open.
    assert_eq!(h.reload.reload(), Ok(2));
    let (mut ws_b, local_b) = connect(h.addr, b.addr).await;
    let session_b = h.open_for(local_b).await["session"].as_u64().unwrap();
    round_trip(&mut ws_b, 80, 2).await;
    round_trip(&mut ws_a, 60, 3).await;
    assert!(
        h.events("close").is_empty(),
        "a reload closed a listed session: {:#?}",
        h.events("close")
    );

    // A file that does not parse, and a missing file, leave the list in force.
    file.write("not an address\n");
    let e = h.reload.reload().unwrap_err();
    assert!(e.contains("line 1"), "{e}");
    std::fs::remove_file(&file.0).unwrap();
    assert!(h.reload.reload().is_err());
    let failed: Vec<_> = h
        .events("allow")
        .into_iter()
        .filter(|v| v["ok"] == false)
        .collect();
    assert_eq!(failed.len(), 2, "{failed:#?}");
    assert!(failed[0]["reason"].as_str().unwrap().contains("line 1"));
    round_trip(&mut ws_a, 60, 4).await;
    round_trip(&mut ws_b, 80, 5).await;
    let (mut ws_b2, _) = connect(h.addr, b.addr).await;
    round_trip(&mut ws_b2, 80, 6).await;
    ws_b2.close(None).await.unwrap();
    assert!(h
        .events("close")
        .iter()
        .all(|c| c["session"] != session_a && c["session"] != session_b));

    // Delist A: its session is closed with 1008 and reason `allow`; B's
    // session is untouched, and A is refused from now on.
    file.write(&format!("{}\n", b.addr));
    assert_eq!(h.reload.reload(), Ok(1));
    assert_eq!(recv_close(&mut ws_a, 5).await, Some(CloseCode::Policy));
    let close = h.close_of(session_a).await;
    assert_eq!(close["reason"], "allow");
    assert_eq!(close["udp_out"], 3);
    round_trip(&mut ws_b, 80, 7).await;
    assert_eq!(status_to(h.addr, a.addr).await, 403);
    // With one entry left, B is the default target again.
    let (mut ws_default, _) = try_connect(h.addr, "/mesa", &proto()).await.unwrap();
    round_trip(&mut ws_default, 80, 8).await;
    assert!(h.events("close").iter().all(|c| c["session"] != session_b));
    h.shutdown().await;
}

#[tokio::test]
async fn reload_without_an_allow_file_changes_nothing() {
    let a = Echo::start(39113);
    let h = relay(&["--listen", "127.0.0.1:39112", "--allow", "127.0.0.1:39113"]).await;
    assert!(
        h.events("allow").is_empty(),
        "no allow file, no allow event"
    );
    let (mut ws, _) = connect(h.addr, a.addr).await;
    round_trip(&mut ws, 60, 1).await;
    assert_eq!(h.reload.reload(), Ok(1));
    round_trip(&mut ws, 60, 2).await;
    assert!(h.events("close").is_empty());
    h.shutdown().await;
}

/// A `mesa-ws-relay` process whose stdout lines are collected by a thread.
/// Killed on drop.
#[cfg(unix)]
struct RelayProcess {
    child: std::process::Child,
    lines: Arc<Mutex<Vec<String>>>,
}

#[cfg(unix)]
impl RelayProcess {
    fn spawn(args: &[&str]) -> Self {
        use std::io::BufRead;
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_mesa-ws-relay"))
            .args(args)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn mesa-ws-relay");
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                match line {
                    Ok(l) => sink.lock().unwrap().push(l),
                    Err(_) => break,
                }
            }
        });
        Self { child, lines }
    }

    fn events(&self) -> Vec<Value> {
        self.lines
            .lock()
            .unwrap()
            .iter()
            .map(|l| serde_json::from_str::<Value>(l).expect("every log line is JSON"))
            .collect()
    }

    async fn wait_event(&self, pred: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(v) = self.events().into_iter().find(&pred) {
                return v;
            }
            assert!(
                Instant::now() < deadline,
                "no matching event within 10 s; log: {:#?}",
                self.lines.lock().unwrap()
            );
            sleep(Duration::from_millis(20)).await;
        }
    }

    fn signal(&self, name: &str) {
        let status = std::process::Command::new("kill")
            .args([format!("-{name}"), self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -{name} {}", self.child.id());
    }
}

#[cfg(unix)]
impl Drop for RelayProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The real binary and a real SIGHUP: the file is re-read, the open session
/// survives, the new target is admitted, and the process is still running.
#[cfg(unix)]
#[tokio::test]
async fn sighup_rereads_the_allow_file() {
    let a = Echo::start(39108);
    let b = Echo::start(39109);
    let file = AllowFile::new("sighup", &format!("{}\n", a.addr));
    let addr: SocketAddr = "127.0.0.1:39107".parse().unwrap();
    let mut relay =
        RelayProcess::spawn(&["--listen", "127.0.0.1:39107", "--allow-file", file.arg()]);
    relay.wait_event(|v| v["event"] == "listen").await;

    let (mut ws_a, _) = connect(addr, a.addr).await;
    round_trip(&mut ws_a, 60, 1).await;
    assert_eq!(status_to(addr, b.addr).await, 403);

    file.write(&format!("{}\n{}\n", a.addr, b.addr));
    relay.signal("HUP");
    let ev = relay
        .wait_event(|v| v["event"] == "allow" && v["source"] == "reload")
        .await;
    assert_eq!((&ev["ok"], &ev["entries"]), (&true.into(), &2.into()));
    let (mut ws_b, _) = connect(addr, b.addr).await;
    round_trip(&mut ws_b, 80, 2).await;
    round_trip(&mut ws_a, 60, 3).await;

    // A broken file: one failed `allow` event, the list stays, nothing dies.
    file.write("999.0.0.1:1\n");
    relay.signal("HUP");
    let ev = relay
        .wait_event(|v| v["event"] == "allow" && v["ok"] == false)
        .await;
    assert!(ev["reason"].as_str().unwrap().contains("line 1"), "{ev}");
    round_trip(&mut ws_a, 60, 4).await;
    let (mut ws_b2, _) = connect(addr, b.addr).await;
    round_trip(&mut ws_b2, 80, 5).await;
    assert!(
        relay.child.try_wait().unwrap().is_none(),
        "the relay exited on SIGHUP"
    );
    let closes: Vec<_> = relay
        .events()
        .into_iter()
        .filter(|v| v["event"] == "close")
        .collect();
    assert!(closes.is_empty(), "a SIGHUP closed a session: {closes:#?}");

    // SIGTERM still shuts it down cleanly.
    relay.signal("TERM");
    let deadline = Instant::now() + Duration::from_secs(10);
    let exit = loop {
        if let Some(status) = relay.child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the relay did not exit on SIGTERM"
        );
        sleep(Duration::from_millis(20)).await;
    };
    assert!(exit.success(), "{exit:?}");
}
