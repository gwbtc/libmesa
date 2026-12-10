//! The browser peer engine (doc/26 §5.1): pure, sans-IO and natively tested.
//!
//! `Peer` wraps a `Session` (CORE + ordered FLOW for one remote) and a second
//! CORE engine that serves public gage reads. Every method returns a batch of
//! effects; the host sends every `send` first, then handles the rest in order.
use crate::{config::PeerConfig, effect::Effect, identity, Error};
use mesa_bytes::Buffer;
use mesa_core::{
    self as core,
    credentials::FencedPacket,
    host::AttachmentUpdate,
    policy::{CongestionPolicy, RecoveryPolicy, RetryTimer, TimerPolicy, TransferPolicy},
    protection::SignedPublic,
    Access, Attachment, Engine, KeyHandle, PeerId, PreconfiguredPeer,
};
use mesa_crypto::{KeyPair, PublicKey};
use mesa_flow::ordered::{self as flow, Change, Flow, Kind, Outcome, Token};
use mesa_urbit::{
    admission, gage,
    identity_control::{self, Control},
    path,
    session::{self, Session},
};
use mesa_wire::mesa_v1 as wire;
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};

/// Bound on the plea outbox and on deferred host decisions.
pub const QUEUE_CAP: usize = 64;
/// Session payload bound; `Session` checks pleas against `MAX_GAGE - 1`.
const MAX_GAGE: usize = 65536;
/// Stall-recovery backoff bounds (doc/26 §5.1): 1 s doubling to 30 s.
pub const BACKOFF_MIN: u64 = 1000;
pub const BACKOFF_MAX: u64 = 30_000;

/// When to call `session.recover()` after a stall (doc/26 §5.1 Stalls).
///
/// A stall schedules recovery at `now + backoff`, keeping the earliest pending
/// time. When that time passes, recovery fires once and the backoff doubles,
/// capped at [`BACKOFF_MAX`]. A committed Settlement or Accept resets the
/// backoff to [`BACKOFF_MIN`]: the path works again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub at: Option<u64>,
    pub backoff: u64,
}

impl Default for Recovery {
    fn default() -> Self {
        Self {
            at: None,
            backoff: BACKOFF_MIN,
        }
    }
}

impl Recovery {
    /// A stall at `now`: schedule recovery, keeping the earliest pending time.
    pub fn stalled(&mut self, now: u64) {
        let at = now.saturating_add(self.backoff);
        self.at = Some(self.at.map_or(at, |t| t.min(at)));
    }

    /// True once per scheduled recovery when `now` has reached it; doubles the
    /// backoff for the next stall.
    pub fn due(&mut self, now: u64) -> bool {
        if !self.at.is_some_and(|t| now >= t) {
            return false;
        }
        self.at = None;
        self.backoff = self.backoff.saturating_mul(2).min(BACKOFF_MAX);
        true
    }

    /// Work completed: the next stall waits the minimum again.
    pub fn reset(&mut self) {
        self.backoff = BACKOFF_MIN;
    }
}

/// Rust-only construction options. Not reachable from JavaScript.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Public objects bound in the session engine before start (tests and the
    /// determinism script use these as a publisher).
    pub publications: Vec<(Vec<u8>, Vec<u8>)>,
}

struct Offer {
    id: flow::Id,
    kind: Kind,
    bytes: Vec<u8>,
    decided: bool,
}

/// One produced effect plus, for sends, the fenced packet it came from. The
/// fence is checked again when the batch is returned (§5.1 discard rule).
struct Out {
    effect: Effect,
    fence: Option<FencedPacket>,
}

#[derive(Clone, Copy, Debug, Default)]
struct WindowStats {
    min: Option<usize>,
    peak: usize,
    decreases: u64,
    last: Option<usize>,
    in_flight_peak: usize,
}
impl WindowStats {
    fn sample(&mut self, t: core::policy::TransferState) {
        let window = t.window;
        if self.last.is_some_and(|l| window < l) {
            self.decreases += 1;
        }
        self.last = Some(window);
        self.min = Some(self.min.map_or(window, |m| m.min(window)));
        self.peak = self.peak.max(window);
        self.in_flight_peak = self.in_flight_peak.max(t.in_flight);
    }
}

pub struct Peer {
    session: Session,
    reader: Engine<SignedPublic>,
    seed: [u8; 32],
    pass: Buffer,
    local: u128,
    remote: u128,
    flow: Flow,
    agent: String,
    pending: Option<(Token, bool)>,
    enqueuing: Option<String>,
    outbox: VecDeque<(String, Buffer)>,
    deferred: VecDeque<flow::Event>,
    offered: BTreeMap<String, Offer>,
    last_now: u64,
    generation: u64,
    recovery: Recovery,
    stalls: u64,
    discarded: u64,
    buffered: Vec<Out>,
    stats: [WindowStats; 2],
}

/// `bone/f|b/sequence`.
pub fn render_id(id: &flow::Id) -> String {
    format!(
        "{}/{}/{}",
        id.flow.bone,
        if id.flow.backward { "b" } else { "f" },
        id.sequence
    )
}

fn engine(
    config: &PeerConfig,
    local: &PreconfiguredPeer,
    remote: &PreconfiguredPeer,
    seed: &[u8; 32],
    remote_key: PublicKey,
    congestion: CongestionPolicy,
    now: u64,
) -> Result<Engine<SignedPublic>, Error> {
    let internal = |what: &str, e: core::Error| Error::Internal(format!("{what}: {e:?}"));
    let protection = SignedPublic::new(
        local.key,
        KeyPair::from_seed(seed),
        BTreeMap::from([(remote.key, remote_key)]),
    )
    .mesa_v1(BTreeMap::from([
        (
            local.id,
            path::beam_prefix(local.id.0, local.rift)
                .map_err(|e| Error::Config(format!("local name: {e:?}")))?,
        ),
        (
            remote.id,
            path::beam_prefix(remote.id.0, remote.rift)
                .map_err(|e| Error::Config(format!("remote name: {e:?}")))?,
        ),
    ]));
    let core_config = core::Config {
        max_attempts: config.max_attempts,
        retry_after: config.retry_ms,
        read_timeout: config.timeout_ms,
        ..core::Config::mesa_v1()
    };
    let policy = TransferPolicy {
        recovery: RecoveryPolicy {
            max_attempts: config.max_attempts,
        },
        timers: TimerPolicy {
            read_timeout: config.timeout_ms,
            retry: RetryTimer::Exponential {
                initial: config.retry_ms,
                maximum: config.retry_max_ms,
            },
        },
        congestion,
    };
    let mut e = Engine::with_policy(core_config, local.clone(), protection, policy)
        .map_err(|e| internal("engine", e))?;
    e.step(core::Event::InstallPeer(remote.clone()))
        .map_err(|e| internal("install peer", e))?;
    e.step(core::Event::ReplaceAttachment(AttachmentUpdate {
        peer: remote.id,
        expected_generation: 0,
        generation: 1,
        attached: true,
    }))
    .map_err(|e| internal("attach", e))?;
    e.step(core::Event::AdvanceTo(now))
        .map_err(|e| internal("clock", e))?;
    Ok(e)
}

impl Peer {
    /// Fresh start (`checkpoint` None) or restore from the last committed
    /// checkpoint. `incarnation` must be fresh and nonzero on every construction.
    pub fn new(
        config: &PeerConfig,
        ring: &[u8],
        checkpoint: Option<&[u8]>,
        incarnation: u128,
        now: u64,
    ) -> Result<Self, Error> {
        Self::with_options(
            config,
            ring,
            checkpoint,
            incarnation,
            now,
            Options::default(),
        )
    }

    pub fn with_options(
        config: &PeerConfig,
        ring: &[u8],
        checkpoint: Option<&[u8]>,
        incarnation: u128,
        now: u64,
        options: Options,
    ) -> Result<Self, Error> {
        config.validate()?;
        if incarnation == 0 {
            return Err(Error::Misuse("incarnation must not be zero".into()));
        }
        let me = identity::from_ring(ring, &config.domain)?;
        let seed = me.seed();
        let remote_id = path::parse_ship(&config.remote.ship)
            .map_err(|_| Error::Config("remote.ship is not a valid @p".into()))?;
        if remote_id == me.ship {
            return Err(Error::Config("remote is the local identity".into()));
        }
        let remote_key = PublicKey::from_bytes(crate::parse_key(&config.remote.key)?)
            .map_err(|_| Error::Config("remote.key is not a valid public key".into()))?;
        let local = PreconfiguredPeer::new(PeerId(me.ship), &config.domain, 1, 0, KeyHandle(1))
            .map_err(|_| Error::Config("invalid domain".into()))?;
        let remote = PreconfiguredPeer::new(
            PeerId(remote_id),
            &config.remote.domain,
            config.remote.life,
            config.remote.rift,
            KeyHandle(2),
        )
        .map_err(|_| Error::Config("invalid remote.domain".into()))?;
        gage::encode_plea(&config.agent, &Buffer::default(), MAX_GAGE - 1)
            .map_err(|_| Error::Config("invalid agent".into()))?;

        let mut main = engine(
            config,
            &local,
            &remote,
            &seed,
            remote_key.clone(),
            CongestionPolicy::Aimd {
                initial: 2,
                maximum: config.window_max,
            },
            now,
        )?;
        let pass: Buffer = me.pass.clone().into();
        let proof = admission::encode(&admission::Open {
            pass: pass.clone(),
            sender: me.ship,
            sender_life: 1,
            receiver: remote_id,
            receiver_life: config.remote.life,
        })
        .map_err(|e| Error::Internal(format!("proof: {e:?}")))?;
        main.step(core::Event::BindBuffer {
            path: path::proof(remote_id, config.remote.life)
                .map_err(|e| Error::Internal(format!("proof path: {e:?}")))?,
            bytes: proof,
            access: Access::Public,
        })
        .map_err(|e| Error::Internal(format!("bind proof: {e:?}")))?;
        for (p, bytes) in options.publications {
            main.step(core::Event::Bind {
                path: p,
                bytes,
                access: Access::Public,
            })
            .map_err(|e| Error::Misuse(format!("publication: {e:?}")))?;
        }
        let mut reader = engine(
            config,
            &local,
            &remote,
            &seed,
            remote_key,
            CongestionPolicy::Fixed {
                window: config.reader_window,
            },
            now,
        )?;
        for (id, rift) in [(local.id, local.rift), (remote.id, remote.rift)] {
            reader
                .install_namespace(
                    id,
                    path::beam_prefix(id.0, rift)
                        .map_err(|e| Error::Internal(format!("namespace: {e:?}")))?,
                )
                .map_err(|e| Error::Internal(format!("namespace: {e:?}")))?;
        }

        let epoch = flow::Epoch {
            domain: config.domain.clone(),
            remote_domain: config.remote.domain.clone(),
            local: me.ship,
            local_rift: 0,
            remote: remote_id,
            remote_rift: config.remote.rift,
        };
        let node = match checkpoint {
            None => flow::Node::new(
                flow::Config::default(),
                flow::State::empty(epoch, config.bone),
                incarnation,
            ),
            Some(bytes) => flow::Node::restore(
                flow::Config::default(),
                &Buffer::from(bytes.to_vec()),
                &epoch,
                incarnation,
            ),
        }
        .map_err(|e| Error::Misuse(format!("checkpoint: {e:?}")))?;
        let session = Session::new(main, node, config.agent.clone())
            .map_err(|e| Error::Internal(format!("session: {e:?}")))?;

        let mut peer = Self {
            session,
            reader,
            seed,
            pass,
            local: me.ship,
            remote: remote_id,
            flow: Flow {
                bone: config.bone,
                backward: false,
            },
            agent: config.agent.clone(),
            pending: None,
            enqueuing: None,
            outbox: VecDeque::new(),
            deferred: VecDeque::new(),
            offered: BTreeMap::new(),
            last_now: now,
            generation: 1,
            recovery: Recovery::default(),
            stalls: 0,
            discarded: 0,
            buffered: Vec::new(),
            stats: Default::default(),
        };
        // §5.1 Start: re-emit transmissions for a checkpointed outbox and
        // fetches for pending work. The host collects these with tick().
        let mut out = Vec::new();
        peer.recover(&mut out);
        peer.sample();
        peer.buffered = out;
        Ok(peer)
    }

    pub fn ship(&self) -> u128 {
        self.local
    }
    pub fn remote(&self) -> u128 {
        self.remote
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn session(&self) -> &Session {
        &self.session
    }
    pub fn reader(&self) -> &Engine<SignedPublic> {
        &self.reader
    }

    // ---- public API -------------------------------------------------------

    /// Advance due timers.
    pub fn tick(&mut self, now: u64) -> Vec<Effect> {
        self.run(now, |p, out| {
            p.advance(out);
            Ok(())
        })
        .expect("tick cannot fail")
    }

    /// One inbound WebSocket binary message.
    pub fn receive(&mut self, bytes: &[u8], now: u64) -> Vec<Effect> {
        self.run(now, |p, out| {
            p.advance(out);
            p.demux(bytes, out);
            Ok(())
        })
        .expect("receive cannot fail")
    }

    /// Append a plea to the outbox. The pump enqueues it when the flow is
    /// open and its single outbox slot is free (§5.1 Plea pump).
    pub fn send_plea(&mut self, bytes: &[u8], tag: &str, now: u64) -> Result<Vec<Effect>, Error> {
        let chars = tag.chars().count();
        if !(1..=64).contains(&chars) {
            return Err(Error::Misuse("tag must be 1..=64 characters".into()));
        }
        if self.outbox.len() >= QUEUE_CAP {
            return Err(Error::Misuse("plea outbox is full (64)".into()));
        }
        let state = self.session.state();
        if state.is_closed(self.flow)
            || state
                .flow(self.flow)
                .is_some_and(|f| f.closing != flow::Closing::Open)
        {
            return Err(Error::Misuse("flow is closed".into()));
        }
        let buffer = Buffer::from(bytes.to_vec());
        gage::encode_plea(&self.agent, &buffer, MAX_GAGE - 1)
            .map_err(|_| Error::Misuse("plea is too large".into()))?;
        self.run(now, |p, out| {
            p.advance(out);
            p.outbox.push_back((tag.into(), buffer));
            Ok(())
        })
    }

    /// Answer a `deliver` effect. Only a plea can be rejected: FLOW refuses a
    /// rejected boon and would hold the delivery slot open, blocking every
    /// later inbound message. `accept` is therefore ignored for a boon (the
    /// `deliver` effect names the kind) and the boon is accepted.
    pub fn decide(&mut self, id: &str, accept: bool, now: u64) -> Result<Vec<Effect>, Error> {
        let kind = match self.offered.get(id) {
            Some(o) if !o.decided => o.kind,
            _ => {
                return Err(Error::Misuse(
                    "unknown or already decided delivery id".into(),
                ))
            }
        };
        if self.deferred.len() >= QUEUE_CAP {
            return Err(Error::Misuse("deferred decision queue is full (64)".into()));
        }
        let outcome = if accept || kind != Kind::Plea {
            Outcome::Accepted
        } else {
            Outcome::Rejected(
                gage::rejection(1024).map_err(|e| Error::Internal(format!("rejection: {e:?}")))?,
            )
        };
        self.run(now, |p, out| {
            p.advance(out);
            if !accept && kind != Kind::Plea {
                out.push(Out::log(format!(
                    "decide: a {} cannot be rejected; accepted {id}",
                    kind_name(kind)
                )));
            }
            let offer = p.offered.get_mut(id).expect("checked above");
            offer.decided = true;
            let event = flow::Event::Decide {
                id: offer.id.clone(),
                outcome,
            };
            if p.pending.is_some() || !p.deferred.is_empty() {
                p.deferred.push_back(event);
            } else {
                p.command(event, out);
            }
            Ok(())
        })
    }

    /// Release a proposal after its `commit` effect is durable.
    pub fn confirm(&mut self, token: &str, now: u64) -> Result<Vec<Effect>, Error> {
        let parsed = parse_token(token)?;
        match self.pending {
            Some((t, _)) if t == parsed => {}
            _ => return Err(Error::Misuse("unknown commit token".into())),
        }
        self.run(now, |p, out| {
            p.advance(out);
            let (t, resets) = p.pending.take().expect("checked above");
            if resets {
                p.recovery.reset();
            }
            p.command(flow::Event::Committed(t), out);
            Ok(())
        })
    }

    /// Start a public read of `path` (a `publ/...` name) from the remote.
    pub fn read_public(&mut self, id: u64, path: &str, now: u64) -> Result<Vec<Effect>, Error> {
        if !path.starts_with("publ/") || path.len() > 320 {
            return Err(Error::Misuse(
                "public read path must start with publ/ and fit 320 bytes".into(),
            ));
        }
        let remote = PeerId(self.remote);
        self.run(now, |p, out| {
            p.advance(out);
            match p.reader.step(core::Event::Read {
                id,
                peer: remote,
                path: path.as_bytes().to_vec(),
            }) {
                Ok(a) => p.reader_actions(a, out),
                Err(core::Error::ReadIdInUse) => {
                    return Err(Error::Misuse("read id in use".into()))
                }
                Err(core::Error::InvalidPath) => return Err(Error::Misuse("invalid path".into())),
                Err(e) => out.push(Out::effect(Effect::Read {
                    id,
                    ok: false,
                    bytes: None,
                    text: Some(format!("{e:?}")),
                })),
            }
            Ok(())
        })
    }

    /// A new WebSocket is open: move to a new attachment generation, then
    /// advance timers, then recover (§5.1 Reconnect; the order matters).
    pub fn reconnected(&mut self, now: u64) -> Vec<Effect> {
        self.run(now, |p, out| {
            let g = p.generation;
            let update = AttachmentUpdate {
                peer: PeerId(p.remote),
                expected_generation: g,
                generation: g + 1,
                attached: true,
            };
            match p.session.replace_attachment(update) {
                Ok(a) => p.session_actions(a, out),
                Err(e) => out.push(Out::log(format!("replace attachment: {e:?}"))),
            }
            match p.reader.step(core::Event::ReplaceAttachment(update)) {
                Ok(a) => p.reader_actions(a, out),
                Err(e) => out.push(Out::log(format!("replace reader attachment: {e:?}"))),
            }
            p.generation = g + 1;
            p.advance(out);
            p.recover(out);
            Ok(())
        })
        .expect("reconnected cannot fail")
    }

    /// Earliest time the host must call `tick`.
    pub fn deadline(&self) -> Option<u64> {
        [
            self.session.core().next_timer(),
            self.reader.next_timer(),
            self.recovery.at,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The last committed `ordered::State`, as opaque JSON bytes.
    pub fn checkpoint(&self) -> Vec<u8> {
        self.session
            .snapshot()
            .map(|b| b.to_vec())
            .unwrap_or_default()
    }

    pub fn status(&self) -> serde_json::Value {
        let engine = |e: &Engine<SignedPublic>, s: &WindowStats| {
            let t = e.transfer_state(PeerId(self.remote));
            json!({
                "window": t.map(|t| t.window),
                "in_flight": t.map(|t| t.in_flight),
                "queued": t.map(|t| t.queued),
                "window_min": s.min,
                "window_peak": s.peak,
                "window_decreases": s.decreases,
                "in_flight_peak": s.in_flight_peak,
            })
        };
        json!({
            "ship": path::ship(self.local).unwrap_or_default(),
            "remote": path::ship(self.remote).unwrap_or_default(),
            "generation": self.generation,
            "revision": self.session.state().revision,
            "outbox": self.outbox.len(),
            "deferred": self.deferred.len(),
            "offered": self.offered.len(),
            "pending": self.pending.is_some(),
            "recover_at": self.recovery.at,
            "recover_backoff": self.recovery.backoff,
            "stalls": self.stalls,
            "discarded_sends": self.discarded,
            "session": engine(self.session.core(), &self.stats[0]),
            "reader": engine(&self.reader, &self.stats[1]),
        })
    }

    // ---- internals --------------------------------------------------------

    fn run(
        &mut self,
        now: u64,
        work: impl FnOnce(&mut Self, &mut Vec<Out>) -> Result<(), Error>,
    ) -> Result<Vec<Effect>, Error> {
        // API rule 2: time never runs backwards; a regression is clamped.
        self.last_now = self.last_now.max(now);
        let mut out = std::mem::take(&mut self.buffered);
        if let Err(e) = work(self, &mut out) {
            // Keep anything already produced for the next call.
            self.buffered = out;
            return Err(e);
        }
        self.pump(&mut out);
        self.sample();
        Ok(self.finish(out))
    }

    fn finish(&mut self, out: Vec<Out>) -> Vec<Effect> {
        let mut effects = Vec::with_capacity(out.len());
        for o in out {
            if let Some(packet) = &o.fence {
                if packet.submit(|_, _, _| ()).is_err() {
                    self.discarded += 1;
                    continue;
                }
            }
            effects.push(o.effect);
        }
        effects
    }

    fn advance(&mut self, out: &mut Vec<Out>) {
        let now = self.last_now;
        match self.session.advance(now) {
            Ok(a) => self.session_actions(a, out),
            Err(e) => out.push(Out::log(format!("session timer: {e:?}"))),
        }
        match self.reader.step(core::Event::AdvanceTo(now)) {
            Ok(a) => self.reader_actions(a, out),
            Err(e) => out.push(Out::log(format!("reader timer: {e:?}"))),
        }
        if self.recovery.due(now) {
            self.recover(out);
        }
        self.sample();
    }

    fn recover(&mut self, out: &mut Vec<Out>) {
        match self.session.recover() {
            Ok(a) => self.session_actions(a, out),
            Err(e) => out.push(Out::log(format!("recover: {e:?}"))),
        }
    }

    fn command(&mut self, event: flow::Event, out: &mut Vec<Out>) {
        match self.session.command(event) {
            Ok(a) => self.session_actions(a, out),
            Err(e) => out.push(Out::log(format!("flow command: {e:?}"))),
        }
    }

    fn demux(&mut self, bytes: &[u8], out: &mut Vec<Out>) {
        let buffer = Buffer::from(bytes.to_vec());
        match identity_control::decode(&buffer) {
            Ok(Control::Keys {
                sender, receiver, ..
            }) if sender == self.remote && receiver == self.local => {
                // doc/22: answer %keys with our Open, addressed to life 1.
                let open = admission::Open {
                    pass: self.pass.clone(),
                    sender: self.local,
                    sender_life: 1,
                    receiver: self.remote,
                    receiver_life: 1,
                };
                match identity_control::encode(&open, &KeyPair::from_seed(&self.seed)) {
                    Ok(reply) => {
                        let packet = self.session.core().send_gate().packet(
                            PeerId(self.remote),
                            Attachment(self.generation),
                            reply,
                        );
                        self.submit(packet, out);
                    }
                    Err(e) => out.push(Out::log(format!("keys reply: {e:?}"))),
                }
                return;
            }
            Ok(Control::Keys { .. }) => {
                out.push(Out::log("identity control: %keys not for us".into()));
                return;
            }
            Ok(Control::Open { .. }) => {
                out.push(Out::log("identity control: open dropped".into()));
                return;
            }
            Err(_) => {}
        }
        let is_public_page =
            match wire::decode(bytes, wire::Checksum::VereBytes, wire::Limits::DATAGRAM) {
                Err(e) => {
                    out.push(Out::log(format!("malformed packet: {e:?}")));
                    return;
                }
                Ok(packet) => matches!(
                    packet.body,
                    wire::Body::Page { name, .. } if name.path.starts_with(b"publ/")
                ),
            };
        let attachment = Attachment(self.generation);
        if is_public_page {
            match self.reader.step(core::Event::Receive {
                claimed_peer: PeerId(self.remote),
                attachment,
                bytes,
            }) {
                Ok(a) => self.reader_actions(a, out),
                Err(e) => out.push(Out::log(format!("reader receive: {e:?}"))),
            }
        } else {
            match self.session.receive(attachment, bytes) {
                Ok(a) => self.session_actions(a, out),
                Err(e) => out.push(Out::log(format!("session receive: {e:?}"))),
            }
        }
    }

    fn submit(&mut self, packet: FencedPacket, out: &mut Vec<Out>) {
        match packet.submit(|_, attachment, buf| (attachment.0, buf.to_vec())) {
            Ok((attachment, bytes)) => out.push(Out {
                effect: Effect::Send { bytes, attachment },
                fence: Some(packet),
            }),
            Err(e) => out.push(Out::log(format!("stale packet: {e:?}"))),
        }
    }

    fn reader_actions(&mut self, actions: Vec<core::Action>, out: &mut Vec<Out>) {
        for a in actions {
            match a {
                core::Action::Send {
                    peer,
                    attachment,
                    bytes,
                } => {
                    let packet = self
                        .reader
                        .send_gate()
                        .packet(peer, attachment, bytes.into());
                    self.submit(packet, out);
                }
                core::Action::ReadFinished { id, result } => out.push(Out::effect(match result {
                    Ok(bytes) => Effect::Read {
                        id,
                        ok: true,
                        bytes: Some(bytes),
                        text: None,
                    },
                    Err(reason) => Effect::Read {
                        id,
                        ok: false,
                        bytes: None,
                        text: Some(format!("{reason:?}")),
                    },
                })),
                core::Action::Dropped(reason) => {
                    out.push(Out::log(format!("reader drop: {reason:?}")))
                }
                core::Action::SetTimer(_) => {}
            }
        }
    }

    fn session_actions(&mut self, actions: Vec<session::Action>, out: &mut Vec<Out>) {
        for a in actions {
            match a {
                session::Action::Send(packet) => self.submit(packet, out),
                session::Action::Core(core::host::Record::Dropped(reason)) => {
                    out.push(Out::log(format!("drop: {reason:?}")))
                }
                session::Action::Core(_) => {}
                session::Action::Stalled { reason, .. } => {
                    self.stalls += 1;
                    self.recovery.stalled(self.last_now);
                    out.push(Out::effect(Effect::Stalled {
                        text: format!("{reason:?}"),
                    }));
                }
                session::Action::Flow(flow::Action::Commit(p)) => {
                    let effect = self.commit_effect(&p);
                    out.push(Out::effect(effect));
                }
                session::Action::Flow(flow::Action::Deliver { id, kind, bytes }) => {
                    let key = render_id(&id);
                    let bytes = bytes.to_vec();
                    self.offered.insert(
                        key.clone(),
                        Offer {
                            id,
                            kind,
                            bytes: bytes.clone(),
                            decided: false,
                        },
                    );
                    out.push(Out::effect(Effect::Deliver {
                        id: key,
                        kind: kind_name(kind).into(),
                        bytes,
                    }));
                }
                session::Action::Flow(flow::Action::Settled { id, outcome }) => {
                    out.push(Out::effect(settled(render_id(&id), &outcome)))
                }
                session::Action::Flow(flow::Action::Unconfirmed(id)) => {
                    out.push(Out::effect(Effect::Settled {
                        id: Some(render_id(&id)),
                        ok: false,
                        text: Some("unconfirmed: flow closed before an outcome".into()),
                        tag: None,
                    }))
                }
                session::Action::Flow(other) => out.push(Out::log(format!(
                    "flow action: {}",
                    flow_action_name(&other)
                ))),
            }
        }
        self.sample();
    }

    fn commit_effect(&mut self, p: &flow::Proposal) -> Effect {
        let mut payload = None;
        let mut resets = false;
        let record = match &p.change {
            Change::Open(_) => json!({"type":"open"}),
            Change::Enqueue(id) => {
                payload = p
                    .state
                    .flow(id.flow)
                    .and_then(|f| f.outbox.as_ref())
                    .map(|m| m.bytes.to_vec());
                json!({
                    "type": "enqueued",
                    "id": render_id(id),
                    "tag": self.enqueuing.take().unwrap_or_default(),
                })
            }
            Change::Accept(id, outcome) => {
                resets = true;
                match (self.offered.remove(&render_id(id)), outcome) {
                    (Some(offer), Outcome::Accepted) => {
                        payload = Some(offer.bytes);
                        json!({
                            "type": "accepted",
                            "id": render_id(id),
                            "kind": kind_name(offer.kind),
                        })
                    }
                    (Some(_), Outcome::Rejected(_)) => {
                        json!({"type":"rejected","id":render_id(id)})
                    }
                    // A cork is accepted by FLOW itself, never offered.
                    (None, _) => json!({"type":"close"}),
                }
            }
            Change::Settlement(id, outcome) => {
                resets = true;
                let cork = self
                    .session
                    .state()
                    .flow(id.flow)
                    .and_then(|f| f.outbox.as_ref())
                    .is_some_and(|m| m.kind == Kind::Cork);
                if cork {
                    json!({"type":"close"})
                } else {
                    json!({
                        "type": "settlement",
                        "id": render_id(id),
                        "ok": matches!(outcome, Outcome::Accepted),
                    })
                }
            }
            Change::Close(_) | Change::Closed { .. } => json!({"type":"close"}),
            Change::RejectionKnown(_) => json!({"type":"other"}),
        };
        self.pending = Some((p.token, resets));
        Effect::Commit {
            checkpoint: serde_json::to_vec(&p.state).unwrap_or_default(),
            payload,
            token: format!("{}:{}", p.token.incarnation, p.token.revision),
            revision: p.token.revision,
            base_revision: p.base_revision,
            record: record.to_string(),
        }
    }

    /// §5.1 Plea pump, run at the end of every call.
    fn pump(&mut self, out: &mut Vec<Out>) {
        loop {
            if self.pending.is_none() {
                if let Some(event) = self.deferred.pop_front() {
                    self.command(event, out);
                    continue;
                }
            }
            if self.pending.is_some() || !self.deferred.is_empty() || self.outbox.is_empty() {
                return;
            }
            let state = self.session.state();
            let closing = state
                .flow(self.flow)
                .is_some_and(|f| f.closing != flow::Closing::Open);
            if state.is_closed(self.flow) || closing {
                for (tag, _) in self.outbox.drain(..) {
                    out.push(Out::effect(Effect::Settled {
                        id: None,
                        ok: false,
                        text: Some("flow closed".into()),
                        tag: Some(tag),
                    }));
                }
                return;
            }
            match state.flow(self.flow) {
                None => {
                    self.command(flow::Event::Admit(self.flow), out);
                    return;
                }
                Some(f) if f.outbox.is_some() => return,
                Some(_) => {
                    let (tag, bytes) = self.outbox.front().cloned().expect("nonempty");
                    self.enqueuing = Some(tag);
                    match self.session.command(flow::Event::Enqueue {
                        flow: self.flow,
                        kind: Kind::Plea,
                        bytes,
                    }) {
                        Ok(a) => {
                            self.outbox.pop_front();
                            self.session_actions(a, out);
                        }
                        Err(e) => {
                            self.enqueuing = None;
                            out.push(Out::log(format!("bug: enqueue refused: {e:?}")));
                            return;
                        }
                    }
                }
            }
        }
    }

    fn sample(&mut self) {
        let remote = PeerId(self.remote);
        if let Some(t) = self.session.core().transfer_state(remote) {
            self.stats[0].sample(t);
        }
        if let Some(t) = self.reader.transfer_state(remote) {
            self.stats[1].sample(t);
        }
    }
}

impl Out {
    fn effect(effect: Effect) -> Self {
        Self {
            effect,
            fence: None,
        }
    }
    fn log(text: String) -> Self {
        Self::effect(Effect::Log { text })
    }
}

fn settled(id: String, outcome: &Outcome) -> Effect {
    let id = Some(id);
    let tag = None;
    match outcome {
        Outcome::Accepted => Effect::Settled {
            id,
            ok: true,
            text: None,
            tag,
        },
        Outcome::Rejected(explanation) => Effect::Settled {
            id,
            ok: false,
            text: Some(format!("rejected; explanation {} bytes", explanation.len())),
            tag,
        },
    }
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Plea => "plea",
        Kind::Boon => "boon",
        Kind::Cork => "cork",
    }
}

fn flow_action_name(a: &flow::Action) -> &'static str {
    match a {
        flow::Action::Commit(_) => "commit",
        flow::Action::Deliver { .. } => "deliver",
        flow::Action::Transmit { .. } => "transmit",
        flow::Action::Receipt { .. } => "receipt",
        flow::Action::FetchExplanation(_) => "fetch-explanation",
        flow::Action::FetchGone(_) => "fetch-gone",
        flow::Action::Gone(_) => "gone",
        flow::Action::Unconfirmed(_) => "unconfirmed",
        flow::Action::Settled { .. } => "settled",
    }
}

/// Parse `incarnation:revision`.
pub fn parse_token(token: &str) -> Result<Token, Error> {
    let bad = || Error::Misuse("unknown commit token".into());
    let (i, r) = token.split_once(':').ok_or_else(bad)?;
    Ok(Token {
        incarnation: i.parse().map_err(|_| bad())?,
        revision: r.parse().map_err(|_| bad())?,
    })
}

#[cfg(test)]
mod tests {
    //! Paths a host cannot reach through the public API alone: a remote that
    //! answers with a boon or corks the flow (the `Peer` only sends pleas),
    //! and a full deferred-decision queue.
    use super::*;
    use crate::script::{Sim, SEED_A, SEED_B};

    const A: usize = 0;
    const B: usize = 1;

    /// Run one FLOW command on `peer` the way its own methods do.
    fn command(peer: &mut Peer, now: u64, event: flow::Event) -> Vec<Effect> {
        peer.run(now, |p, out| {
            p.command(event, out);
            Ok(())
        })
        .unwrap()
    }

    fn logs(sim: &Sim, i: usize) -> String {
        sim.hosts[i].logs.join("\n")
    }

    /// A's plea on 4/f, settled; B now holds 4/b, where it may send boons.
    fn after_one_plea() -> Sim {
        let mut sim = Sim::pair(SEED_A, SEED_B, Options::default());
        sim.send_plea(A, b"ping", "p");
        assert!(sim.run(30_000, |s| s.hosts[A].settled.len() == 1));
        sim
    }

    fn boon(sim: &mut Sim, bytes: &[u8]) {
        let now = sim.now;
        let effects = command(
            sim.hosts[B].peer(),
            now,
            flow::Event::Enqueue {
                flow: Flow {
                    bone: 4,
                    backward: true,
                },
                kind: Kind::Boon,
                bytes: Buffer::from(bytes.to_vec()),
            },
        );
        sim.handle(B, effects);
    }

    /// FLOW refuses a rejected boon and keeps its single delivery slot, so a
    /// host that rejected a boon used to wedge every later inbound message,
    /// on every flow, until reload (and again after it).
    #[test]
    fn a_boon_cannot_be_rejected_and_never_blocks_later_deliveries() {
        let mut sim = after_one_plea();
        sim.hosts[A].accept = false; // this host rejects everything
        boon(&mut sim, b"pong");
        assert!(
            sim.run(30_000, |s| s.hosts[B].settled.len() == 1),
            "the boon never settled; A logs:\n{}",
            logs(&sim, A)
        );
        assert_eq!(sim.hosts[B].settled_ok(), [true]);
        let (id, kind, bytes) = &sim.hosts[A].offers[0];
        assert_eq!(
            (id.as_str(), kind.as_str(), &bytes[..]),
            ("4/f/1", "boon", &b"pong"[..]),
            "deliver names the kind"
        );
        let (rec, payload) = sim.hosts[A].records_of("accepted")[0];
        assert_eq!(rec["kind"], "boon");
        assert_eq!(payload.as_deref(), Some(&b"pong"[..]));
        assert!(logs(&sim, A).contains("cannot be rejected"));

        // A later plea from B is still offered to A, and A's reject holds.
        sim.send_plea(B, b"after", "b");
        assert!(
            sim.run(60_000, |s| s.hosts[B].settled.len() == 2),
            "B's plea was never decided; A logs:\n{}",
            logs(&sim, A)
        );
        assert_eq!(sim.hosts[B].settled_ok(), [true, false]);
        assert_eq!(sim.hosts[A].offers[1].1, "plea");
        assert_eq!(sim.hosts[A].records_of("rejected").len(), 1);
        for l in &sim.hosts[A].logs {
            assert!(!l.contains("Decision") && !l.contains("Busy"), "{l}");
        }
    }

    /// When the remote corks the flow, a plea on it throws, and pleas still
    /// in the outbox settle `ok: false` with their tags (§5.1 Plea pump).
    #[test]
    fn a_corked_flow_refuses_pleas_and_drains_the_outbox() {
        let mut sim = after_one_plea();
        // B corks its end of the flow; A holds the commit that accepts it.
        sim.hosts[A].hold = Some("close".into());
        let now = sim.now;
        let effects = command(
            sim.hosts[B].peer(),
            now,
            flow::Event::Close(Flow {
                bone: 4,
                backward: true,
            }),
        );
        sim.handle(B, effects);
        assert!(
            sim.run(30_000, |s| !s.hosts[A].held.is_empty()),
            "A never saw the cork; logs:\n{}",
            logs(&sim, A)
        );
        // Two pleas queue up behind the pending close proposal.
        sim.send_plea(A, b"one", "q1");
        sim.send_plea(A, b"two", "q2");
        assert_eq!(sim.hosts[A].peer().status()["outbox"], 2);
        sim.release_held(A);
        sim.settle(sim.now + 10_000);
        let dropped: Vec<_> = sim.hosts[A]
            .settled
            .iter()
            .filter_map(|e| match e {
                Effect::Settled {
                    id: None,
                    ok: false,
                    tag: Some(t),
                    ..
                } => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(dropped, ["q1", "q2"], "{:?}", sim.hosts[A].settled);
        assert_eq!(sim.hosts[A].peer().status()["outbox"], 0);
        assert!(
            sim.hosts[A].records_of("enqueued").len() == 1,
            "only ping was sent"
        );
        let now = sim.now;
        let err = sim.hosts[A]
            .peer()
            .send_plea(b"late", "late", now)
            .unwrap_err();
        assert!(err.to_string().contains("flow is closed"), "{err}");
    }

    #[test]
    fn decide_refuses_when_the_deferred_queue_is_full() {
        let mut sim = Sim::pair(SEED_A, SEED_B, Options::default());
        let now = sim.now;
        let p = sim.hosts[A].peer();
        let id = flow::Id {
            flow: Flow {
                bone: 4,
                backward: true,
            },
            sequence: 1,
            epoch: p.session.state().epoch.clone(),
        };
        p.offered.insert(
            "4/b/1".into(),
            Offer {
                id: id.clone(),
                kind: Kind::Plea,
                bytes: Vec::new(),
                decided: false,
            },
        );
        for _ in 0..QUEUE_CAP {
            p.deferred.push_back(flow::Event::Decide {
                id: id.clone(),
                outcome: Outcome::Accepted,
            });
        }
        let err = p.decide("4/b/1", true, now).unwrap_err();
        assert!(
            err.to_string().contains("deferred decision queue is full"),
            "{err}"
        );
        assert!(
            !p.offered["4/b/1"].decided,
            "a refused decide leaves the offer open"
        );
        p.deferred.pop_back();
        assert!(p.decide("4/b/1", true, now).is_ok());
        assert!(p.offered["4/b/1"].decided);
    }

    #[test]
    fn recovery_backoff_doubles_to_the_cap_and_keeps_the_earliest_time() {
        let mut r = Recovery::default();
        assert!(!r.due(u64::MAX), "nothing scheduled");
        let mut now = 0;
        let mut waits = Vec::new();
        for _ in 0..8 {
            r.stalled(now);
            let at = r.at.unwrap();
            waits.push(at - now);
            assert!(!r.due(at - 1));
            assert!(r.due(at));
            assert!(!r.due(at), "fires once per stall");
            now = at + 6_000;
        }
        assert_eq!(
            waits,
            [1000, 2000, 4000, 8000, 16_000, 30_000, 30_000, 30_000]
        );
        // A later stall never pushes a pending recovery back.
        let mut r = Recovery::default();
        r.stalled(100);
        r.stalled(900);
        assert_eq!(r.at, Some(1100));
        // An earlier one pulls it forward (a clamped clock can repeat `now`).
        let mut r = Recovery {
            at: Some(5_000),
            backoff: 1000,
        };
        r.stalled(10);
        assert_eq!(r.at, Some(1010));
        // reset() restores the minimum without touching a pending time.
        let mut r = Recovery {
            at: Some(7),
            backoff: BACKOFF_MAX,
        };
        r.reset();
        assert_eq!(
            r,
            Recovery {
                at: Some(7),
                backoff: BACKOFF_MIN
            }
        );
    }
}
