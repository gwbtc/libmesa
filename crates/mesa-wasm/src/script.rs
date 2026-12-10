//! A deterministic two-peer simulator with an in-memory wire, plus the fixed
//! exchange used as the native/wasm determinism check (doc/26 §9 test 14).
//!
//! `Host` follows the JavaScript host contract (§5.2 API rules): sends first,
//! then the rest in order; each commit is CAS-persisted before `confirm`.
use crate::{config::PeerConfig, effect::Effect, identity, peer::Options, Peer};
use mesa_crypto::sha256;
use std::collections::VecDeque;

/// Simulated host for one peer.
pub struct Host {
    pub peer: Option<Peer>,
    pub config: PeerConfig,
    pub ring: Vec<u8>,
    pub options: Options,
    /// Durable checkpoint and revision (the "store").
    pub durable: Option<(Vec<u8>, u64)>,
    /// Durable commit records with their payloads.
    pub records: Vec<(serde_json::Value, Option<Vec<u8>>)>,
    pub settled: Vec<Effect>,
    /// Every `deliver` effect: `(id, kind, bytes)`.
    pub offers: Vec<(String, String, Vec<u8>)>,
    pub reads: Vec<Effect>,
    pub stalled: Vec<String>,
    pub logs: Vec<String>,
    /// Attachment of every send this host emitted.
    pub attachments: Vec<u64>,
    pub accept: bool,
    /// Commits whose record type matches (`"*"` for all) are neither
    /// persisted nor confirmed; they wait in `held`.
    pub hold: Option<String>,
    pub held: Vec<Effect>,
    /// Times a `decide` left the decision deferred behind a pending proposal.
    pub deferred_seen: usize,
}

impl Host {
    pub fn new(config: PeerConfig, ring: Vec<u8>, options: Options) -> Self {
        Self {
            peer: None,
            config,
            ring,
            options,
            durable: None,
            records: Vec::new(),
            settled: Vec::new(),
            offers: Vec::new(),
            reads: Vec::new(),
            stalled: Vec::new(),
            logs: Vec::new(),
            attachments: Vec::new(),
            accept: true,
            hold: None,
            held: Vec::new(),
            deferred_seen: 0,
        }
    }
    pub fn peer(&mut self) -> &mut Peer {
        self.peer.as_mut().expect("peer is running")
    }
    /// Durable records of one type.
    pub fn records_of(&self, kind: &str) -> Vec<&(serde_json::Value, Option<Vec<u8>>)> {
        self.records
            .iter()
            .filter(|(r, _)| r["type"] == kind)
            .collect()
    }
    /// Payloads of durable `accepted` records: what the application received.
    pub fn accepted(&self) -> Vec<Vec<u8>> {
        self.records_of("accepted")
            .into_iter()
            .map(|(_, p)| p.clone().unwrap_or_default())
            .collect()
    }
    pub fn settled_ok(&self) -> Vec<bool> {
        self.settled
            .iter()
            .map(|e| matches!(e, Effect::Settled { ok: true, .. }))
            .collect()
    }
}

type DropFn = Box<dyn FnMut(usize, u64, &[u8]) -> bool>;

pub struct Sim {
    pub hosts: [Host; 2],
    pub now: u64,
    pub wire: VecDeque<(usize, Vec<u8>)>,
    /// Every pact a peer emitted, in order, before loss.
    pub sent: Vec<(usize, Vec<u8>)>,
    /// `(from, index, bytes) -> drop?`, applied to every emitted pact.
    pub drop: DropFn,
    pub count: u64,
}

/// Seeds for the two fixed test identities.
pub const SEED_A: [u8; 32] = [0x11; 32];
pub const SEED_B: [u8; 32] = [0x22; 32];

impl Sim {
    /// Two peers named by `seed_a` and `seed_b`, each configured for the
    /// other. Both start fresh at time 0 with incarnations 1 and 2.
    pub fn pair(seed_a: [u8; 32], seed_b: [u8; 32], options_b: Options) -> Self {
        Self::pair_with(seed_a, seed_b, options_b, |_| {})
    }

    pub fn pair_with(
        seed_a: [u8; 32],
        seed_b: [u8; 32],
        options_b: Options,
        tune: impl Fn(&mut PeerConfig),
    ) -> Self {
        let a = identity::generate(&seed_a, "mesa-test").expect("identity A");
        let b = identity::generate(&seed_b, "mesa-test").expect("identity B");
        let config = |other: &identity::Identity| {
            let mut c = PeerConfig::new(
                "mesa-test",
                &mesa_urbit::path::ship(other.ship).expect("comet name"),
                &other.live,
                "mesa-test",
            );
            tune(&mut c);
            c
        };
        let mut sim = Sim {
            hosts: [
                Host::new(config(&b), a.ring.clone(), Options::default()),
                Host::new(config(&a), b.ring.clone(), options_b),
            ],
            now: 0,
            wire: VecDeque::new(),
            sent: Vec::new(),
            drop: Box::new(|_, _, _| false),
            count: 0,
        };
        sim.start(0, 1);
        sim.start(1, 2);
        sim
    }

    /// Construct (or restore from the durable checkpoint) and tick once.
    pub fn start(&mut self, i: usize, incarnation: u128) {
        let h = &mut self.hosts[i];
        let checkpoint = h.durable.as_ref().map(|(c, _)| c.clone());
        let peer = Peer::with_options(
            &h.config,
            &h.ring,
            checkpoint.as_deref(),
            incarnation,
            self.now,
            h.options.clone(),
        )
        .expect("peer constructs");
        h.peer = Some(peer);
        h.held.clear();
        let now = self.now;
        let effects = self.hosts[i].peer().tick(now);
        self.handle(i, effects);
    }

    /// Drop the instance as if the page died. Durable state stays.
    pub fn crash(&mut self, i: usize) {
        self.hosts[i].peer = None;
        self.hosts[i].held.clear();
    }

    /// Persist held commits (CAS) without confirming them.
    pub fn persist_held(&mut self, i: usize) {
        let h = &mut self.hosts[i];
        for e in h.held.clone() {
            persist(h, &e);
        }
    }

    /// Stop holding; persist and confirm every held commit in order.
    pub fn release_held(&mut self, i: usize) {
        self.hosts[i].hold = None;
        for e in std::mem::take(&mut self.hosts[i].held) {
            self.handle(i, vec![e]);
        }
    }

    pub fn handle(&mut self, i: usize, effects: Vec<Effect>) {
        // Pass 1: every send, in order.
        for e in &effects {
            if let Effect::Send { bytes, attachment } = e {
                self.hosts[i].attachments.push(*attachment);
                self.sent.push((i, bytes.clone()));
                let n = self.count;
                self.count += 1;
                if !(self.drop)(i, n, bytes) {
                    self.wire.push_back((i, bytes.clone()));
                }
            }
        }
        // Pass 2: everything else, in order.
        let now = self.now;
        for e in effects {
            match e {
                Effect::Send { .. } => {}
                Effect::Commit {
                    ref token,
                    ref record,
                    ..
                } => {
                    let h = &mut self.hosts[i];
                    let kind = serde_json::from_str::<serde_json::Value>(record)
                        .ok()
                        .and_then(|r| r["type"].as_str().map(String::from))
                        .unwrap_or_default();
                    if h.hold.as_deref().is_some_and(|t| t == "*" || t == kind) {
                        h.held.push(e.clone());
                        continue;
                    }
                    persist(h, &e);
                    let token = token.clone();
                    let more = h.peer().confirm(&token, now).expect("confirm");
                    self.handle(i, more);
                }
                Effect::Deliver { id, kind, bytes } => {
                    let h = &mut self.hosts[i];
                    h.offers.push((id.clone(), kind, bytes));
                    let accept = h.accept;
                    let more = h.peer().decide(&id, accept, now).expect("decide");
                    if h.peer().status()["deferred"].as_u64() > Some(0) {
                        h.deferred_seen += 1;
                    }
                    self.handle(i, more);
                }
                Effect::Settled { .. } => self.hosts[i].settled.push(e),
                Effect::Read { .. } => self.hosts[i].reads.push(e),
                Effect::Stalled { text } => self.hosts[i].stalled.push(text),
                Effect::Log { text } => self.hosts[i].logs.push(text),
            }
        }
    }

    pub fn send_plea(&mut self, i: usize, bytes: &[u8], tag: &str) {
        let now = self.now;
        let effects = self.hosts[i]
            .peer()
            .send_plea(bytes, tag, now)
            .expect("sendPlea");
        self.handle(i, effects);
    }

    pub fn read_public(&mut self, i: usize, id: u64, path: &str) {
        let now = self.now;
        let effects = self.hosts[i]
            .peer()
            .read_public(id, path, now)
            .expect("readPublic");
        self.handle(i, effects);
    }

    pub fn tick(&mut self, i: usize) {
        let now = self.now;
        if let Some(p) = self.hosts[i].peer.as_mut() {
            let effects = p.tick(now);
            self.handle(i, effects);
        }
    }

    pub fn reconnected(&mut self, i: usize) {
        let now = self.now;
        let effects = self.hosts[i].peer().reconnected(now);
        self.handle(i, effects);
    }

    /// Deliver one in-flight pact, if any.
    pub fn deliver_one(&mut self) -> bool {
        let Some((from, bytes)) = self.wire.pop_front() else {
            return false;
        };
        let to = 1 - from;
        let now = self.now;
        if let Some(p) = self.hosts[to].peer.as_mut() {
            let effects = p.receive(&bytes, now);
            self.handle(to, effects);
        }
        true
    }

    /// Run until `done` holds, or until no packet is in flight and no timer
    /// is due before `limit`. Returns `done(self)`.
    pub fn run(&mut self, limit: u64, done: impl Fn(&Sim) -> bool) -> bool {
        for _ in 0..2_000_000 {
            if done(self) {
                return true;
            }
            if self.deliver_one() {
                continue;
            }
            let next = self
                .hosts
                .iter()
                .filter_map(|h| h.peer.as_ref().and_then(|p| p.deadline()))
                .min();
            match next {
                Some(t) if t <= limit => {
                    self.now = self.now.max(t);
                    self.tick(0);
                    self.tick(1);
                }
                _ => return done(self),
            }
        }
        panic!("simulation did not settle");
    }

    /// Run until nothing is in flight and no timer is due before `limit`.
    pub fn settle(&mut self, limit: u64) {
        self.run(limit, |_| false);
    }
}

fn persist(h: &mut Host, e: &Effect) {
    let Effect::Commit {
        checkpoint,
        payload,
        revision,
        base_revision,
        record,
        ..
    } = e
    else {
        return;
    };
    let stored = h.durable.as_ref().map_or(0, |(_, r)| *r);
    assert_eq!(stored, *base_revision, "commit CAS");
    h.durable = Some((checkpoint.clone(), *revision));
    h.records.push((
        serde_json::from_str(record).expect("record JSON"),
        payload.clone(),
    ));
}

/// The 4,115-byte public object B publishes in the script.
pub const SCRIPT_OBJECT: &str = "publ/1/g/x/1/mesa-bytes//1/script";

fn pattern(n: usize, salt: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(salt) | 1)
        .collect()
}

/// The fixed exchange: A→B pleas of 24 and 16,000 bytes, B→A 4,100 bytes,
/// and A's public read of a 4,115-byte object from B. Returns one line per
/// emitted pact (`index from length sha256`) and a final `digest` line.
pub fn run() -> Vec<String> {
    let mut sim = Sim::pair(
        SEED_A,
        SEED_B,
        Options {
            publications: vec![(SCRIPT_OBJECT.as_bytes().to_vec(), pattern(4115, 7))],
        },
    );
    sim.send_plea(0, &pattern(24, 1), "a1");
    sim.send_plea(0, &pattern(16_000, 2), "a2");
    sim.send_plea(1, &pattern(4_100, 3), "b1");
    sim.read_public(0, 1, SCRIPT_OBJECT);
    sim.run(60_000, |s| {
        s.hosts[0].settled.len() == 2
            && s.hosts[1].settled.len() == 1
            && s.hosts[0].reads.len() == 1
    });
    let mut lines = Vec::new();
    let mut all = Vec::new();
    for (n, (from, bytes)) in sim.sent.iter().enumerate() {
        let digest = sha256(bytes);
        all.extend_from_slice(&digest);
        lines.push(format!(
            "{n} {} {} {}",
            if *from == 0 { "A" } else { "B" },
            bytes.len(),
            crate::hex(&digest)
        ));
    }
    let ok = sim.hosts[0].settled_ok() == [true, true]
        && sim.hosts[1].settled_ok() == [true]
        && sim.hosts[1].accepted() == [pattern(24, 1), pattern(16_000, 2)]
        && sim.hosts[0].accepted() == [pattern(4_100, 3)]
        && matches!(&sim.hosts[0].reads[..], [Effect::Read { ok: true, bytes: Some(b), .. }] if *b == pattern(4115, 7));
    lines.push(format!("exchange {}", if ok { "ok" } else { "FAILED" }));
    lines.push(format!("digest {}", crate::hex(&sha256(&all))));
    lines
}
