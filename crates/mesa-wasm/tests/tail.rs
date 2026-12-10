//! Guests whose `dat` has a domain tail and whose pass carries evidence
//! (`xtr`): a domain other than the remote's, a 704-byte pass, the largest
//! pass whose first-contact proof is one fragment, and a restart with the
//! same ring re-wrapped around new evidence.
//!
//! The shape used here is the one comet.cheap mints:
//! `dat = mat(%cheap) | mat(1) | mat(provider) | mat(subject)`, `xtr` ending
//! in a `0x01` byte so the atom is minimal whatever precedes it. The live
//! counterpart is `tools/browser-e2e/urbit-live.mjs tail` and `rewrap`.
use mesa_noun::{atom::Atom, mat};
use mesa_urbit::{admission, identity_control, path};
use mesa_wasm::{
    identity::{build_pass, build_ring, from_ring},
    script::{Host, Sim},
    Effect, Options, Peer, PeerConfig,
};
use std::collections::VecDeque;

const A: usize = 0;
const B: usize = 1;
const SEED_A: [u8; 32] = [0x41; 32];
const SEED_B: [u8; 32] = [0x42; 32];

/// The atom bytes of the `mat` of each item, laid end to end from bit 0.
fn mats(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut len = 0usize;
    for item in items {
        let field = mat::mat(&Atom::from_le_bytes(item.to_vec()), 4096).unwrap();
        for i in 0..field.bit_len {
            if len.is_multiple_of(8) {
                out.push(0);
            }
            if field.bytes[i / 8] & (1 << (i % 8)) != 0 {
                *out.last_mut().unwrap() |= 1 << (len % 8);
            }
            len += 1;
        }
    }
    Atom::from_le_bytes(out).as_le_bytes().to_vec()
}

fn cheap_dat(provider: &str, subject: &str) -> Vec<u8> {
    mats(&[b"cheap", &[1], provider.as_bytes(), subject.as_bytes()])
}

/// `n` evidence bytes: a pattern, then the `0x01` that keeps the atom minimal.
fn evidence(n: usize, salt: u8) -> Vec<u8> {
    let mut xtr: Vec<u8> = (0..n - 1)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(salt))
        .collect();
    xtr.push(1);
    xtr
}

fn public(seed: &[u8; 32]) -> [u8; 32] {
    *mesa_crypto::KeyPair::from_seed(seed)
        .public_key()
        .as_bytes()
}

/// A life-1 ring for `seed` over `dat` and `xtr`.
fn ring(seed: &[u8; 32], dat: &[u8], xtr: &[u8]) -> Vec<u8> {
    build_ring(seed, &public(seed), dat, xtr).unwrap()
}

/// The pass that goes with [`ring`].
fn pass(seed: &[u8; 32], dat: &[u8], xtr: &[u8]) -> Vec<u8> {
    build_pass(&public(seed), &public(seed), dat, xtr).unwrap()
}

/// The evidence length that makes the pass exactly `bytes` long.
fn evidence_for_pass(seed: &[u8; 32], dat: &[u8], bytes: usize) -> Vec<u8> {
    let one = pass(seed, dat, &evidence(1, 0)).len();
    let xtr = evidence(bytes - one + 1, 7);
    assert_eq!(pass(seed, dat, &xtr).len(), bytes);
    xtr
}

fn ship(id: u128) -> String {
    path::ship(id).unwrap()
}

/// A in domain `cheap` with ring `ring_a`; B a plain `mesa-test` identity.
fn cross_domain(ring_a: Vec<u8>) -> Sim {
    let a = from_ring(&ring_a, "cheap").unwrap();
    let b = mesa_wasm::identity::generate(&SEED_B, "mesa-test").unwrap();
    let mut sim = Sim {
        hosts: [
            Host::new(
                PeerConfig::new("cheap", &ship(b.ship), &b.live, "mesa-test"),
                a.ring.clone(),
                Options::default(),
            ),
            Host::new(
                PeerConfig::new("mesa-test", &ship(a.ship), &a.live, "cheap"),
                b.ring.clone(),
                Options::default(),
            ),
        ],
        now: 0,
        wire: VecDeque::new(),
        sent: Vec::new(),
        drop: Box::new(|_, _, _| false),
        count: 0,
    };
    sim.start(A, 1);
    sim.start(B, 2);
    sim
}

fn settled(sim: &Sim, i: usize, n: usize) -> bool {
    sim.hosts[i].settled.len() >= n
}

/// Read A's proof page from B and return the pass inside it.
fn proof_pass(sim: &mut Sim, id: u64) -> Vec<u8> {
    let b = sim.hosts[B].peer().ship();
    let proof = String::from_utf8(path::proof(b, 1).unwrap()).unwrap();
    let before = sim.hosts[B].reads.len();
    sim.read_public(B, id, &proof);
    let limit = sim.now + 30_000;
    assert!(sim.run(limit, |s| s.hosts[B].reads.len() > before));
    let Effect::Read {
        ok: true,
        bytes: Some(bytes),
        ..
    } = &sim.hosts[B].reads[before]
    else {
        panic!("proof read failed: {:?}", sim.hosts[B].reads[before]);
    };
    assert!(bytes.len() <= admission::MAX_PROOF);
    admission::decode(bytes).unwrap().pass.to_vec()
}

#[test]
fn from_ring_keeps_a_domain_tail_and_evidence() {
    let dat = cheap_dat("google", "108204268033311374519");
    let xtr = evidence(86, 3);
    let id = from_ring(&ring(&SEED_A, &dat, &xtr), "cheap").unwrap();
    assert_eq!(id.pass, pass(&SEED_A, &dat, &xtr));
    // 65 bytes of tag and keys, 313 bits of mat(dat), then 86 bytes of
    // evidence whose last byte holds one bit.
    assert_eq!(id.pass.len(), 190);
    assert_eq!(id.live, public(&SEED_A));
    assert!(id.ship > u64::MAX as u128);
    // The name commits to dat, tail included, and not to the evidence.
    let other_xtr = from_ring(&ring(&SEED_A, &dat, &evidence(400, 9)), "cheap").unwrap();
    assert_eq!(other_xtr.ship, id.ship);
    assert_ne!(other_xtr.pass, id.pass);
    let no_xtr = from_ring(&ring(&SEED_A, &dat, &[]), "cheap").unwrap();
    assert_eq!(no_xtr.ship, id.ship);
    let other_tail = cheap_dat("google", "108204268033311374518");
    let moved = from_ring(&ring(&SEED_A, &other_tail, &xtr), "cheap").unwrap();
    assert_ne!(moved.ship, id.ship);
    let bare = mesa_wasm::identity::generate(&SEED_A, "cheap").unwrap();
    assert_ne!(bare.ship, id.ship);
    // The domain is the first item of dat: another selector refuses the ring.
    assert!(from_ring(&ring(&SEED_A, &dat, &xtr), "mesa-test").is_err());
    // Evidence that is not a minimal atom has no ring.
    let mut padded = xtr.clone();
    padded.push(0);
    assert!(build_ring(&SEED_A, &public(&SEED_A), &dat, &padded).is_err());
}

#[test]
fn a_tailed_704_byte_pass_in_another_domain_exchanges_both_ways() {
    // The largest dat comet.cheap allows: a 16-byte provider, a 128-byte subject.
    let dat = cheap_dat("abcdefghijklmnop", &"7".repeat(128));
    let xtr = evidence_for_pass(&SEED_A, &dat, 704);
    let ring_a = ring(&SEED_A, &dat, &xtr);
    let mut sim = cross_domain(ring_a);
    let (small, large, back) = (vec![1u8; 24], vec![7u8; 16_000], vec![9u8; 4_100]);
    sim.send_plea(A, &small, "s");
    sim.send_plea(A, &large, "l");
    assert!(sim.run(30_000, |s| settled(s, A, 2)));
    assert_eq!(sim.hosts[A].settled_ok(), [true, true]);
    assert_eq!(sim.hosts[B].accepted(), [small, large]);
    sim.send_plea(B, &back, "b");
    assert!(sim.run(60_000, |s| settled(s, B, 1)));
    assert_eq!(sim.hosts[A].accepted(), [back]);
    // The proof page serves the whole 704-byte pass in one fragment.
    assert_eq!(proof_pass(&mut sim, 1), pass(&SEED_A, &dat, &xtr));
    // The %keys reply carries it too, and a verifier for A's domain takes it.
    let a = sim.hosts[A].peer().ship();
    let b = sim.hosts[B].peer().ship();
    let keys = identity_control::keys(b, a, 1).unwrap().to_vec();
    let sends: Vec<_> = sim.hosts[A]
        .peer()
        .receive(&keys, 0)
        .into_iter()
        .filter_map(|e| match e {
            Effect::Send { bytes, .. } => Some(bytes),
            _ => None,
        })
        .collect();
    assert_eq!(sends.len(), 1);
    assert!(sends[0].len() <= 1472, "{} B", sends[0].len());
    identity_control::screen(&sends[0].clone().into(), b, 1, 0, "cheap", true).unwrap();
    assert!(
        identity_control::screen(&sends[0].clone().into(), b, 1, 0, "mesa-test", true).is_err(),
        "the pass commits to %cheap"
    );
}

#[test]
fn the_proof_is_one_fragment_up_to_1024_bytes_and_no_further() {
    let dat = cheap_dat("google", "108204268033311374519");
    let b = mesa_wasm::identity::generate(&SEED_B, "mesa-test").unwrap();
    let config = PeerConfig::new("cheap", &ship(b.ship), &b.live, "mesa-test");
    let build = |bytes: usize| {
        let xtr = evidence_for_pass(&SEED_A, &dat, bytes);
        let ring_a = ring(&SEED_A, &dat, &xtr);
        let a = from_ring(&ring_a, "cheap").unwrap();
        let proof = admission::encode(&admission::Open {
            pass: a.pass.clone().into(),
            sender: a.ship,
            sender_life: 1,
            receiver: b.ship,
            receiver_life: 1,
        })
        .map(|p| p.len());
        (Peer::new(&config, &ring_a, None, 1, 0), proof)
    };
    // Walk up from 704 bytes: the first pass that has no peer is the first
    // whose proof would not fit in one 1,024-byte fragment.
    let mut largest = None;
    for bytes in 704..=1024 {
        match build(bytes) {
            (Ok(_), Ok(proof)) => {
                assert!(proof <= admission::MAX_PROOF);
                largest = Some((bytes, proof));
            }
            (Err(e), Err(_)) => {
                assert!(e.to_string().contains("proof"), "{e}");
                break;
            }
            other => panic!("peer and proof disagree at {bytes} B: {:?}", other.1),
        }
    }
    let (bytes, proof) = largest.expect("a 704-byte pass has a proof");
    // jam([%open-packet pass sender 1 receiver 1]) costs the pass's bits
    // plus 437 when both names are 128 bits wide, and up to ten bits fewer
    // when they are narrower. A pass ending in the 0x01 byte is seven bits
    // short of its byte length, which is what lets 970 bytes in; two narrow
    // names let 971 in.
    assert!(
        (969..=971).contains(&bytes) && proof == admission::MAX_PROOF,
        "largest one-fragment pass {bytes} B, proof {proof} B"
    );
    assert!(build(bytes + 1).0.is_err());
    // It is a working identity, not just a constructible one.
    let xtr = evidence_for_pass(&SEED_A, &dat, bytes);
    let mut sim = cross_domain(ring(&SEED_A, &dat, &xtr));
    sim.send_plea(A, b"at the ceiling", "c");
    assert!(sim.run(30_000, |s| settled(s, A, 1)));
    assert_eq!(sim.hosts[B].accepted(), [b"at the ceiling".to_vec()]);
    assert_eq!(proof_pass(&mut sim, 1).len(), bytes);
}

#[test]
fn restart_with_a_rewrapped_ring_keeps_the_flows() {
    let dat = cheap_dat("google", "108204268033311374519");
    let (first, second) = (evidence(86, 1), evidence(329 + 155, 2));
    let mut sim = cross_domain(ring(&SEED_A, &dat, &first));
    let a = sim.hosts[A].peer().ship();
    sim.send_plea(A, b"one", "t1");
    assert!(sim.run(30_000, |s| settled(s, A, 1)));
    sim.send_plea(B, b"to a, before", "u1");
    assert!(sim.run(60_000, |s| settled(s, B, 1)));
    assert_eq!(proof_pass(&mut sim, 1), pass(&SEED_A, &dat, &first));
    let revision = sim.hosts[A].durable.as_ref().unwrap().1;

    // The page goes away and comes back with the same seed and dat wrapped
    // around new evidence. B is not restarted and is told nothing.
    sim.crash(A);
    sim.hosts[A].ring = ring(&SEED_A, &dat, &second);
    sim.start(A, 3);
    assert_eq!(sim.hosts[A].peer().ship(), a, "same name");
    assert_eq!(
        sim.hosts[A].peer().status()["revision"],
        revision,
        "the checkpoint written under the old ring restores under the new one"
    );

    // Both flows continue where they were: the next plea each way is number 2.
    sim.send_plea(A, b"two", "t2");
    let limit = sim.now + 30_000;
    assert!(sim.run(limit, |s| settled(s, A, 2)));
    sim.send_plea(B, b"to a, after", "u2");
    let limit = sim.now + 60_000;
    assert!(sim.run(limit, |s| settled(s, B, 2)));
    assert_eq!(sim.hosts[A].settled_ok(), [true, true]);
    assert_eq!(sim.hosts[B].settled_ok(), [true, true]);
    assert_eq!(sim.hosts[B].accepted(), [b"one".to_vec(), b"two".to_vec()]);
    assert_eq!(
        sim.hosts[A].accepted(),
        [b"to a, before".to_vec(), b"to a, after".to_vec()]
    );
    let ids = |h: &Host, kind: &str| -> Vec<String> {
        h.records_of(kind)
            .iter()
            .map(|(r, _)| r["id"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(ids(&sim.hosts[A], "enqueued"), ["4/f/1", "4/f/2"]);
    assert_eq!(ids(&sim.hosts[B], "accepted"), ["4/b/1", "4/b/2"]);
    // From now on the proof page and the %keys reply carry the new pass.
    assert_eq!(proof_pass(&mut sim, 2), pass(&SEED_A, &dat, &second));
    for h in &sim.hosts {
        for l in &h.logs {
            assert!(
                !l.contains("Busy") && !l.contains("bug"),
                "unexpected log {l}"
            );
        }
    }
}

#[test]
fn a_checkpoint_does_not_restore_under_another_name() {
    // The control for the test above: what makes the restart work is that
    // the name is unchanged, not that checkpoints restore under any ring.
    let dat = cheap_dat("google", "108204268033311374519");
    let xtr = evidence(86, 1);
    let mut sim = cross_domain(ring(&SEED_A, &dat, &xtr));
    sim.send_plea(A, b"one", "t1");
    assert!(sim.run(30_000, |s| settled(s, A, 1)));
    let (checkpoint, _) = sim.hosts[A].durable.clone().unwrap();
    let other = ring(&SEED_A, &cheap_dat("google", "1"), &xtr);
    let e = Peer::new(&sim.hosts[A].config, &other, Some(&checkpoint), 3, sim.now)
        .err()
        .expect("another dat is another name");
    assert!(e.to_string().contains("checkpoint"), "{e}");
}
