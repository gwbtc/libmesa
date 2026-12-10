//! doc/26 §9 Gate A, mesa-wasm native tests 5-14: two `Peer`s on an
//! in-memory wire, driven the way the JavaScript host drives them.
use mesa_urbit::{admission, identity_control, path};
use mesa_wasm::{
    script::{self, Sim, SEED_A, SEED_B},
    Effect, Options, PeerConfig,
};

const A: usize = 0;
const B: usize = 1;

fn pattern(n: usize, salt: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(13).wrapping_add(salt) | 1)
        .collect()
}
fn pair() -> Sim {
    Sim::pair(SEED_A, SEED_B, Options::default())
}
fn no_busy(sim: &Sim) {
    for h in &sim.hosts {
        for l in &h.logs {
            assert!(
                !l.contains("Busy") && !l.contains("bug"),
                "unexpected log {l}"
            );
        }
    }
}
fn settled(sim: &Sim, i: usize, n: usize) -> bool {
    sim.hosts[i].settled.len() >= n
}
fn status(sim: &mut Sim, i: usize) -> serde_json::Value {
    sim.hosts[i].peer().status()
}

// ---- 5. two peers on an in-memory wire -------------------------------------

#[test]
fn pleas_both_ways_with_exact_bytes() {
    let mut sim = pair();
    let (small, large, back) = (pattern(24, 1), pattern(16_000, 2), pattern(4_100, 3));
    sim.send_plea(A, &small, "s");
    sim.send_plea(A, &large, "l");
    assert!(sim.run(30_000, |s| settled(s, A, 2)));
    assert_eq!(sim.hosts[A].settled_ok(), [true, true]);
    assert_eq!(sim.hosts[B].accepted(), [small.clone(), large.clone()]);
    sim.send_plea(B, &back, "b");
    assert!(sim.run(60_000, |s| settled(s, B, 1)));
    assert_eq!(sim.hosts[B].settled_ok(), [true]);
    assert_eq!(sim.hosts[A].accepted(), [back]);
    // Accepted records carry the delivered bytes; ids name the flow.
    let (rec, _) = sim.hosts[B].records_of("accepted")[1];
    assert_eq!(rec["id"], "4/b/2");
    assert_eq!(rec["kind"], "plea");
    let (rec, payload) = sim.hosts[A].records_of("enqueued")[1];
    assert_eq!(
        (rec["id"].as_str(), rec["tag"].as_str()),
        (Some("4/f/2"), Some("l"))
    );
    assert_eq!(payload.as_deref(), Some(&large[..]));
    no_busy(&sim);
}

#[test]
fn rejected_plea_settles_not_ok() {
    let mut sim = pair();
    sim.hosts[B].accept = false;
    sim.send_plea(A, b"no thanks", "n");
    assert!(sim.run(30_000, |s| settled(s, A, 1)));
    assert_eq!(sim.hosts[A].settled_ok(), [false]);
    let (rec, _) = sim.hosts[A].records_of("settlement")[0];
    assert_eq!(rec["ok"], false);
    assert_eq!(sim.hosts[B].records_of("rejected").len(), 1);
    assert!(sim.hosts[B].accepted().is_empty());
    no_busy(&sim);
}

/// One packet in three lost. Strictly periodic loss (`n % 3 == 2`)
/// phase-locks in this zero-latency simulation: the poke retry, the peek
/// retry and the page answering it form a 3-packet cycle, so the page is
/// dropped forever. Real paths have jitter, so the loss here is a seeded
/// pseudo-random one in three.
#[test]
fn one_packet_in_three_lost() {
    let mut sim = pair();
    let lost = std::rc::Rc::new(std::cell::Cell::new(0));
    let counter = lost.clone();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    sim.drop = Box::new(move |_, _, _| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let drop = state.is_multiple_of(3);
        counter.set(counter.get() + u64::from(drop));
        drop
    });
    let (small, large) = (pattern(24, 4), pattern(16_000, 5));
    sim.send_plea(A, &small, "s");
    sim.send_plea(A, &large, "l");
    assert!(sim.run(300_000, |s| settled(s, A, 2)));
    sim.settle(sim.now + 10_000);
    assert_eq!(sim.hosts[A].settled_ok(), [true, true]);
    assert_eq!(sim.hosts[B].accepted(), [small, large]);
    assert!(lost.get() > 10, "only {} packets lost", lost.get());
    no_busy(&sim);
}

#[test]
fn decide_while_a_proposal_is_pending_is_deferred_not_busy() {
    let mut sim = pair();
    // B's own plea opens its forward flow; hold that commit so B is busy.
    sim.hosts[B].hold = Some("*".into());
    sim.send_plea(B, b"from b", "b1");
    assert_eq!(sim.hosts[B].held.len(), 1);
    sim.send_plea(A, b"from a", "a1");
    sim.run(500, |_| false);
    // Releasing the open commit lets B admit A's flow, then the delivery and
    // B's enqueue proposal arrive in one batch: the decide must wait.
    sim.release_held(B);
    assert!(sim.run(60_000, |s| settled(s, A, 1) && settled(s, B, 1)));
    assert!(sim.hosts[B].deferred_seen >= 1);
    assert_eq!(sim.hosts[B].accepted(), [b"from a".to_vec()]);
    assert_eq!(sim.hosts[A].accepted(), [b"from b".to_vec()]);
    assert_eq!(status(&mut sim, B)["deferred"], 0);
    no_busy(&sim);
}

// ---- 6. plea outbox --------------------------------------------------------

#[test]
fn three_pleas_back_to_back_on_a_fresh_world() {
    let mut sim = pair();
    let pleas = [pattern(10, 1), pattern(2000, 2), pattern(30, 3)];
    sim.hosts[A].hold = Some("*".into());
    for (n, p) in pleas.iter().enumerate() {
        sim.send_plea(A, p, &format!("t{n}"));
    }
    // No confirm yet: only the open proposal exists; all three wait.
    assert_eq!(sim.hosts[A].held.len(), 1);
    assert_eq!(status(&mut sim, A)["outbox"], 3);
    sim.release_held(A);
    assert!(sim.run(60_000, |s| settled(s, A, 3)));
    let types: Vec<_> = sim.hosts[A]
        .records
        .iter()
        .map(|(r, _)| r["type"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(types.iter().filter(|t| *t == "open").count(), 1);
    assert_eq!(types[0], "open");
    let enqueued = sim.hosts[A].records_of("enqueued");
    assert_eq!(enqueued.len(), 3);
    for (n, (rec, payload)) in enqueued.iter().enumerate() {
        assert_eq!(rec["tag"], format!("t{n}"));
        assert_eq!(rec["id"], format!("4/f/{}", n + 1));
        assert_eq!(payload.as_deref(), Some(&pleas[n][..]));
    }
    let settlements: Vec<_> = sim.hosts[A]
        .records_of("settlement")
        .iter()
        .map(|(r, _)| {
            (
                r["id"].as_str().unwrap().to_string(),
                r["ok"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        settlements,
        [
            ("4/f/1".into(), true),
            ("4/f/2".into(), true),
            ("4/f/3".into(), true)
        ]
    );
    assert_eq!(sim.hosts[A].settled_ok(), [true, true, true]);
    assert_eq!(sim.hosts[B].accepted(), pleas.to_vec());
    no_busy(&sim);
}

// ---- 7. restart --------------------------------------------------------------

fn one_effect_one_settlement(sim: &Sim) {
    assert_eq!(sim.hosts[B].accepted().len(), 1, "B delivered exactly once");
    assert_eq!(sim.hosts[A].settled.len(), 1, "A settled exactly once");
    let (_, durable) = sim.hosts[A].records_of("enqueued")[0];
    assert_eq!(
        sim.hosts[B].accepted()[0],
        durable.clone().unwrap(),
        "B delivered the bytes of A's durable enqueued record"
    );
}

#[test]
fn restart_before_persist_reissues_from_the_previous_checkpoint() {
    let mut sim = pair();
    sim.hosts[A].hold = Some("enqueued".into());
    sim.send_plea(A, b"first bytes", "x");
    assert_eq!(sim.hosts[A].held.len(), 1);
    sim.run(300, |_| false);
    sim.crash(A);
    sim.hosts[A].hold = None;
    sim.start(A, 3);
    // The tag has no durable enqueued record: the application re-issues.
    assert!(sim.hosts[A].records_of("enqueued").is_empty());
    sim.send_plea(A, b"second, different bytes", "x");
    assert!(sim.run(60_000, |s| settled(s, A, 1)));
    sim.settle(sim.now + 10_000);
    one_effect_one_settlement(&sim);
    assert_eq!(sim.hosts[B].accepted()[0], b"second, different bytes");
}

#[test]
fn restart_after_persist_before_confirm_resends_from_the_new_checkpoint() {
    let mut sim = pair();
    sim.hosts[A].hold = Some("enqueued".into());
    sim.send_plea(A, b"persisted bytes", "x");
    sim.persist_held(A);
    sim.crash(A);
    sim.hosts[A].hold = None;
    // Construction-time recover() re-emits the checkpointed outbox (§5.1).
    sim.start(A, 3);
    assert!(sim.run(60_000, |s| settled(s, A, 1)));
    sim.settle(sim.now + 10_000);
    one_effect_one_settlement(&sim);
    assert_eq!(sim.hosts[B].accepted()[0], b"persisted bytes");
}

#[test]
fn restart_after_persist_with_the_accept_side_crashing() {
    let mut sim = pair();
    sim.hosts[B].hold = Some("accepted".into());
    sim.send_plea(A, b"to b", "x");
    sim.run(2_000, |s| !s.hosts[B].held.is_empty());
    assert_eq!(sim.hosts[B].held.len(), 1);
    sim.persist_held(B);
    sim.crash(B);
    sim.hosts[B].hold = None;
    sim.start(B, 4);
    assert!(sim.run(60_000, |s| settled(s, A, 1)));
    sim.settle(sim.now + 10_000);
    assert_eq!(sim.hosts[B].accepted(), [b"to b".to_vec()]);
    assert_eq!(sim.hosts[A].settled_ok(), [true]);
}

/// Teeth for the restart tests: a host that confirms before persisting, then
/// dies, sends bytes its store never recorded. B delivers the first bytes
/// while A's durable record holds the second.
#[test]
fn confirming_before_persist_breaks_bytes_equality() {
    let mut sim = pair();
    sim.hosts[A].hold = Some("enqueued".into());
    sim.send_plea(A, b"first bytes", "x");
    let Some(Effect::Commit { token, .. }) = sim.hosts[A].held.pop() else {
        panic!("held enqueue");
    };
    let now = sim.now;
    let sends = sim.hosts[A].peer().confirm(&token, now).unwrap();
    sim.handle(A, sends);
    sim.run(2_000, |s| !s.hosts[B].accepted().is_empty());
    sim.crash(A);
    sim.hosts[A].hold = None;
    sim.start(A, 3);
    sim.send_plea(A, b"second bytes", "x");
    sim.run(60_000, |s| settled(s, A, 1));
    let (_, durable) = sim.hosts[A].records_of("enqueued")[0];
    assert_eq!(sim.hosts[B].accepted()[0], b"first bytes");
    assert_ne!(sim.hosts[B].accepted()[0], durable.clone().unwrap());
}

// ---- 8. stall recovery -------------------------------------------------------

fn stall_then(reconnect: bool) {
    let mut sim = pair();
    sim.drop = Box::new(|_, _, _| true);
    sim.send_plea(A, b"through the gap", "g");
    // Longer than timeout_ms: the plea's read stalls exactly once.
    assert!(sim.run(6_500, |s| !s.hosts[A].stalled.is_empty()));
    sim.run(6_500, |_| false);
    assert_eq!(sim.hosts[A].stalled.len(), 1);
    assert!(sim.hosts[A].settled.is_empty());
    sim.drop = Box::new(|_, _, _| false);
    if reconnect {
        sim.reconnected(A);
    }
    assert!(sim.run(120_000, |s| settled(s, A, 1)));
    sim.settle(sim.now + 10_000);
    assert_eq!(sim.hosts[A].settled_ok(), [true]);
    assert_eq!(sim.hosts[B].accepted(), [b"through the gap".to_vec()]);
    assert!(status(&mut sim, A)["stalls"].as_u64() >= Some(1));
}

#[test]
fn stalled_plea_recovers_after_reconnect() {
    stall_then(true);
}

/// A throttled tab or a long gap with no new socket: only the recover_at
/// timer re-issues the dropped read.
#[test]
fn stalled_plea_recovers_on_the_backoff_timer_alone() {
    stall_then(false);
}

// ---- 9. reconnect fence ------------------------------------------------------

#[test]
fn reconnect_changes_the_gate_before_due_retries_are_sent() {
    let mut sim = pair();
    sim.drop = Box::new(|_, _, _| true);
    sim.send_plea(A, &pattern(3000, 9), "r");
    assert!(!sim.hosts[A].attachments.is_empty());
    assert!(sim.hosts[A].attachments.iter().all(|a| *a == 1));
    let due = sim.hosts[A].peer().deadline().unwrap();
    sim.now = due;
    let effects = sim.hosts[A].peer().reconnected(due);
    let sends: Vec<u64> = effects
        .iter()
        .filter_map(|e| match e {
            Effect::Send { attachment, .. } => Some(*attachment),
            _ => None,
        })
        .collect();
    assert!(!sends.is_empty(), "the due retry goes out on the new lane");
    assert!(
        sends.iter().all(|a| *a == 2),
        "every send uses generation 2: {sends:?}"
    );
    let st = status(&mut sim, A);
    assert_eq!(st["generation"], 2);
    assert_eq!(st["discarded_sends"], 0);
    // And the exchange completes over the new generation.
    sim.drop = Box::new(|_, _, _| false);
    sim.handle(A, effects);
    assert!(sim.run(60_000, |s| settled(s, A, 1)));
    assert_eq!(sim.hosts[B].accepted(), [pattern(3000, 9)]);
}

#[test]
fn reconnect_discards_sends_collected_before_the_gate_change() {
    let mut sim = pair();
    sim.drop = Box::new(|_, _, _| true);
    // A send produced by construction-time recover() is buffered for tick().
    sim.hosts[A].hold = Some("enqueued".into());
    sim.send_plea(A, b"x", "x");
    sim.persist_held(A);
    sim.crash(A);
    let (checkpoint, _) = sim.hosts[A].durable.clone().unwrap();
    let h = &sim.hosts[A];
    let mut peer = mesa_wasm::Peer::new(&h.config, &h.ring, Some(&checkpoint), 9, sim.now).unwrap();
    // Reconnect before collecting: the buffered generation-1 sends are stale.
    let effects = peer.reconnected(sim.now);
    assert!(effects
        .iter()
        .all(|e| !matches!(e, Effect::Send { attachment, .. } if *attachment != 2)));
    assert!(peer.status()["discarded_sends"].as_u64() > Some(0));
}

// ---- 10. adaptive policy -----------------------------------------------------

#[test]
fn aimd_reacts_to_loss_and_the_reader_stays_inside_its_window() {
    let object = pattern(40_000, 6);
    let name = "publ/1/g/x/1/mesa-bytes//1/big";
    let mut sim = Sim::pair(
        SEED_A,
        SEED_B,
        Options {
            publications: vec![(name.as_bytes().to_vec(), object.clone())],
        },
    );
    sim.drop = Box::new(|_, n, _| n % 5 == 4);
    sim.send_plea(A, &pattern(16_000, 7), "big");
    sim.read_public(A, 1, name);
    assert!(sim.run(120_000, |s| settled(s, A, 1)
        && !s.hosts[A].reads.is_empty()));
    assert_eq!(sim.hosts[B].accepted(), [pattern(16_000, 7)]);
    assert!(
        matches!(&sim.hosts[A].reads[..], [Effect::Read { ok: true, bytes: Some(b), .. }] if *b == object)
    );
    let st = status(&mut sim, A);
    assert!(
        st["session"]["window_decreases"].as_u64() > Some(0),
        "AIMD never reduced the window: {st}"
    );
    assert!(st["session"]["window_peak"].as_u64() <= Some(16));
    assert!(st["reader"]["window_peak"].as_u64() <= Some(4));
    assert!(st["reader"]["in_flight_peak"].as_u64() <= Some(4));
    assert!(st["reader"]["in_flight_peak"].as_u64() > Some(0));
}

// ---- 11. rollback hazard (documented failure) ----------------------------------

/// doc/26 §5.4: browser storage has no rollback protection. A world rebuilt
/// from scratch reuses sequence 1; the remote answers from its stored
/// outcome, so A reports `settled ok` for Y that B never delivered. If the
/// library ever changes this, this test and the warning change together.
#[test]
fn rebuilt_world_reports_false_ok_for_undelivered_plea() {
    let mut sim = pair();
    sim.send_plea(A, b"X", "x");
    assert!(sim.run(30_000, |s| settled(s, A, 1)));
    sim.crash(A);
    sim.hosts[A].durable = None;
    sim.start(A, 5);
    sim.send_plea(A, b"Y", "y");
    assert!(sim.run(60_000, |s| settled(s, A, 2)));
    sim.settle(sim.now + 10_000);
    assert_eq!(sim.hosts[A].settled_ok(), [true, true]);
    assert_eq!(sim.hosts[B].accepted(), [b"X".to_vec()]);
}

// ---- 12. public read -----------------------------------------------------------

#[test]
fn public_reads_route_by_publ_and_the_proof_is_still_served() {
    let small = "publ/1/g/x/1/mesa-bytes//1/small";
    let large = "publ/1/g/x/1/mesa-bytes//1/large";
    let mut sim = Sim::pair(
        SEED_A,
        SEED_B,
        Options {
            publications: vec![
                (small.as_bytes().to_vec(), pattern(24, 1)),
                (large.as_bytes().to_vec(), pattern(4_115, 2)),
            ],
        },
    );
    sim.read_public(A, 1, small);
    sim.read_public(A, 2, large);
    let a_ship = sim.hosts[A].peer().ship();
    let b_ship = sim.hosts[B].peer().ship();
    let proof = String::from_utf8(path::proof(b_ship, 1).unwrap()).unwrap();
    sim.read_public(B, 7, &proof);
    assert!(sim.run(30_000, |s| s.hosts[A].reads.len() == 2
        && s.hosts[B].reads.len() == 1));
    let mut got: Vec<_> = sim.hosts[A]
        .reads
        .iter()
        .map(|e| match e {
            Effect::Read {
                id,
                ok: true,
                bytes: Some(b),
                ..
            } => (*id, b.clone()),
            other => panic!("read failed: {other:?}"),
        })
        .collect();
    got.sort();
    assert_eq!(got, [(1, pattern(24, 1)), (2, pattern(4_115, 2))]);
    let Effect::Read {
        ok: true,
        bytes: Some(bytes),
        ..
    } = &sim.hosts[B].reads[0]
    else {
        panic!("proof read failed");
    };
    let open = admission::decode(bytes).unwrap();
    let a_id = mesa_wasm::identity::generate(&SEED_A, "mesa-test").unwrap();
    assert_eq!(open.pass.to_vec(), a_id.pass);
    assert_eq!(
        (open.sender, open.receiver, open.receiver_life),
        (a_ship, b_ship, 1)
    );
}

#[test]
fn public_read_misuse_throws_and_failures_are_effects() {
    let mut sim = pair();
    let now = sim.now;
    let peer = sim.hosts[A].peer();
    assert!(peer.read_public(1, "chum/1/x", now).is_err());
    assert!(peer
        .read_public(1, "publ/1/g/x/1/none//1/absent", now)
        .is_ok());
    assert!(peer
        .read_public(1, "publ/1/g/x/1/none//1/absent", now)
        .is_err());
    sim.run(30_000, |s| !s.hosts[A].reads.is_empty());
    assert!(matches!(
        &sim.hosts[A].reads[..],
        [Effect::Read {
            id: 1,
            ok: false,
            ..
        }]
    ));
}

// ---- 13. identity control ------------------------------------------------------

#[test]
fn keys_from_the_remote_gets_one_open_reply_and_others_only_log() {
    let mut sim = pair();
    let a = sim.hosts[A].peer().ship();
    let b = sim.hosts[B].peer().ship();
    let keys = identity_control::keys(b, a, 1).unwrap().to_vec();
    let effects = sim.hosts[A].peer().receive(&keys, 0);
    let sends: Vec<_> = effects
        .iter()
        .filter_map(|e| match e {
            Effect::Send { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(sends.len(), 1);
    match identity_control::decode(&sends[0].clone().into()).unwrap() {
        identity_control::Control::Open {
            sender, receiver, ..
        } => assert_eq!((sender, receiver), (a, b)),
        other => panic!("expected an Open, got {other:?}"),
    }
    // Header tick byte: sender life 1, receiver life 1.
    assert_eq!(sends[0][4], 1 | (1 << 4));
    // The remote verifier accepts it as A's life-1 current key.
    identity_control::screen(&sends[0].clone().into(), b, 1, 0, "mesa-test", true).unwrap();

    let third = mesa_wasm::identity::generate(&[0x33; 32], "mesa-test").unwrap();
    let stray = identity_control::keys(third.ship, a, 1).unwrap().to_vec();
    let effects = sim.hosts[A].peer().receive(&stray, 0);
    assert!(!effects.is_empty());
    assert!(effects.iter().all(|e| matches!(e, Effect::Log { .. })));
}

// ---- 14. determinism -------------------------------------------------------------

#[test]
fn the_script_is_deterministic_and_completes() {
    let first = script::run();
    assert_eq!(first, script::run());
    assert!(first.contains(&"exchange ok".to_string()));
    assert!(first.last().unwrap().starts_with("digest "));
}

// ---- API rules -------------------------------------------------------------------

#[test]
fn api_misuse_throws_and_nothing_else_does() {
    let mut sim = pair();
    let now = sim.now;
    let h = &sim.hosts[A];
    let (config, ring) = (h.config.clone(), h.ring.clone());
    assert!(mesa_wasm::Peer::new(&config, &ring, None, 0, 0).is_err());
    let mut wrong = config.clone();
    wrong.domain = "gw-btc".into();
    assert!(mesa_wasm::Peer::new(&wrong, &ring, None, 1, 0).is_err());
    let mut bad = config.clone();
    bad.window_max = 17;
    assert!(mesa_wasm::Peer::new(&bad, &ring, None, 1, 0).is_err());
    assert!(PeerConfig::parse(r#"{"domain":"mesa-test","remote":{"ship":"~zod","key":"00","domain":"mesa-test"},"extra":1}"#).is_err());

    let peer = sim.hosts[A].peer();
    assert!(peer.send_plea(b"x", "", now).is_err());
    assert!(peer.send_plea(b"x", &"t".repeat(65), now).is_err());
    assert!(peer.send_plea(&vec![1; 70_000], "big", now).is_err());
    assert!(peer.decide("4/b/1", true, now).is_err());
    assert!(peer.confirm("1:1", now).is_err());
    assert!(peer.confirm("garbage", now).is_err());
    // The outbox holds 64; the 65th throws.
    for n in 0..64 {
        peer.send_plea(b"q", &format!("q{n}"), now).unwrap();
    }
    assert!(peer.send_plea(b"q", "q64", now).is_err());
    // Garbage on the wire is a log effect, never an error.
    let effects = peer.receive(&[0xff; 40], now);
    assert!(effects.iter().any(|e| matches!(e, Effect::Log { .. })));
    assert!(peer.checkpoint().len() > 2);
}

/// API rule 2: a `now` that goes backwards is clamped. Without the clamp the
/// engine refuses the backwards `AdvanceTo` and the timer error comes back as
/// a log.
#[test]
fn time_never_runs_backwards() {
    let mut sim = pair();
    let now = sim.now;
    let peer = sim.hosts[A].peer();
    peer.send_plea(b"x", "x", now).unwrap();
    peer.tick(now + 1_000);
    for back in [now + 10, 0] {
        let effects = peer.tick(back);
        assert!(
            effects.iter().all(|e| !matches!(e, Effect::Log { .. })),
            "a backwards tick logged: {effects:?}"
        );
    }
    let effects = peer.receive(&[0xff; 40], now);
    assert!(
        effects
            .iter()
            .all(|e| !matches!(e, Effect::Log { text } if text.contains("timer"))),
        "{effects:?}"
    );
}

/// API rule 4: `confirm` releases only the pending proposal's own token. A
/// stale or foreign token must not commit a proposal the host never persisted.
#[test]
fn confirm_rejects_a_wrong_token_while_a_proposal_is_pending() {
    let mut sim = pair();
    sim.hosts[A].hold = Some("*".into());
    sim.send_plea(A, b"x", "x");
    let Some(Effect::Commit { token, .. }) = sim.hosts[A].held.last().cloned() else {
        panic!("held commit");
    };
    let (i, r) = token.split_once(':').unwrap();
    let (i, r): (u128, u64) = (i.parse().unwrap(), r.parse().unwrap());
    let now = sim.now;
    let peer = sim.hosts[A].peer();
    for wrong in [
        format!("{}:{r}", i + 1),
        format!("{i}:{}", r + 1),
        format!("{i}:{}", r - 1),
    ] {
        assert!(peer.confirm(&wrong, now).is_err(), "{wrong} was accepted");
        assert_eq!(peer.status()["pending"], true);
    }
    sim.release_held(A);
    assert!(sim.run(30_000, |s| settled(s, A, 1)));
    assert_eq!(sim.hosts[B].accepted(), [b"x".to_vec()]);
}

/// §5.1 Reconnect: the reader engine moves to the new attachment generation
/// with the session, or every public page after a reconnect is dropped.
#[test]
fn public_read_after_reconnect() {
    let name = "publ/1/g/x/1/mesa-bytes//1/after";
    let object = pattern(3_000, 4);
    let mut sim = Sim::pair(
        SEED_A,
        SEED_B,
        Options {
            publications: vec![(name.as_bytes().to_vec(), object.clone())],
        },
    );
    sim.reconnected(A);
    sim.reconnected(A);
    sim.read_public(A, 1, name);
    assert!(sim.run(30_000, |s| !s.hosts[A].reads.is_empty()));
    assert!(
        matches!(&sim.hosts[A].reads[..], [Effect::Read { ok: true, bytes: Some(b), .. }] if *b == object),
        "{:?} logs {:?}",
        sim.hosts[A].reads,
        sim.hosts[A].logs
    );
    assert_eq!(status(&mut sim, A)["generation"], 3);
}

/// §5.1 Stalls: recovery waits 1 s, doubling to 30 s while the path stays
/// dead, and a committed settlement resets the wait to 1 s.
#[test]
fn stall_backoff_doubles_then_resets_after_a_settlement() {
    let mut sim = pair();
    sim.drop = Box::new(|_, _, _| true);
    sim.send_plea(A, b"into the void", "v");
    let mut waits = Vec::new();
    for k in 1..=7 {
        assert!(sim.run(sim.now + 120_000, |s| s.hosts[A].stalled.len() >= k));
        let st = status(&mut sim, A);
        waits.push(st["recover_at"].as_u64().unwrap() - sim.now);
    }
    assert_eq!(
        waits,
        [1000, 2000, 4000, 8000, 16_000, 30_000, 30_000],
        "recover() waits while the path is dead"
    );
    // The path heals: the plea settles and the commit resets the backoff.
    sim.drop = Box::new(|_, _, _| false);
    assert!(sim.run(sim.now + 120_000, |s| settled(s, A, 1)));
    sim.settle(sim.now + 10_000);
    assert_eq!(sim.hosts[A].settled_ok(), [true]);
    assert_eq!(status(&mut sim, A)["recover_backoff"], 1000);
    // The next outage starts again at 1 s.
    sim.drop = Box::new(|_, _, _| true);
    let stalls = sim.hosts[A].stalled.len();
    sim.send_plea(A, b"again", "w");
    assert!(sim.run(sim.now + 120_000, |s| s.hosts[A].stalled.len() > stalls));
    let st = status(&mut sim, A);
    assert_eq!(st["recover_at"].as_u64().unwrap() - sim.now, 1000);
}

#[test]
fn checkpoint_is_the_last_committed_state() {
    let mut sim = pair();
    sim.hosts[A].hold = Some("enqueued".into());
    sim.send_plea(A, b"x", "x");
    let committed = sim.hosts[A].durable.clone().unwrap();
    // The enqueue proposal is not committed, so the checkpoint excludes it.
    assert_eq!(sim.hosts[A].peer().checkpoint(), committed.0);
    let state: serde_json::Value =
        serde_json::from_slice(&sim.hosts[A].peer().checkpoint()).unwrap();
    assert_eq!(state["revision"], committed.1);
}
