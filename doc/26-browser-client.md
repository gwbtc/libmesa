# Browser client: design and build plan

**Design, 2026-12-10, revised the same day after review. Not implemented.**
Section 12 records each review finding and what was done with it. This document
fixes the first libmesa
browser client. A web page runs libmesa compiled to `wasm32-unknown-unknown`,
holds its own suite-C identity, and exchanges Urbit-Mesa traffic with a peer.
Browsers cannot send UDP, so packets cross a WebSocket to a relay that forwards
them over UDP. This is the "WSS → relay → UDP" mapping in
[specification 7](../spec/07-transports.md), the phone bring-up profile:
endpoint retries and congestion control stay on end to end.

The product motivation is Groundwire guest identities that a web application
issues and that later graduate to real comets. Guest-domain verification on
live ships is outside this plan. Section 11 lists that limit with the others.

## 1. Starting facts

These facts were checked at `4b1db53` before this design was written. They
shape every decision below.

1. Every pure crate builds for `wasm32-unknown-unknown` without source changes.
   This covers `mesa-bytes`, `-crypto`, `-wire`, `-lss`, `-noun`, `-core`,
   `-flow`, `-pki`, `-jael`, `-keys`, `-identity`, `-transport` and `-urbit`.
   `getrandom` and `rand` are absent from the dependency graph. The libraries
   read no clock, spawn no threads, and draw no randomness.
2. Those crates also run on wasm. 41 of 49 libtest binaries passed in node. The
   other 8 trapped at their first host-I/O test (`std::fs`, `thread::spawn`,
   `UdpSocket` or `TcpStream`), not in protocol code. A scratch wasm-bindgen
   probe ran two `mesa_urbit::session::Session`s over an in-memory wire, in
   node and in headless Chromium. Its output was byte-identical to the native
   run. The probe weighed 379 KB, or 176 KB gzipped.
3. Two places in library code fail at runtime in a browser:
   `mesa_transport::{UdpEndpoint, Udp, Stream::tcp}` and
   `mesa_urbit::udp::Listener`. The browser client never constructs them.
4. `mesa_transport::relay::Relay` cannot carry Urbit traffic. It decodes with
   the libmesa-exp-v2 codec, so every Mesa-v1 packet is dropped as
   `Malformed`. It also drops data-bearing pokes and old-Ames identity
   controls. A scratch probe confirmed all three. The WebSocket relay is
   therefore new code.
5. `Session` composes CORE with `mesa_flow::ordered` for exactly one peer. It
   has no public-read API, and `core()` returns only an immutable reference.
6. No library code generates a suite-C pass or ring. `mesa-identity` only
   parses passes and rings and checks them.
7. Vere learns a peer's direct return lane only from packets with `hop == 0`,
   and records the packet's IPv4 source address as that lane. It answers peeks
   to the observed source address. Mesa peeks carry no requester identity, so
   after a lane change Vere learns the new lane only from the guest's next
   poke.
8. `mesa_flow::ordered` keeps exactly one unsettled `outbox` message per flow.
   `Enqueue` returns `UnknownFlow` until the flow is opened with
   `Event::Admit(flow)`, and `Backpressure` while the outbox is occupied
   (`ordered.rs` 331–346). `mesa-peer` admits before it enqueues.
9. `Session::recover()` is the only call that re-emits `Transmit` for a
   checkpointed outbox and `FetchExplanation`/`FetchGone` for pending work.
   It is idempotent, because `Session::publish` skips a bound object and
   `Session::read` skips a path that is already outstanding. When a flow read
   fails (`RetriesExhausted`, read timeout), Session emits `Action::Stalled` and
   drops the read. Nothing re-issues it except another `recover()`.
10. `Engine::new` selects `TransferPolicy::fixed` (`policy.rs` 62–78): a constant
    window of `window × max_reads`, a fixed retry timer, and no reduction on
    loss. `Engine::with_policy` selects exponential retry and AIMD, as
    `crates/mesa-udp/src/bin/protected-peer.rs` does in its `adaptive` mode.
    `with_policy` ignores `Config`'s retry fields.
11. A fresh peer has `attachment_generation` 0. `SetAttachment` leaves it at 0
    and is refused with `StaleGeneration` once any `ReplaceAttachment` has run.
    With no attachment, `Engine` refuses new reads and `SendPage` with
    `NoRoute` (`lib.rs` 721, 1018).
12. The gw/release kernel `d59b63d` reads a `'C'` ring as
    `'C' | sed[64] | mat(dat) | xtr`: a signing seed and a separate channel
    seed (`zuse.hoon` `++nol`). The gw/final layout used here is
    `'C' | seed[32] | genesis_pub[32] | mat(dat) | xtr`. The tag is the same,
    which `mesa_identity::suite_c` already warns about (line 480).
13. In session mode, `mesa-peer` returns from `run_session` before the
    `publish` bindings run (`mesa-peer.rs` 104–115). Only a non-session
    `mesa-peer` publishes objects.

## 2. Crates, directories and workspace

Two new crates are added. No existing crate changes behaviour. Section 8 lists
the portability edits; none are needed.

| Directory | Kind | Purpose |
|---|---|---|
| `crates/mesa-wasm` | `cdylib` + `rlib` | Browser peer: identity minting and import, Session plus a public-read engine, effect API, wasm-bindgen bindings |
| `crates/mesa-ws-relay` | lib + bin `mesa-ws-relay` | Native WebSocket server; one connected UDP socket per WebSocket session |
| `web/` | static files | Demo page and the shared JS host loop. Has no build system and no npm dependencies |
| `tools/browser-e2e/` | node scripts | Node and Playwright end-to-end harness, static server, fixtures |

The root `Cargo.toml` workspace member list is final as follows. Step 0 already
applied it, together with the two skeleton crates:

```toml
members = ["crates/mesa-urbit", "crates/mesa-keys", "crates/mesa-pki", "crates/mesa-jael", "crates/mesa-bytes", "crates/mesa-noun", "crates/mesa-wire", "crates/mesa-ffi", "crates/mesa-identity", "crates/mesa-crypto", "crates/mesa-core", "crates/mesa-lss", "crates/mesa-udp", "crates/mesa-flow", "crates/mesa-transport", "crates/mesa-store", "crates/mesa-wasm", "crates/mesa-ws-relay"]
```

The root `[profile.*]` sections are not touched. Native build settings for
existing crates stay as they are. The wasm package relies on `wasm-pack
--release` and its `wasm-opt` pass. Binary size is reported as a gate output,
not enforced.

### 2.1 `mesa-wasm` dependencies

```toml
[dependencies]
mesa-bytes    = { path = "../mesa-bytes" }
mesa-core     = { path = "../mesa-core" }
mesa-crypto   = { path = "../mesa-crypto" }
mesa-flow     = { path = "../mesa-flow" }
mesa-identity = { path = "../mesa-identity" }
mesa-noun     = { path = "../mesa-noun" }
mesa-urbit    = { path = "../mesa-urbit" }
mesa-wire     = { path = "../mesa-wire" }
serde         = { version = "1", features = ["derive"] }
serde_json    = "1"
wasm-bindgen  = "=0.2.130"
```

The crate takes no `js-sys`, `web-sys`, `getrandom` or
`console_error_panic_hook`. `wasm-bindgen` is pinned with `=` because
`wasm-bindgen-cli` must match it exactly; `wasm-pack` 0.13.1 downloads the
matching CLI. The crate keeps `[lints] workspace = true`
(`unsafe_code = "deny"`), which the audit probe compiled under. `mesa-keys`,
`mesa-pki` and `mesa-jael` are not used, because a preconfigured client needs
none of them (see §4).

### 2.2 `mesa-ws-relay` dependencies, and why tokio

```toml
[dependencies]
mesa-bytes        = { path = "../mesa-bytes" }
mesa-wire         = { path = "../mesa-wire" }
mesa-urbit        = { path = "../mesa-urbit" }   # identity_control::decode for the shape gate (§6.2)
tokio             = { version = "1", default-features = false, features = ["rt", "net", "time", "sync", "macros", "signal"] }
tokio-tungstenite = { version = "0.30", default-features = false, features = ["handshake"] }
futures-util      = { version = "0.3", default-features = false, features = ["sink", "std"] }
```

`mesa-urbit` is a pure crate, so the relay gains no I/O dependency from it. It
also builds the identity-control fixtures in the tests.

Tokio is needed here, and the reason is specific. Each session must wait on
five things at once: WebSocket reads, UDP receives, an idle deadline, a ping
deadline, and a bounded outbound queue.

- With blocking `std` I/O, either the relay busy-polls with sleeps, or two
  threads write the same WebSocket. Sync tungstenite queues pong and close
  frames on its read side and writes them during `read()`. If a second
  thread writes data frames at the same moment, the two can interleave bytes
  mid-frame.
- `tokio::select!` over a split `tokio-tungstenite` stream and sink removes
  both problems. It needs no `unsafe`, and the WebSocket framing is well
  tested, including fragmentation, masking, control frames and the close
  handshake.

A hand-written WebSocket server was considered and rejected. Its frame parser
would be the most security-exposed code in the relay, and nothing would test
it. Tokio stays confined to this one native binary crate. Nothing else depends
on it, and it never enters the wasm graph. TLS is out of the crate: deployments
terminate `wss://` at a reverse proxy, and local tests use plain `ws://`. Use
the current-thread runtime. Command-line parsing is written by hand, with no
`clap`.

## 3. Wire format on the WebSocket leg

1. **One pact per binary message.** Each binary message carries exactly one
   UDP payload, with no header, length prefix or framing. The bytes are
   forwarded unchanged in both directions. This matches the WebSocket row of
   specification 7. `Stream`'s 4-byte length prefix is TCP-only and is not
   used here.
2. **Sizes.** Each message must be 8..=1472 bytes. Set tungstenite's
   `max_message_size` and `max_frame_size` to 1472, so an oversize message is
   rejected before it is assembled. Disable permessage-deflate. The relay
   receives UDP with a 1473-byte buffer and drops anything over 1472. Nothing
   is fragmented, rewritten or enlarged.
3. **Destination.** The browser names the UDP destination once, at upgrade
   time:
   `ws://HOST:PORT/mesa?to=A.B.C.D:PORT`, with WebSocket subprotocol
   `mesa-pact.v1`. The relay checks `to` against its `--allow` list. IPv4
   literals only: no hostnames, no DNS, no IPv6, because Vere lanes are
   `sockaddr_in`. If the allowlist is a single address, `to` may be omitted.
   Any other path gets 404. A missing subprotocol gets 400. A target that is
   not allowlisted, or a disallowed `Origin`, gets 403. Over the session caps
   gets 503; the host treats 503 like any failed connect and retries with
   backoff.
4. **Lane.** Each WebSocket session owns one UDP socket. The socket is bound
   to `--udp-bind` and `connect()`ed to the target. The kernel then drops
   datagrams from any other source. That socket's address is the browser's
   lane as far as the ship can tell. The relay never touches the `hop` field
   or the next-hop bits, so Vere learns the lane exactly as it does for a
   direct UDP peer.

   Port choice. With `--udp-ports` unset, the kernel picks an ephemeral port;
   this is the production default. With `--udp-ports`, the pool hands out the
   least-recently-freed port, and a freed port stays out of use for
   `--port-quarantine-secs` (default 120, longer than Vere's lane lifetime and
   the ship's retry horizon). Without the quarantine, a ship's traffic for
   guest A, including plaintext `publ/` pages, would reach guest B, who got
   A's old port. Fixed pools with quarantine 0 exist only for end-to-end
   determinism (§9).
5. **Text frames.** No text frames are sent in either direction. A text frame
   from the client closes the session with 1003.
6. **Reconnect.** A new WebSocket gets a new socket, and so possibly a new
   lane. The browser treats it as a new attachment generation (§5.1), and
   endpoint retries repair the lane change in the guest-to-ship direction.
   Ship-to-guest delivery resumes only after the guest's next poke (§1.7,
   §11.6). Linger and resume tokens are deferred.
7. **Recovery stays end to end.** The relay never acknowledges, retries or
   reorders anything. When it drops a packet for pressure, size, shape or
   rate, that is ordinary loss, and the browser endpoint recovers it.

## 4. Identity

A browser guest has a suite-C identity at life 1 that it generates locally,
with Urbit `mat` framing. That framing is what the pinned gw/final kernel
`9f437ff` and the phase-6 fixtures speak. Kelvin-8 csize framing is not used.

1. **Seed.** JavaScript draws 32 bytes from `crypto.getRandomValues`. Rust
   never generates entropy.
2. **Keys.** `genesis = live = KeyPair::from_seed(seed).public_key()`, as in a
   life-1 ring. The same seed signs with Ed25519 and derives the X25519
   private-space secret, so a non-extractable WebCrypto key cannot be used.
3. **dat.** The atom whose bits are `mat(cord(domain))`; the domain tail is
   empty. The test domain is `mesa-test`. This equals Hoon `q:(mat %mesa-test)`,
   as used by `investigation/phase6/fixtures/make-rust-identities.hoon`.
   Evidence (`xtr`) is empty.
4. **Layout**, bit-packed from bit 0 into a minimal little-endian atom:
   - pass = `'c'`(8 bits) | genesis(256) | live(256) | `mat(dat)` | xtr
   - ring = `'C'`(8 bits) | seed(256) | genesis(256) | `mat(dat)` | xtr

   Encode with `mesa_noun::mat::mat` and `Bits`.
5. **Name.** Parse the pass with `mesa_identity::suite_c::parse_pass`, then
   take `BoundPass::new(..).name()`. Require `name > u64::MAX` (comet width),
   and reject the seed otherwise. Then
   `parse_current_ring` + `BoundPass::check_ring` must accept the ring.
6. **Import.** `identityFromRing(ring, domain)` uses the same parse and check
   path, with one extra rule applied before any pass is built or returned:
   the ring's genesis field must equal `KeyPair::from_seed(seed).public_key()`.
   That is the life-1 invariant, and the client supports only `local_life` 1.
   A ring that fails it is rejected with an error that echoes no bytes. Only
   then is the pass rebuilt from the genesis key, the live public key derived
   from the seed, and the ring's own `dat` and `xtr`.

   The rule exists because of §1.12. A gw/release ring carries a secret
   channel seed where this layout carries the public genesis key.
   `check_ring` cannot catch the mix-up, since it compares the ring's genesis
   with itself. Without the rule, importing a real gw/release comet ring
   would publish that comet's channel seed inside a public pass, which is
   bound at the proof path and sent in the `Keys` reply. A random 32-byte
   channel seed equals the derived public key with negligible probability, so
   the rule rejects every such ring.
7. **Layout warning.** These rings use the gw/final layout. They must never be
   given to gw/release tooling (`vere -G`, Causeway, `nol:nu:cric`). That
   tooling would derive the channel key from the public genesis bytes, so
   anyone holding the pass could compute it. To keep the bare `'C'` atom from
   travelling alone, the client never stores or exports it unwrapped. Storage
   and export use a tagged envelope:

   ```json
   {"format":"libmesa-current-ring/v1","framing":"mat","ring":"<hex>","domain":"mesa-test"}
   ```

   The UI import accepts only this envelope, inside an export bundle (§5.4.10).
8. **Custody.** The ring is the only secret, because it contains the seed.
   JavaScript stores the envelope unencrypted in IndexedDB, on an origin used
   for nothing else (§7). Any script running on that origin can read it, which
   is why §7 sets a strict CSP and DOM-sink rules. That is a guest-identity
   custody decision, stated rather than hidden. Passphrase wrapping of the
   ring with WebCrypto AES-GCM can be added later without protocol changes.
   Nothing in a checkpoint contains key material.
9. **Names commit to `dat`.** In both kernels the name is
   `shaf %cfig (scap ugn (shax ugn||dat))`; gw/release's `fig` over the tweaked
   key is the same value. A guest with `dat = mat(%mesa-test)` or any guest
   domain can therefore never keep its `@p` when it graduates to a `%gw-btc`
   comet, whose `dat` is `mat(%gw-btc) ++ mat(9) ++ mat(jam satpoint)`.
   Graduation means a new `@p` plus an application-level link between the
   two. Product state must not be keyed on `@p` continuity across graduation.
10. **Remote peer.** The client is preconfigured, as `mesa-peer` is. The
    config gives the remote `@p`, life, rift, domain and live public key. The
    demo takes them from form fields or the query string. Learning the key
    with the doc/22 public proof read (`Contact::solicit` +
    `ProofProfile::screen_proof`) is a follow-up. It proves only the name/key
    binding, not domain authority.
11. **Tails, evidence and minting by ring assembly.** Items 1 to 3 describe
    what `generateIdentity` mints: `dat` is the domain alone and `xtr` is
    empty. A domain whose `dat` carries more, or whose pass carries evidence,
    needs no change here. Its minter assembles the ring itself and hands it
    to `identityFromRing`, or straight to `MesaHost` as `{ship, ring}`:

    - `dat = mat(%domain) | mat(item) | ...`, laid end to end from bit 0. The
      first item is the domain, which is what both kernels and
      `suite_c::parse_pass` read as the domain tag. Everything after it is the
      domain tail, opaque here. The name commits to all of `dat`.
    - `xtr` is any minimal atom. A format whose last field can end in a zero
      byte ends `xtr` with a fixed nonzero byte, because `build_ring` and
      `identityFromRing` refuse evidence with a trailing zero byte.
    - `ring = 'C' | seed | public(seed) | mat(dat) | xtr`, as in item 4.

    `identityFromRing` keeps the ring's own tail and evidence, derives the
    pass from them, and returns the name. The name does not depend on `xtr`,
    so **the same seed and `dat` wrapped around new evidence is the same
    identity**: the same `@p`, the same world keys, and checkpoints written
    under the old ring restore under the new one. A ring with another `dat`
    is another name, and a checkpoint does not restore under it. The stored
    envelope is add-only (§5.4.8), so a page that re-wraps keeps its current
    `xtr` in its own storage and builds the ring each time it starts a
    `MesaHost`.

    Three facts for a minter:

    - **A pass must fit a one-fragment proof.** The first-contact proof is
      `jam([%open-packet pass sender 1 receiver life])`. The kernel takes one
      fragment only (`+al-take-proof`:
      `?> =(1 (div (add tob.data 1.023) 1.024))`), and `admission::encode`
      builds none over `MAX_PROOF` = 1,024 bytes: `new MesaPeer` throws
      `internal: proof: Limit`. The proof costs the pass's bits plus 437 bits
      when both names are 128 bits wide, and up to ten bits fewer for narrower
      names. So whatever the names, every pass of 969 bytes fits, and a
      970-byte pass fits when its last byte is at most `0x07`. A pass that
      ends in a `0x01` byte can therefore always be 970 bytes. Gate D (`tail`)
      measured that against a live ship: 970 bytes with a 128-bit guest name,
      and 971 with two 125-bit names. The proof page at the ceiling is a
      1,208-byte datagram.
    - **Names whose default sponsor is a galaxy are not filtered.** Ames
      drops a comet whose default sponsor, the low 16 bits of its name, is
      below 256, before it asks any provider (`+al-take-proof` wants a star
      or a comet). Such a name ends in a word whose first syllable is `doz`.
      It is one seed in 256. `generateIdentity` and `identityFromRing` return
      it like any other, so a minter must draw another seed. The demo page
      does not, and neither does `openIdentity`.
    - **A host learns new evidence only when it asks.** A ship that already
      holds the comet at this life keeps its flows when the guest comes back
      with a re-wrapped ring, and keeps the pass it admitted. It reads the
      proof page again only when it needs an attestation, for example after
      its provider withdraws its vouch (`%snob-notice`). It then gets the new
      pass, and its provider must accept that one (Gate D, `rewrap`).

    Native tests: `crates/mesa-wasm/tests/tail.rs`.

Builder functions in `mesa_wasm::identity` (pure Rust, natively testable):

```rust
pub fn domain_dat(domain: &str) -> Result<Vec<u8>, Error>;           // atom bytes of mat(cord)
pub fn build_pass(genesis: &[u8; 32], live: &[u8; 32], dat: &[u8], xtr: &[u8]) -> Result<Vec<u8>, Error>;
pub fn build_ring(seed: &[u8; 32], genesis: &[u8; 32], dat: &[u8], xtr: &[u8]) -> Result<Vec<u8>, Error>;
pub fn generate(seed: &[u8; 32], domain: &str) -> Result<Identity, Error>;
pub fn from_ring(ring: &[u8], domain: &str) -> Result<Identity, Error>;  // enforces §4.6 before building a pass
pub struct Identity { pub ring: Vec<u8>, pub pass: Vec<u8>, pub ship: u128, pub live: [u8; 32], pub domain: String }
```

`dat` and `xtr` arguments are minimal little-endian atom bytes.

## 5. The wasm module

### 5.1 Rust layout

```text
crates/mesa-wasm/src/lib.rs       re-exports; panic hook installer
crates/mesa-wasm/src/identity.rs  §4
crates/mesa-wasm/src/peer.rs      Peer: pure, sans-IO, natively tested
crates/mesa-wasm/src/effect.rs    Effect enum (Rust) and record shapes
crates/mesa-wasm/src/bindings.rs  #[wasm_bindgen] wrappers only; no logic
crates/mesa-wasm/tests/*.rs       native tests (§9 gate A)
crates/mesa-wasm/tests-js/smoke.mjs  node smoke test of the built package
```

The bindings are thin. All logic lives in `Peer`, and `cargo test` exercises
`Peer` natively.

`Peer` owns these parts:

- `session: Session`. Its engine is built as in `mesa-peer.rs` lines 27–79,
  except for the constructor. The local key is handle 1, the remote handle 2.
  `SignedPublic::new(..).mesa_v1({local: beam_prefix(local), remote: beam_prefix(remote)})`.
  The engine is built with `Engine::with_policy(Config::mesa_v1(), .., policy)`,
  never `Engine::new` (§1.10), with this policy:

  ```rust
  TransferPolicy {
      recovery: RecoveryPolicy { max_attempts: cfg.max_attempts },
      timers: TimerPolicy {
          read_timeout: cfg.timeout_ms,
          retry: RetryTimer::Exponential { initial: cfg.retry_ms, maximum: cfg.retry_max_ms },
      },
      congestion: CongestionPolicy::Aimd { initial: 2, maximum: cfg.window_max },
  }
  ```

  Then `InstallPeer(remote)` and
  `ReplaceAttachment{peer: remote, expected_generation: 0, generation: 1, attached: true}`.
  `SetAttachment` is never used (§1.11). Before `Session::new`, the engine
  runs `BindBuffer` of
  `admission::encode(Open{pass, sender: local, sender_life, receiver: remote, receiver_life})`
  at `path::proof(remote, remote_life)` with `Access::Public`.
- `reader: Engine<SignedPublic>`. This second engine has the same keys,
  config, peer and attachment generation, with both namespaces installed
  through `install_namespace`. It serves public gage reads, which `Session`
  lacks. This replaces any edit to `mesa-urbit`. Its policy is the same
  except `congestion: CongestionPolicy::Fixed { window: cfg.reader_window }`
  (default 4). That keeps the two controllers on one lossy path bounded
  together by `window_max + reader_window` interests.
- `flow::Node`, inside the session. It is built with
  `State::empty(epoch, cfg.bone)`, or with
  `Node::restore(Config::default(), checkpoint, &epoch, incarnation)`.
- `pending: Option<Token>`, the one outstanding flow proposal.
- `outbox: VecDeque<(String /*tag*/, Buffer)>`, the application plea queue for
  the forward flow `f = Flow{bone: cfg.bone, backward: false}`, capped at 64.
  `sendPlea` only appends here. See "Plea pump" below.
- `deferred: VecDeque<flow::Event>`, capped at 64. Host `decide` commands that
  arrive while a proposal is pending wait here. JavaScript never sees `Busy`.
- `offered: BTreeMap<Id, (Kind, Buffer)>`. Deliveries wait here until they are
  decided, so the accepted bytes can travel inside the commit record.
- `last_now: u64`. Inputs are clamped so they never go backwards, and
  `AdvanceTo` always precedes `Receive`.
- `generation: u64`, starting at 1. Every `receive` is routed with
  `Attachment(generation)`.
- `recover_at: Option<u64>` and `recover_backoff: u64` (1 s, doubling to 30 s,
  reset to 1 s whenever a Settlement or Accept commits).
- `buffered: Vec<Effect>`, effects produced outside a method call (the
  construction-time `recover()`). Every method returns these first.

**Start.** Right after `Session::new`, for a fresh start and a restore alike,
`Peer` calls `session.recover()` and puts its effects in `buffered`. The host
calls `tick(now)` immediately after construction to collect them. Without this
a restored checkpoint that holds an outbox (B4 `enqueue:after_persist`) is never
transmitted again (§1.9).

**Plea pump.** At the end of every method, after all other work, `Peer` runs
the pump until it makes no progress:

1. If `pending` is `Some` or `deferred` is non-empty, stop.
2. If `outbox` is empty, stop.
3. If `state.is_closed(f)`, drain `outbox` into `settled` effects with
   `ok: false`, `text: "flow closed"` and their tags, and stop.
4. If `state.flow(f)` is `None`, step `Admit(f)`. That proposes the
   `{"type":"open"}` commit. Stop; the pump runs again after its `confirm`.
5. If `state.flow(f).outbox` is `Some`, stop. The pump runs again after the
   Settlement commit clears it.
6. Pop the front `(tag, bytes)` and step `Enqueue{flow: f, kind: Plea, bytes}`.
   The resulting `commit` carries `{"type":"enqueued","id":..,"tag":..}` with
   the plea bytes in `payload`.

Because the pump issues `Enqueue` only when no proposal is pending and the
flow's single outbox slot is free, `UnknownFlow`, `Busy` and `Backpressure`
cannot occur for well-formed input. If they do occur, that is a bug: `Peer`
returns it as a `log` effect and leaves the plea at the front of `outbox`.
`sendPlea` throws only when `outbox` already holds 64 entries, when the flow is
closed, or when the plea is too large to encode (`Session::command` checks
this before proposing, so it is checked in `sendPlea` with the same
`gage::encode_plea` bound).

Entries in `outbox` are volatile. They are lost if the page dies before their
`enqueued` record is durable. The tag in that record lets the host reconcile
after a restart: a tag with no durable `enqueued` record was never sent and
must be re-issued by the application if it still wants it.

**Stalls.** `Action::Stalled{path, reason}` from the session becomes a
`stalled` effect with `text` set to the reason, and sets
`recover_at = now + recover_backoff`. `deadline()` includes `recover_at`. When
a method finds `now >= recover_at`, it clears `recover_at`, doubles the
backoff, and calls `session.recover()`. Because `recover()` is idempotent
(§1.9), calling it while work is still outstanding re-issues nothing twice.
This is what spec/11 means by "a fresh lane restores stalled work": a WebSocket
gap longer than the read deadline, or a throttled background tab, no longer
wedges a flow until reload. Failed public reads in the reader engine become
`read` effects with `ok: false`; the host decides whether to retry them.

**Reconnect.** `reconnected(now)` does these steps in this order:

1. `session.replace_attachment({peer, expected_generation: g, generation: g+1, attached: true})`
   and the same `ReplaceAttachment` on the reader engine. Set `g = g+1`.
2. Advance due timers to `now`.
3. Call `session.recover()`.

The gate change comes first so that no retry approved under the old stamp is
handed to the new socket (the `SendGate` rule). More generally, if any call
changes the send gate, `Peer` discards every `send` effect it collected
earlier in that call and counts them in `status()`. Generations are never
reused.

The route is never detached while the WebSocket is down. Spec/09 allows that,
and it would stop the engine spending attempts during the gap, but with no
attachment `Engine` refuses new reads and `SendPage` with `NoRoute` (§1.11).
`Session` would then fail mid-command, for example while it translates the
`Receipt` that follows a committed Accept. Instead the host drops sends while
the socket is closed (loss), the read deadline bounds the wasted attempts, and
the stall recovery above restores the work once the socket is back.

**Receive demultiplexing.** Each inbound packet is routed in this order:

1. `identity_control::decode`. A `Keys` control from the remote to us gets a
   reply: a `send` effect carrying
   `identity_control::encode(Open{.., receiver_life: 1}, key)`. Any other
   control is logged and dropped. The client never sends an unsolicited proof
   or `Open` first; this is the doc/22 ordering trap.
2. `mesa_wire::mesa_v1::decode(bytes, Checksum::VereBytes, Limits::DATAGRAM)`.
   A `Page` whose `name.path` starts with `publ/` goes to the reader engine.
3. Everything else goes to `Session::receive(Attachment(generation), bytes)`.
   That includes the ship's peek for our proof, which the session's core
   serves.

Errors from steps 2 and 3 become `log` effects, for example `Coordinate` for
Urbit's Gall control bone 0. They are never thrown.

**Sends.** Every `Action::Send(FencedPacket)` from the session or the reader is
submitted at once. `packet.submit(|_, _, buf| out.push(Effect::Send(buf.to_vec())))`
checks the fence, and a stale packet becomes a `log` effect. Nothing calls back
into an engine inside the closure, because the `SendGate` mutex is held there.

### 5.2 JS-facing API

The bindings produce this shape (shown as TypeScript; wasm-bindgen generates
the `.d.ts`):

```ts
export function generateIdentity(seed: Uint8Array /*32*/, domain: string): Identity;
export function identityFromRing(ring: Uint8Array, domain: string): Identity;
// The bytes inside a public page an Urbit agent published as
// noun+[%octs width dat]: a read of such a %grow returns
// jam([%noun %octs width dat]). Throws on any other page (another mark, not
// %octs, dat wider than width, not one jam, over 1 MiB).
export function decodePublicBytes(page: Uint8Array): Uint8Array;

export class Identity {
  readonly ship: string;        // @p, e.g. "~sampel-...--...", from path::ship
  readonly ring: Uint8Array;    // SECRET: persist, never log
  readonly pass: Uint8Array;    // public
  readonly liveKey: string;     // 64 hex chars
  readonly domain: string;
}

export class MesaPeer {
  // Fresh start (checkpoint undefined) or restore (checkpoint = last committed bytes).
  constructor(config: string /*JSON, §5.3*/, ring: Uint8Array,
              checkpoint: Uint8Array | undefined,
              incarnation: Uint8Array /*16 random bytes, not all zero*/, now: number);
  readonly ship: string;
  readonly remote: string;
  tick(now: number): Effect[];                         // advance due timers
  receive(bytes: Uint8Array, now: number): Effect[];   // one WS binary message
  sendPlea(bytes: Uint8Array, tag: string /*1..64 chars, host-chosen*/, now: number): Effect[]; // append to the plea outbox (§5.1)
  decide(id: string, accept: boolean, now: number): Effect[];  // answer a "deliver" effect
  confirm(token: string, now: number): Effect[];       // after the "commit" is durable
  readPublic(id: number, path: string, now: number): Effect[]; // host-chosen read id
  reconnected(now: number): Effect[];                  // new WebSocket: new attachment generation (§5.1)
  deadline(): number | undefined;                      // min(session timer, reader timer, recover_at), ms
  checkpoint(): Uint8Array;                            // last COMMITTED ordered::State JSON; opaque
  status(): string;                                    // JSON diagnostics; ids as strings, no u128 numbers (see below)
  free(): void;
}

export class Effect {
  readonly kind: "send" | "commit" | "deliver" | "settled" | "read" | "stalled" | "log";
  readonly bytes?: Uint8Array;   // send: pact; commit: checkpoint; deliver: message; read: value
  readonly payload?: Uint8Array; // commit with an "accepted" record: the accepted message bytes
  readonly id?: string;          // flow message id "bone/f|b/sequence", or read id as decimal
  readonly tag?: string;         // settled, only for a plea dropped unsent because the flow closed
  readonly token?: string;       // commit: opaque "incarnation:revision"
  readonly revision?: number;    // commit
  readonly baseRevision?: number;// commit
  readonly record?: string;      // commit: JSON, see below
  readonly messageKind?: string; // deliver: "plea" | "boon"; only a plea can be rejected
  readonly ok?: boolean;         // settled: ack vs nack; read: success
  readonly text?: string;        // log, settled explanation summary, read failure reason, stall reason
}
```

Commit `record` values are JSON objects with string ids only:

- `{"type":"enqueued","id":"4/f/1","tag":"..."}`, with the plea bytes in
  `payload`. Enqueued records appear in `sendPlea` call order.
- `{"type":"accepted","id":"4/b/1","kind":"plea"}`, with the message in
  `payload`.
- `{"type":"rejected","id":".."}`
- `{"type":"settlement","id":"4/f/1","ok":true}`. The host maps the id to its
  tag through the `enqueued` record, which survives restarts; the checkpoint
  does not hold tags.
- `{"type":"open"}`, `{"type":"close"}`, `{"type":"other"}`

API rules:

1. **Errors.** Methods throw `Error` only on API misuse: bad config, wrong ring
   or domain, an unknown token or delivery id, a full plea outbox or deferred
   queue (64 each), a plea on a closed flow, an oversize plea, or a zero
   incarnation. Protocol trouble becomes a `log` or `stalled` effect.
2. **Clock.** `now` is milliseconds as a JS number, converted with `floor`.
   Values that go backwards are clamped. Every method that takes `now`
   advances due timers before it does anything else.
3. **Sends, two passes.** The host handles each returned batch in two passes.
   First it sends every `send` effect, in order, synchronously, in the same JS
   task as the call that returned them. That keeps the fence check (§5.1) and
   the actual send together. Then it handles `commit`, `deliver` and the rest
   in order. Sending ahead of a commit in the same batch is safe, because the
   library holds the `Transmit` and `Receipt` of a proposal until it is
   `Committed`; the sends in a batch never depend on the commit in it. If the
   WebSocket is not open, or `ws.bufferedAmount` exceeds 64 KiB, the host drops
   the send and counts it; that is loss, and retries cover it. The
   `bufferedAmount` bound turns a stalled TCP leg into visible loss, which the
   AIMD controller reacts to, instead of an unbounded browser-side queue
   (spec/07: TCP backpressure alone is not a replacement).
4. **Commits.** A `commit` effect must be persisted atomically: checkpoint,
   revision and record (plus payload) in one transaction. The transaction
   CAS-checks that the stored revision equals `baseRevision`. Only after the
   write succeeds does the host call `confirm(token)`. If the write fails or
   its outcome is uncertain, the host must not confirm. It discards the
   instance and restores from storage.
5. **Deliveries.** Every `deliver` gets exactly one `decide`. Only a plea can
   be rejected. FLOW refuses a rejected boon and keeps its single delivery
   slot, which would block every later inbound message on every flow, so
   `decide` accepts a boon whatever `accept` says (and logs that). The
   `deliver` effect names its `messageKind`; `MesaHost` asks its `decide`
   callback only about pleas. A delivery is
   still a proposal (spec/11), so the host's `decide` callback must be free of
   side effects: it only answers accept or reject. The application acts on a
   message only after the `accepted` commit is durable, when `MesaHost` emits
   `onEvent({type: "accepted", ...})`. The demo accepts everything, and its
   received list reads from stored records.
6. **Restore.** A restore needs a new random incarnation every time. Never
   reuse one across reloads, tabs or processes.
7. **Panics.** A Rust panic traps the instance. The panic hook, ten lines in
   `lib.rs` installed at first construction, calls an imported
   `console.error` through `wasm-bindgen` with the message. The host treats
   any `WebAssembly.RuntimeError` as poison. It stops using the module and
   reloads: the page in a browser, the process in node. It then restores from
   storage. A trap inside a `&mut self` method can leave `wasm-bindgen`'s
   borrow flag set, so every later call on that object throws ("recursive use
   of an object"). `MesaHost` therefore poisons every host on the trapped
   module, refuses to start a new one on it, and answers `status()` from host
   counters only once poisoned.

`status()` returns at least: the attachment generation; plea outbox depth;
whether a proposal is pending; `recover_at` and the stall count; the count of
sends discarded by gate changes; and, for each engine,
`core().transfer_state(remote)` (`window`, `in_flight`, `queued`) plus
`window_min`, `window_peak` and `window_decreases`. Those last three are sampled
after every call, so a test can see AIMD react to loss even if the window has
recovered by the time it looks.

### 5.3 Peer config (JSON string)

```json
{
  "domain": "mesa-test",
  "local_life": 1,
  "remote": { "ship": "~...", "life": 1, "rift": 0, "key": "<64 hex>", "domain": "mesa-test" },
  "agent": "mesa-bytes",
  "bone": 4,
  "max_attempts": 30,
  "retry_ms": 100,
  "retry_max_ms": 1000,
  "timeout_ms": 6000,
  "window_max": 16,
  "reader_window": 4
}
```

The config is parsed with `serde(deny_unknown_fields)`. All identifiers are
`@p` strings or hex, so the config contains no u128 numbers. The local rift is
0. `agent` must match on both sides: an inbound plea for another agent gives
`Unsupported`. Use `mesa-bytes` against `mesa-peer` and `crash-probe` against
the phase-6 Urbit fixture. The defaults of 30 attempts and a 6 s timeout come
from the phase-6 first-contact runs; the library defaults of 4 attempts and
2 s expire before the ship's verifier finishes. With exponential retry from
100 ms to 1 s, about nine attempts fit in 6 s, so `timeout_ms` is the binding
limit and `max_attempts` is a ceiling. Stall recovery (§5.1) re-issues a read
that hits the deadline. `window_max` must be at most 16.

### 5.4 JS host loop (`web/mesa-host.js`)

The host loop is a single ES module with no dependencies. It runs unchanged in
Chromium and in node ≥ 22: it uses only `WebSocket`, `performance.now`,
`crypto.getRandomValues` and `setTimeout`. The demo and both end-to-end
harnesses import it.

The wasm package is built with `--target web`. Its default `init()` fetches
`new URL('mesa_wasm_bg.wasm', import.meta.url)`, which works in a browser but
fails in node, whose `fetch` rejects `file:` URLs (checked with node v23.10.0:
`init failed: fetch failed`). Node callers (`smoke.mjs`, the Gate B harness)
therefore call
`initSync({ module: fs.readFileSync(pkg + "/mesa_wasm_bg.wasm") })`. Browser
callers call `await init()`. `MesaHost` takes the initialized module as its
`wasm` argument, so only the loaders differ.

```js
// Takes the per-origin lock, then loads or creates the one identity. Holds the
// lock for the page's lifetime. Rejects if another tab holds it.
export async function openIdentity({ wasm, store, domain, create /* () => "generate" | envelope */ })

export class MesaHost {
  constructor({ wasm, store, identity, relayUrl, to, config, onEvent, decide = () => true })
  async start()            // checkpoint → new MesaPeer → tick → connect
  sendPlea(bytes, tag)     // mailbox; returns a Promise that resolves with {id}
                           // once the plea's "enqueued" record is durable
  readPublic(path)         // mailbox; returns read id
  status()                 // peer.status() plus host counters; host counters only once poisoned
  stop()                   // resolves once the input in progress (and its
                           // commit write) is done; nothing is persisted after
}
```

One page may run several `MesaHost`s, one per remote, sharing one identity
(§11.4). The demo runs at most two: the session remote and a publisher for
public reads. Never two on one world: `start()` refuses a world key another
host on the same store is running, until that host's `stop()` resolves.

The host has these duties:

1. **Mailbox.** All inputs enter one FIFO: WebSocket messages, the timer, user
   commands, WebSocket open and close. The FIFO is capped at 1024 inbound
   packets; extra packets are dropped as loss. One consumer processes one
   input at a time and awaits commit writes, so the peer is never re-entered
   while a commit is in flight.
2. **Clock.** `now = () => Math.floor(performance.now())`.
3. **Timer.** After every input, the host clears its single timer and arms it
   at `peer.deadline()`. When it fires, it posts `tick`. Right after
   constructing the peer, the host processes one `tick` before connecting, to
   collect the effects of the construction-time `recover()` (§5.1).
4. **Transport.** The host opens
   `new WebSocket(relayUrl + "?to=" + to, "mesa-pact.v1")` with
   `binaryType = "arraybuffer"`. On every open, the first included, it calls
   `peer.reconnected(now)`. The first lane is fresh too: sends made before it
   were dropped, and if the relay was unreachable at start the reads may
   already have stalled, with the recovery backoff grown. Waiting for
   `recover_at` would leave work idle for up to 30 s with a lane up. Any failed connect or close
   (including the relay's 503 when a fixed lane is still held) reconnects with
   backoff: 250 ms doubling, capped at 5 s. Do not wait for `close` after an
   `error`: node 23's WebSocket fires only `error` on a refused connect and
   stays `CONNECTING`. An `error` before `open` therefore counts as a failed
   connect, and a 10 s connect timeout cuts off a handshake that never
   finishes (Gate B scenario B8).
5. **Effects**, in the two passes of API rule 3:
   - Pass 1, `send`: `ws.send(bytes)` if the socket is open and
     `ws.bufferedAmount <= 65536`; otherwise count a drop.
   - Pass 2, in order:
     - `commit`: `await store.commit(...)`, then `peer.confirm`. A stopped
       host skips the write (as a crash before persisting would). After the
       write resolves, the host emits `onEvent` for an `accepted` record, and
       resolves the `sendPlea` promise whose tag matches an `enqueued` record.
     - `deliver`: `peer.decide(id, decide(bytes))`. `decide` must be free of
       side effects (API rule 5).
     - `settled`, `read`, `stalled` and `log`: `onEvent`.
6. **Incarnation.** 16 bytes from `crypto.getRandomValues`, redrawn if all
   zero, fresh on every construction.
7. **Single writer, identity first.** `openIdentity` takes
   `navigator.locks.request("mesa-web:identity", {ifAvailable: true}, ...)`
   before it loads or generates anything, and holds the lock until the page
   unloads. If the lock is unavailable, it refuses ("open in another tab").
   Locking by `@p` would not work, because the `@p` is unknown until the
   identity exists, and two fresh tabs could each mint one. With no stored
   identity, it generates one and awaits `saveIdentity`, which is add-only and
   fails if `"self"` exists. Only after that resolves may any `MesaHost`
   connect. Node harnesses run one process per identity instead of locking.
8. **Store interface.** Two implementations: `IndexedDbStore` in
   `web/mesa-host.js` for browsers, and `FileStore` in
   `tools/browser-e2e/fs-store.mjs`.

   ```js
   loadIdentity() -> envelope | null          // §4.7 envelope, parsed
   saveIdentity(envelope) -> Promise<void>    // add-only, strict; rejects if "self" exists
   loadWorld(key) -> {checkpoint: Uint8Array, revision: number} | null   // key = local + ">" + remote
   commit(key, {baseRevision, revision, checkpoint, record, payload}) -> Promise<void>  // CAS; resolves when durable
   records(key) -> Array   // enqueued, accepted and settlement records, for display and reconciliation
   exportBundle() / importBundle(bundle)      // item 10
   deleteAll({expect}) -> keys                // item 10; refuses if any world's revision differs from expect
   ```

   The IndexedDB layout is database `mesa-web` version 1, with three stores:
   `identity` (key `"self"`), `worlds` (key = world key) and `records`
   (auto-increment, indexed by world). `saveIdentity` is one `readwrite`
   transaction on `identity` using `add`, opened with
   `{durability: "strict"}`. A commit is one `readwrite` transaction over
   `worlds` and `records`, also `{durability: "strict"}`, and resolves on
   `oncomplete`.

   `FileStore` keeps checkpoint, revision and records for one world in one
   JSON file, so a commit is atomic. It writes the whole file to a temporary
   name, fsyncs it, renames it over the old file, then fsyncs the directory,
   as `mesa-peer.rs` `persist` does. The identity is a separate file, written
   the same way with exclusive create.
9. **Opacity.** Checkpoints are opaque `Uint8Array`s. Never run `JSON.parse`
   on them, because the u128 epoch ids would lose precision.
10. **Export and import move whole bundles.** Export writes
    `{"format":"libmesa-guest-bundle/v1","identity":<envelope>,"worlds":{<key>:{"checkpoint":"<hex>","revision":n,"records":[..]}}}`.
    The export is a snapshot. The page awaits `stop()` on every host first, so
    no commit lands after it, and `IndexedDbStore` reads the identity, worlds
    and records in one readonly transaction. After the user confirms the
    bundle is saved, the source deletes its identity and worlds with
    `deleteAll({expect})`, where `expect` holds the bundle's revisions. The
    check and the delete are one transaction. If a commit landed after the
    export (the user reconnected, say), the delete refuses and asks for a new
    export. Otherwise the commits since the export would be destroyed, and
    the mirror cleared with them, leaving the imported copy behind what the
    remote has acked. Import accepts only this bundle format, never a bare
    ring, and only into an origin with no stored identity. Item 11 explains
    why.
11. **Rollback detection.** After each durable commit the host mirrors
    `{world key: revision}` into `localStorage`. At start it refuses to run a
    world whose IndexedDB revision is lower than the mirror, and tells the
    user the store was rolled back.

Browser storage cannot give the rollback protection that specifications 16 and
17 assume. A user can clear IndexedDB, restore an old copy, import an old
bundle, or move the ring to another browser without its worlds. The flow epoch
is fixed (guest rift 0, no breach), so after any of these, `next_send` is
behind what the remote has accepted. The next plea reuses a sequence number
the remote already holds, and the remote answers from its stored outcomes
(`ordered.rs`: `sequence <= received` gives the cached `Receipt`). The browser
then reports `settled ok` for content the remote never delivered: silent loss.
Retransmits of old unsettled work can also deliver twice. Items 10 and 11
narrow this within one browser, and `navigator.locks` covers tabs, but nothing
covers two browsers or devices holding copies of one identity. This is accepted
for guests and must stay documented in the demo.

The peer runs on the main thread in the MVP. Moving it into a dedicated worker
is a later, mechanical change, because the host loop already serializes all
inputs.

## 6. The relay (`mesa-ws-relay`)

### 6.1 Command line

```text
mesa-ws-relay --listen 127.0.0.1:39300
              --allow 127.0.0.1:39320 [--allow 127.0.0.1:39320-39329 ...]   # at least one of --allow and
              [--allow-file /etc/mesa-relay/allow]                          # --allow-file; refuses to start without
              [--udp-bind 0.0.0.0] [--udp-ports 39310-39319] [--port-quarantine-secs 120]
              [--max-sessions 64] [--max-per-ip 8]
              [--handshake-secs 5] [--max-pending 128] [--max-pending-per-ip 16]
              [--ping-secs 20] [--idle-secs 21600] [--queue 256]
              [--rate-pps 200] [--rate-bytes 262144]
              [--global-rate-pps 5000] [--global-rate-bytes 5000000]
              [--allow-origin http://127.0.0.1:39330 ...]   # if set, Origin must match one
              [--any-origin]                                # explicit opt-out, see below
              [--trusted-proxy 127.0.0.1 ...]               # take the client IP from X-Forwarded-For
              [--trace]                                     # log every datagram (len, first 8 bytes)
              [--test-drop-every N]                         # tests only: drop every Nth datagram each way
```

Start-up refusals:

- neither `--allow` nor `--allow-file`
- an `--allow-file` that cannot be read, is not a regular file, is over
  1 MiB or 4,096 entries, or has a line that is not an entry
- an entry, from either source, that is unspecified, broadcast or multicast,
  or that overlaps `--listen` or `--udp-ports`
- neither `--allow-origin` nor `--any-origin`, when `--listen` is not loopback
  or `--trusted-proxy` is set. WebSockets are not bound by CORS, so without
  an Origin check any website could make its visitors' browsers open sessions
  and turn them into a distributed flooder of the allowlisted ships.
- `--max-pending` below `--max-sessions`

**`--allow-file` and SIGHUP.** The file holds one `A.B.C.D:PORT[-PORT]` per
line. Blank lines are skipped and `#` starts a comment. Its entries are added
to the `--allow` entries, which never change. A file with no entries is
accepted, so a relay can start before any host is listed; it then forwards
only to the `--allow` entries, or to nothing.

When `--allow-file` is given, `SIGHUP` reads the file again (without it,
SIGHUP keeps its default action). The handler is installed before the
`listen` line is printed.

- The new list is in force for new sessions at once.
- A session whose target is still listed is not touched: same session, same
  lane, same counters. Listing one more host disconnects nobody.
- A session whose target is no longer listed is closed with code 1008 and
  reason `allow`. The allowlist is the security boundary, so taking a host
  off it stops forwarding to that host.
- If the file cannot be read, parsed or accepted, the list in force stays as
  it was and one failed `allow` event is logged. Replace the file with a
  rename, not by writing it in place, so the relay never reads half of it.

The relay writes JSON lines to stdout, which tests assert on:

```text
{"event":"listen","addr":"127.0.0.1:39300"}
{"event":"open","session":1,"client":"127.0.0.1:52344","lane":"127.0.0.1:39310","to":"127.0.0.1:39320"}
{"event":"refuse","client":"127.0.0.1:52345","status":503,"reason":"per-ip|sessions|pending|ports|origin|allow|path|subprotocol|handshake-timeout"}
{"event":"dgram","session":1,"dir":"ws>udp|udp>ws","len":115,"head":"0011223344556677"}   # --trace only
{"event":"allow","source":"start|reload","ok":true,"entries":2}                             # --allow-file only
{"event":"allow","source":"reload","ok":false,"reason":"--allow-file /etc/mesa-relay/allow: allow file line 2: ..."}
{"event":"close","session":1,"reason":"client|idle|pong|text|oversize|error|shutdown|allow",
 "ws_in":12,"udp_out":11,"udp_in":9,"ws_out":9,
 "drops":{"shape":0,"size":1,"rate":0,"global_rate":0,"queue":0,"udp_send":0,"udp_refused":0,"test":0}}
```

### 6.2 Per-session behaviour

1. **Before the upgrade.** Each accepted TCP connection must first take a
   permit from a `tokio::sync::Semaphore` of `--max-pending` permits and from
   a per-IP pre-upgrade counter (`--max-pending-per-ip`). If either is
   exhausted, the relay drops the `TcpStream` at once. The whole
   `accept_hdr_async_with_config` call runs inside
   `tokio::time::timeout(--handshake-secs)`; on timeout the stream is
   dropped. The permit is released when the upgrade finishes or fails.
   Without this, a client that opens TCP connections and never completes an
   upgrade holds a task and a file descriptor each, without limit.
2. **Client address.** If the TCP peer is in `--trusted-proxy`, the client
   address is the right-most `X-Forwarded-For` entry that is not itself a
   trusted proxy. Otherwise `X-Forwarded-For` is ignored. `Forwarded` is not
   parsed; the proxy must set `X-Forwarded-For`. Per-IP caps, per-IP counters
   and logs use this address. The caps (`--max-per-ip`,
   `--max-pending-per-ip`) count an IPv4 client by its address and an IPv6
   client by its /64: one subscriber usually holds a whole /64, so counting
   single IPv6 addresses would make both caps unlimited. Logs keep the full
   address. Behind a reverse proxy without
   `--trusted-proxy`, every client has the proxy's address and the per-IP cap
   becomes a global cap.
3. **Handshake.** The relay checks the path `/mesa`, the subprotocol, the
   `to` allowlist, `Origin` (if `--allow-origin` is set), the global cap and
   the per-IP cap. Then it allocates a port (§3.4) and connects the UDP
   socket.
4. **Browser to UDP.** For each binary message:
   1. Size gate: 8..=1472.
   2. Shape gate: accept either a Mesa-v1 packet that passes the full
      `mesa_wire::mesa_v1::decode(bytes, Checksum::VereBytes, Limits::DATAGRAM)`,
      or an old-Ames identity control that passes
      `mesa_urbit::identity_control::decode`: header bits, mug checksum, no
      trailing zero byte, and comet-width sender and receiver.
   3. Per-session token bucket, then the global token bucket.
   4. `try_send`. `WouldBlock` drops the datagram (`udp_send`).
      `ConnectionRefused`, which a connected socket returns after an ICMP
      port-unreachable on macOS and Linux, is counted as `udp_refused`.

   Drops are counted, and the session is never closed for them.

   The shape gate keeps junk away from the ship and makes casual misuse
   harder. It is not the security boundary: any well-formed Mesa packet still
   passes, so the relay is still a tunnel to the allowlisted ports. **The
   `--allow` list is the security boundary.** Only list ships the relay is
   meant to front.
5. **UDP to browser.** The connected socket's source filter applies, plus the
   size gate; the relay applies no shape gate. A `recv` error of
   `ConnectionRefused` or `WouldBlock` is counted (`udp_refused`) and the loop
   continues. A target that is briefly down (a ship restart, `mesa-peer`
   starting after the browser) must not kill the session. The datagram goes
   into a bounded `mpsc` channel of `--queue` entries with `try_send`. A full
   channel drops the datagram. A writer task owns the WebSocket sink.
6. **Liveness.** The relay pings every `--ping-secs`. With no pong within two
   intervals it closes with reason `pong`. That is the liveness test. An idle
   guest whose tab answers pings keeps its session and its lane, because a
   lane change cuts ship-to-guest delivery until the guest's next poke
   (§1.7). `--idle-secs` (default 6 hours) only bounds sessions that answer
   pings but carry no traffic in either direction; it closes them with
   reason `idle` (code 1001). Only a datagram the relay actually forwards
   counts as traffic: one sent to the UDP socket, or one queued for the
   browser. A binary message that a gate drops (shape, size, rate) does not,
   or a client could hold a session slot for ever with a junk frame every
   few hours. Closing drops the socket and returns its port to
   the pool under quarantine (§3.4).
7. **A lane adapter, not a Mesa relay.** This relay is a per-session lane
   adapter. It is not a Mesa-layer relay, so it deliberately keeps no PIT and
   no per-identity registry, and it parses no names. This is a recorded
   deviation from spec/07's "Relays retain PIT state and expiration bounds".
   A PIT would block the ship's own peeks and pokes toward the guest, which
   have no matching interest. Its bounds are instead the per-session queue,
   the per-session and global rate buckets, the session and pre-upgrade caps,
   and pong expiry. Sharing one socket across browsers would need an
   unauthenticated `@p` claim registry, which would invite hijacking, so it
   is rejected.

### 6.3 Library layout

`lib.rs` exposes the pure pieces so they can be unit tested:

- `Config::parse(args)`, including every start-up refusal
- `Allow` (single addresses and port ranges), `parse_allow_file(text)`,
  `Config::load_allow()` (the `--allow` entries plus the file as it reads now)
- `shape_ok(&[u8]) -> Result<(), Drop>`
- `TokenBucket::take(now_ms, bytes)`
- `PortPool` (least-recently-freed, quarantine)
- `client_addr(peer, headers, trusted) -> IpAddr`
- `async fn run(config, shutdown)`
- `Relay::bind(config, log)`, `Relay::reload_handle() -> Reload`,
  `Reload::reload()` (re-read `--allow-file`), `Relay::serve(shutdown)`

`main.rs` parses arguments, binds, calls `Reload::reload` on SIGHUP when
`--allow-file` is given, and serves.

## 7. Demo page (`web/`)

```text
web/index.html       single page, no framework, production build
web/test.html        index.html plus test-hooks.js; test builds only
web/app.js           UI wiring; imports ./mesa-host.js and ./pkg/mesa_wasm.js
web/test-hooks.js    installs window.mesaTest; loaded only by test.html
web/mesa-host.js     §5.4 (shared with the e2e harness)
web/build.sh         wasm-pack build → web/pkg/; `build.sh dist <relay-origin>` copies only
                     production files (no test.html, no test-hooks.js) to $SCRATCH/dist
web/.gitignore       pkg/
```

The page has five panels:

1. **Identity.** "Generate guest", "Export bundle" and "Import bundle"
   (§5.4.10; no bare-ring import). Shows the `@p`, the live key and the
   domain. A stored identity loads automatically, under the identity lock.
2. **Connection.** Relay URL, `to` address, and the remote `@p`, life, key,
   domain and agent. Shows the WebSocket state, reconnect count, stall count,
   and the `status()` transfer window.
3. **Read.** A second, optional connection for a publisher: its own relay
   URL, `to`, remote `@p`, key and domain, and a public-read path field and
   button. It runs a second `MesaHost` with the same identity (§5.4). Shows
   byte length and a hex or UTF-8 preview. When the publisher `@p` is the
   session's own remote, no second host starts: two hosts on one world would
   be two writers on one flow state, and the ship's return lane would
   alternate between them. Reads then go through the session's own reader
   engine.
4. **Send.** A text or hex field and "Send plea".
5. **Log.** Every effect: sends, receives, commits, deliveries, settlements,
   stalls and drops, each with a timestamp. Received messages appear in their
   own list, read from stored `accepted` records.

**Query presets.** Every connection field can be preset from the query string
(`relay`, `to`, `ship`, `key`, `life`, `domain`, `agent`, and for the reader
`rrelay`, `rto`, `rship`, `rkey`, `rlife`, `rdomain`), so Playwright needs no
typing. `autostart=1` connects without a click only when no identity is stored,
or when the query's connection settings equal the stored settings of the last
session. Otherwise the page shows the settings and waits for a click. Without
that rule a crafted link could make the page connect a visitor's stored `@p` to
an attacker's relay with no interaction, revealing the visitor's IP and `@p`.
No query parameter ever carries key material.

**Content security.**

- `index.html` and `test.html` carry this meta CSP. `build.sh dist`
  substitutes the production relay origin for the loopback entry:

  ```text
  default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' ws://127.0.0.1:*;
  object-src 'none'; base-uri 'none'; form-action 'none'
  ```

  `'wasm-unsafe-eval'` is the narrowest source that permits
  `WebAssembly.instantiate`.
- Query values, remote message bytes, read values and log lines reach the DOM
  only through `textContent` or attribute setters. `innerHTML`,
  `insertAdjacentHTML`, `document.write` and `eval` do not appear in `web/`.
- `window.mesaTest` exists only when `test.html` is loaded. It offers
  `importBundle(json)`, `sendBytes(n, tag)`, `sendText(s, tag)`, `status()` and
  `records()`.
- Production hosting uses an origin dedicated to this client, never one
  shared with Eyre or other apps, because any script on the origin can read
  the stored ring (§4.8).

Serve the page with `node tools/browser-e2e/serve.mjs web 127.0.0.1:39330`,
which sets the `application/wasm` MIME type. `localhost` pages may open
`ws://`. A public `https://` deployment needs `wss://` through a TLS proxy in
front of the relay, with `--trusted-proxy` and `--allow-origin` set (§6.2).

## 8. Portability changes in existing crates

**None.** §1 explains why. Any builder who believes a change is needed must
follow these rules:

1. Stop and record the file, the reason, and a failing command that shows the
   need.
2. Gate the change with `#[cfg(target_arch = "wasm32")]` or a non-default
   feature.
3. Keep `cargo test --workspace` and `python3 tools/check-embedding-deps.py`
   green natively.
4. Add the change to this section.

The following are explicitly not portability changes and stay out of
existing crates:

- adding public reads to `Session` (handled by the `mesa-wasm` reader engine)
- a WebSocket `PacketIo`
- making `relay::Relay` speak Mesa-v1

## 9. Test plan and gates

Shorthand used below:

- `SCRATCH` is a scratch directory outside the repo (`MESA_E2E_SCRATCH`;
  `tools/test-browser.sh` defaults it to `$TMPDIR/libmesa-browser-e2e`).
- Each builder uses its own `CARGO_TARGET_DIR=$SCRATCH/target-<name>` to
  avoid build-lock contention.
  `tools/test-browser.sh` builds into `$SCRATCH/target-web` and
  `$SCRATCH/target-wasm`; `MESA_E2E_TARGET` and `MESA_E2E_WASM_TARGET` point
  it at other directories, for example one shared target directory on a
  machine short of disk.
- `npm install playwright` runs in `$SCRATCH/node` only, and harness scripts
  find it with `MESA_E2E_NODE_MODULES=$SCRATCH/node/node_modules`.

Ports are allocated as follows, all inside 39000–39999. Gates run serially.

| Use | Port(s) |
|---|---|
| Relay crate integration tests | 39100–39199, one fixed block per test |
| E2E relay S (session target) listen | 39300 |
| E2E relay P (publisher target) listen | 39301 |
| Relay S UDP lane (single-port pool) | 39310 |
| Relay P UDP lane (single-port pool) | 39311 |
| `mesa-peer` session counterpart | 39320 |
| `mesa-peer` public publisher | 39321 |
| Static demo server | 39330 |
| Live pier (stretch) Ames / HTTP | 39400 / 39401 |

**Lane determinism.** `mesa-peer`'s `UdpEndpoint` discards datagrams from any
source other than its configured `address`, so every end-to-end session must
reach a `mesa-peer` from a known lane. The harnesses therefore run two relays,
each with a single-port pool and no quarantine:

- relay S: `--listen 127.0.0.1:39300 --allow 127.0.0.1:39320 --udp-bind 127.0.0.1 --udp-ports 39310-39310 --port-quarantine-secs 0`
- relay P: `--listen 127.0.0.1:39301 --allow 127.0.0.1:39321 --udp-bind 127.0.0.1 --udp-ports 39311-39311 --port-quarantine-secs 0`

The session `mesa-peer`'s `address` for the browser is `127.0.0.1:39310`; the
publisher's is `127.0.0.1:39311`. A second concurrent session on the same relay
gets 503 and the host's backoff retries until the old session is gone. Before
any restart or reload, the harness also waits for the relay's `close` line for
the old session, with a 10 s deadline, so the order is not left to chance.

Pass criteria are effects, never exit codes alone. These are the `mesa-peer`
report JSON, relay `close` and `dgram` lines, `records` in the store,
`status()`, and DOM text. Each gate that tests a fix also states its teeth
check: revert the fix and watch the gate fail.

### Gate A: native and package (BUILDER-RELAY, BUILDER-WASM)

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
python3 tools/check-embedding-deps.py
cargo test -p mesa-wasm
cargo test -p mesa-ws-relay
cargo build --release --target wasm32-unknown-unknown -p mesa-wasm
~/.cargo/bin/wasm-pack build crates/mesa-wasm --release --target web --out-dir $SCRATCH/pkg
/opt/homebrew/bin/node crates/mesa-wasm/tests-js/smoke.mjs $SCRATCH/pkg
```

`smoke.mjs` loads the package with `initSync({module: fs.readFileSync(...)})`
(§5.4), never the default `init()`.

**`mesa-wasm` native tests:**

1. Identity, vectors: for every row of `vectors/crypto/suite-c.json`,
   `build_pass(genesis, live, dat, evidence)` and `build_ring(seed, genesis, dat, evidence)`
   are byte-equal to the row's `pass` and `ring`, and the derived name equals
   `name128`.
2. Identity, phase-6 fixtures: the three passes in
   `investigation/phase6/fixtures/mesa-test.hoon` (convert the `@ux`) are
   rebuilt byte-for-byte from their own keys plus `domain_dat("mesa-test")`,
   and each name equals the listed `@p`. This proves the `mesa-test` dat
   matches the pinned kernel's fixture.
3. `generate` returns comet-width names and a ring that passes
   `check_ring`. It is deterministic per seed. `from_ring(generate(s).ring)`
   round-trips.
4. Ring layout guard. A synthetic gw/release-style ring,
   `'C' | s[32] | c[32] | mat(dat) | xtr` with random seeds `s` and `c` and
   `dat = mat(%gw-btc)`, is rejected by `from_ring(.., "gw-btc")`, and the
   error text contains no hex of `c`. Teeth: remove the §4.6 genesis check and
   the test must fail.
5. Two `Peer`s on an in-memory wire. Model the harness on
   `crates/mesa-urbit/tests/session.rs`. Cover:
   - plea 24 B and 16,000 B A→B
   - plea 4,100 B B→A
   - a nack via `decide(false)`, giving a settlement with `ok:false`
   - injected loss of every 3rd packet
   - `decide` issued while a proposal is pending is deferred, not `Busy`
   - a boon the host rejects is accepted anyway; the `deliver` effect says
     `boon`, and a later plea is still offered (in-crate test in `peer.rs`).
     Teeth: pass `accept` through for boons, and the boon never settles
   - a remote cork: a `sendPlea` on the closed flow throws, and pleas still
     in the outbox settle `ok: false` with their tags. Teeth: skip the drain
   - a full deferred-decision queue makes `decide` throw and leaves the offer
     open. Teeth: drop the cap check
   - `confirm` with a wrong incarnation or revision while a proposal is
     pending throws. Teeth: accept any token while one is pending
   - a `now` that goes backwards yields no timer `log`. Teeth: remove the clamp
6. Plea outbox. On a fresh world (no `Admit` yet), three `sendPlea` calls back
   to back on one bone, with no `confirm` in between, all succeed. They
   produce one `open` commit, then three `enqueued` commits whose `payload`s
   are the three pleas, and three `ok` settlements in call order. B gets three
   effects in order. Teeth: make the pump issue `Enqueue` without waiting for
   the outbox slot, and the test must fail (`Backpressure`); skip the `Admit`
   step, and it must fail (`UnknownFlow`).
7. Restart. Drop the A peer after it emits the `enqueued` commit and before
   `confirm`. Restore from the previous checkpoint with a new incarnation and
   re-issue the plea with **different** bytes. Separately, drop it after
   persisting the commit but before `confirm`, and restore from the new
   checkpoint. In every case: B gets exactly one effect, A exactly one
   settlement, and B's delivered bytes equal the `payload` of A's durable
   `enqueued` record. Teeth: confirming before "persist" in the test harness
   must break the bytes-equality check (B delivers the first bytes, while A's
   durable record holds the second). Also teeth for §5.1 Start: remove the
   construction-time `recover()`, and the after-persist case must fail (the
   plea is never sent).
8. Stall recovery. Drop every packet for longer than `timeout_ms`, so the
   plea's read stalls; check one `stalled` effect. Then "reconnect" (call
   `reconnected`, stop dropping). The plea settles exactly once and B gets one
   effect. Teeth: remove the `recover_at` path and the test must time out.
   The schedule is pinned too: with every packet dropped, successive stalls
   wait 1, 2, 4, 8, 16, 30 and 30 s; the settlement once the path heals
   resets the wait to 1 s. `Recovery` unit tests pin that a later stall never
   delays a pending recovery. Teeth: remove the doubling, the reset in
   `confirm`, or use `max` instead of `min`.
9. Reconnect fence. Arrange a retry due at the moment of `reconnected(now)`.
   Every `send` effect returned by that call must pass
   `FencedPacket::submit` under the new generation, which the test checks by
   recording the stamp in the submit closure. Teeth: swap steps 1 and 2 of
   §5.1 Reconnect, and the test must fail.
10. Adaptive policy. With every 5th packet dropped during a 16,000 B plea,
    `status()` shows `window_decreases > 0` for the session engine and the
    reader engine's window never exceeds `reader_window`. Teeth: build with
    `Engine::new` and `window_decreases` stays 0.
11. Rollback hazard, pinned. A sends and settles plea X. A is then rebuilt
    from a fresh world with the same ring and sends plea Y. The test asserts
    the documented failure: A reports `settled ok` for Y while B delivered
    only X. This test exists so the §5.4 warning stays true; if the library
    ever changes this, the test and the warning change together.
12. Public read. A reader engine reads 24 B and 4,115 B objects that the other
    side's core publishes, with the `Page` routed by the `publ/` demux.
    Meanwhile the session's own proof peek is still served (B reads A's
    `path::proof`). A read after two reconnects also succeeds. Teeth: skip
    the reader's `ReplaceAttachment`, and its pages are dropped.
13. Identity control. A `Keys` control from the remote yields one `send` of an
    `Open` with `receiver_life` 1. A `Keys` control from a third party yields
    only `log`.
14. Determinism.
    `cargo run -p mesa-wasm --example script` prints the SHA-256 of every sent
    pact in a fixed exchange with a fixed seed and incarnations. `smoke.mjs`
    must print the same digest from the wasm build.
15. Tails and evidence (`tests/tail.rs`, §4.11). A ring with
    `dat = mat(%cheap)|mat(1)|mat(provider)|mat(subject)` and 86 bytes of
    evidence imports with its tail and evidence intact; the name changes with
    the tail and not with the evidence. A guest with the widest such tail and
    a 704-byte pass, in domain `cheap`, exchanges pleas both ways with a
    `mesa-test` peer, serves the whole pass on its proof page and in its
    `Keys` reply, and that reply screens under `cheap` and not under
    `mesa-test`.
16. One-fragment ceiling. Walking the pass size up from 704 bytes, the last
    size with a peer is the one whose proof is exactly 1,024 bytes (970 for
    the test's two 128-bit names), the next size has none (`proof: Limit`),
    and the largest one still exchanges a plea.
17. Re-wrapped ring. A settles a plea each way with B, crashes, and restarts
    with the same seed and `dat` around other evidence. The checkpoint
    restores at the same revision, the next plea each way is number 2 on the
    same flows, nothing is delivered twice, and the proof page now serves the
    new pass. Control: the same checkpoint under a ring with another `dat`
    is refused.
18. `decode_public_bytes` (`tests/public.rs`). Fixed pages, one of them
    `(jam [%noun %octs 4 0x201])` as vere prints it, decode to their bytes
    with high zero bytes kept. Another mark, another tag, a `dat` wider than
    its width, a bare atom, raw bytes, a truncated page and a page over 1 MiB
    are refused. Teeth: return the atom without its width, and the
    zero-byte case fails.

**`mesa-ws-relay` tests:**

- Unit tests:
  - argument parsing, and every start-up refusal in §6.1
  - allow ranges
  - the shape gate:
    - accepts real Mesa-v1 peek and poke bytes, and a real identity control
      built with `mesa_urbit::identity_control::{keys, encode}`
    - rejects random bytes and libmesa-exp-v2 headers
    - rejects a Mesa-v1 packet with one checksum bit flipped, and an
      identity control with a valid 4-byte prefix but a bad mug. Teeth: go
      back to the prefix-only check, and these must fail.
  - token buckets, per-session and global
  - port pool: least-recently-freed order, and a freed port is not handed
    out again before the quarantine expires
  - `client_addr`: two different `X-Forwarded-For` values from a trusted
    proxy give two addresses; `X-Forwarded-For` from an untrusted peer is
    ignored
- Integration tests in `tests/relay.rs`. Each uses the relay in-process on
  its own port block, a tokio-tungstenite client and a std UDP echo:
  - 1, 1000 and 1472 byte pacts round-trip byte-identical
  - 1473 bytes closes the session (oversize) and nothing reaches UDP
  - a 7-byte message is dropped (size)
  - a text frame closes with 1003
  - a target that is not allowlisted gets 403; a missing subprotocol gets
    400; with `--allow-origin` set, a wrong `Origin` gets 403
  - two sessions get distinct lanes, and each one's echo returns only to it
  - session cap 503; the (N+1)th session from one client address gets 503
  - two sessions from one trusted proxy with different `X-Forwarded-For`
    values count against separate per-IP caps
  - a raw `TcpStream` that sends nothing is closed after `--handshake-secs`;
    with `--max-pending N`, the (N+1)th silent connection is closed at once
  - anti-hijack: a third UDP socket sends to the session's lane address; the
    WebSocket client receives nothing and `udp_in` is unchanged. Teeth:
    replace `connect()` + `send` with unconnected `send_to`, and the test
    must fail.
  - refused target: open a session to an allowlisted port with no listener,
    send, see `udp_refused > 0` and the session still open; then start the
    echo and see round-trips succeed
  - a client that answers pings but sends nothing is not closed before
    `--idle-secs` (set to 3 s in the test, with `--ping-secs 1`); a client
    that stops answering pings is closed with `pong`
  - a client that answers pings and sends a junk frame every 300 ms is
    still closed as `idle`, while one sending real pacts stays open
  - with `--max-per-ip 1` behind a trusted proxy, a second IPv6 address in the
    same /64 gets 503 `per-ip` and an address in another /64 is admitted
  - quarantine end to end: `--udp-ports X-X --port-quarantine-secs 2`; after
    a close, a new session gets 503 `ports` at once and at 1.2 s, then
    succeeds on the same port after 2 s
  - `--rate-pps 5`: of 20 pacts sent at once, 5 or 6 reach UDP and the rest
    count as `drops.rate`; `--global-rate-pps 6`: two sessions of 10 pacts
    each forward 6 or 7 together, and both count `drops.global_rate`
  - `--max-pending-per-ip 1`: a second silent connection from one address is
    closed at once while the global `--max-pending` still has room
  - queue overflow: `--queue 1`, a high `--rate-pps`, and a client that stops
    reading; the echo source sends until `drops.queue > 0`, with a 10 s
    deadline. The stalled client sets a small `SO_RCVBUF` through a std socket
    converted with `TcpStream::from_std`, so loopback buffers do not absorb
    the traffic.
  - `--test-drop-every 2` drops exactly half
  - `--trace` prints one `dgram` line per datagram with the right `len`
  - `--allow-file` and reload: with host A in the file, a session to A
    round-trips and B gets 403. Rewriting the file changes nothing until
    `Reload::reload()`; after it B is admitted and the session to A is the
    same open session. A file that does not parse, and a missing file, leave
    the list in force. Taking A off the file closes A's session with 1008
    and reason `allow`, leaves B's alone, and makes B the default target.
    Teeth: skip the swap in `reload` and B is still refused; skip the
    re-check in the session and A's session stays open.
  - the binary and a real `SIGHUP`: the file is read again, the open session
    survives, the new target is admitted, a broken file logs one failed
    `allow` event, and `SIGTERM` still exits 0. Teeth: without the handler
    the process dies on the signal.

  Unit tests cover the file's syntax, the entry cap, and that file entries
  pass the same refusals as `--allow` entries.

  Teeth: removing the shape gate must fail the random-bytes test.

### Gate B: node end to end (BUILDER-WEB, `tools/browser-e2e/run-node.sh`)

The script:

1. builds `mesa-peer` (`cargo build --release -p mesa-urbit --bin mesa-peer`),
   the relay and the wasm package
2. generates three identities in node with `generateIdentity` from fixed
   seeds: browser, session peer, publisher
3. writes the `mesa-peer` configs: the session peer on 39320 with the browser
   at `127.0.0.1:39310`, and the publisher (non-session mode, §1.13) on
   39321 with the browser at `127.0.0.1:39311`
4. starts relays S and P as listed above

The browser side is a node process running `web/mesa-host.js` with
`FileStore` in `$SCRATCH/e2e/<scenario>/`, loaded with `initSync`. Each
session `mesa-peer` runs with `domain: mesa-test`, `agent: mesa-bytes`, 30
attempts, `retry_ms` 100, `timeout_ms` 6000, and a `duration_ms` long enough
for the scenario. The harness asserts on its report.

| Scenario | Pass condition |
|---|---|
| B1 browser → peer | Pleas of 24 B and 16,000 B, sent back to back without waiting. The report `effects` hold both exact hex payloads once each, in order. The browser has two `settlement ok` records, and each `enqueued` record's `payload` equals its plea. The 16,000 B plea needs about 16 fragments of 1,024 B, so fragmentation is covered |
| B2 peer → browser | `mesa-peer` `send` of 4,100 B. The browser `records` hold one `accepted` record with exact bytes, and `onEvent("accepted")` fired after the record was durable. The report has one settlement |
| B3 public read | A second `MesaHost`, with the same browser identity, whose remote is the publisher, through relay P. The publisher binds 24 B and 4,115 B at `publ/1/g/x/1/mesa-bytes//1/...` paths. The browser `read` effects return exact bytes |
| B4 restart | The browser process starts with `MESA_E2E_CRASH=enqueue:after_persist` and SIGKILLs itself after the enqueue commit is durable and before `confirm`. The harness waits for relay S's `close` line, then restarts the process from `FileStore` with a new incarnation. The report has exactly one effect, and the browser has exactly one settlement. Repeat with `accept:after_persist` on a B2 run: exactly one `accepted` record and one report settlement |
| B5 lossy relay | B1 with relay S at `--test-drop-every 5`. Same pass condition. The relay `close` line shows `drops.test` above 0, which proves the endpoint retries crossed the WebSocket leg, and the browser `status()` shows `window_decreases > 0` |
| B6 relay negatives | Not allowlisted gives 403. A 1473 B send closes the session and the `mesa-peer` report shows no packet |
| B7 bundle move | Export a bundle from the B1 store, import it into an empty `FileStore`, and send a third plea. It goes out as sequence 3, and the report holds it once. Importing a bare ring is refused |

Command: `bash tools/browser-e2e/run-node.sh`. It prints one JSON summary line
per scenario and exits non-zero if any assertion fails. The script kills only
the PIDs it started.

### Gate C: headless Chromium (BUILDER-WEB, `tools/browser-e2e/run-browser.sh`)

The script:

1. runs `web/build.sh`, then starts the static server on 39330, relays S and
   P (both with `--allow-origin http://127.0.0.1:39330`), the session
   `mesa-peer` on 39320 and the publisher on 39321. Both `mesa-peer` configs
   name Gate B's fixed-seed browser identity, so they are written before the
   page exists.
2. runs `node tools/browser-e2e/browser.mjs`, which launches Playwright
   Chromium from the cached `chromium_headless_shell-1223` through
   `executablePath`

`browser.mjs` then drives the page:

1. Open `http://127.0.0.1:39330/test.html?relay=ws://127.0.0.1:39300/mesa&to=127.0.0.1:39320&ship=..&key=..&rrelay=ws://127.0.0.1:39301/mesa&rto=127.0.0.1:39321&rship=..&rkey=..`
   without `autostart`.
2. Call `mesaTest.importBundle(json)` with a bundle that holds Gate B's
   fixed-seed browser identity and no worlds. Check the DOM shows its `@p`.
3. Click Connect. Wait for a WebSocket `open`.
4. Send `mesaTest.sendBytes(16000, "c1")`.
5. Wait for the DOM text `settled ok`.
6. Read a 4,115 B public object through the Read panel's publisher
   connection. Check the byte length and preview.
7. DOM-sink check. The session `mesa-peer` config has a `send` (hex) of the 36 B
   UTF-8 string `<img src=x onerror=window.__pwned=1>` to the browser. Wait for it
   in the received list, then assert that `window.__pwned` is `undefined` and
   that the list item's `textContent` equals the string.
8. Wait for relay S's `close` line after the reload starts. Reload the page.
   Assert that the same `@p` came back from IndexedDB and that the restored
   checkpoint revision is above 0.
9. Call `mesaTest.connect()` twice at once: one session lane and one
   publisher lane open. Send a second plea. The `mesa-peer` report must hold
   both payloads exactly once.
10. A second tab of the origin is refused the identity (§5.4 item 7).
11. With the publisher `@p` set to the session's, Connect opens one lane and
    no publisher host; reads go through the session.
12. Export while connected stops the hosts; the bundle's revision and records
    equal the store's. After a reconnect and a new `enqueued` commit, "delete"
    refuses the stale export; a fresh export deletes. Importing it back
    restores the revision. With the `localStorage` mirror set ahead of it,
    Connect refuses the rolled-back world and opens no lane (§5.4 item 11).

`tools/browser-e2e/host-unit.mjs` unit-tests the host loop against a fake
wasm module and WebSocket: bundle record validation, `reconnected()` on the
first open, a trap poisoning every host on its module (with `status()` still
answering), rollback refusal, one host per world, `stop()` waiting for an
in-flight write, boons never put to the `decide` callback, and a plea dropped
by a closed flow rejecting its `sendPlea` promise. `tools/test-browser.sh`
runs it, and passes the native script digest to `smoke.mjs`, so a wasm build
that emits different pacts from native fails the run (test 14).

It saves screenshots to `$SCRATCH/e2e/browser/` and records the size of
`web/pkg/mesa_wasm_bg.wasm`, raw and gzipped.

### Gate D (stretch): live Urbit gw/final pier

This gate uses a disposable pier only. It must never run against `~barmul`,
`test-piers/gwtest-zod` or any operational ship.

1. Boot a pier from the pill and Vere pinned in
   `investigation/phase6/reference.json` (urbit `9f437ff`, vere `828244e7`),
   with Ames on UDP 39400. Whether the pinned binaries exist locally is
   **unverified**. If they do not, the gate is skipped and reported as
   skipped.
2. Install `investigation/phase6/fixtures/crash-probe.hoon`, plus
   `tools/browser-e2e/fixtures/mesa-test-guest.hoon`. The guest fixture is
   `mesa-test.hoon` with the deterministic guest pass from Gate B's seed added
   to its exact-pass allowlist. A browser-minted random identity is NOT
   accepted by any existing provider, which is why Gate C imports that
   identity instead of generating one.
3. Run Gate C's flow with relay S at `--allow 127.0.0.1:39400 --trace`,
   `to=127.0.0.1:39400` and `agent: crash-probe`. Skip step 6 unless the pier
   publishes a `%grow` object, and skip step 7.

Pass conditions:

- relay S's `dgram` lines show a `udp>ws` datagram of about 115 B (the ship's
  proof peek) followed by a `ws>udp` datagram of about 313 B (our page), as
  in doc/22 first contact
- the pier logs one delivery with the exact bytes
- the browser gets `settled ok`
- a public read of a `%grow` publication returns the exact bytes

#### Running Gate D

`tools/browser-e2e/urbit-live.mjs` runs this gate. It goes further than the
plan above. It uses `tools/browser-e2e/fixtures/browser-probe.hoon`, which
records each byte plea, sends messages to the guest when told to, and
publishes `/small` (24 B) and `/large` (4,115 B). It also uses
`fixtures/mesa-test-guest.hoon`, a provider that accepts an `[%allow who pass]`
poke from the ship itself, so a browser identity generated at random is
admitted at run time.

Inputs, all kept under one scratch root `$S`:

- `$S/runtime/x/gw-vere` is vere `e8986f4` from the release
  `groundwire-alpha-2026.12.7` (`groundwire-macos-aarch64.tar.gz`). Check it
  against the release's `SHA256SUMS`. It is built with `-Dunsafe-dawn`.
- `$S/urbit-final` is a checkout of urbit `9f437ff` (gw/final), made with
  `git clone --shared ~/gw-building/urbit` followed by `git checkout 9f437ff`.
  `MESA_LIVE_ARVO` is set to its `pkg/arvo`.
- `$S/runtime/gw-final-solid.pill` is a solid pill built FROM gw/final. Do
  not boot an older pill and upgrade it with `-A`. An upstream pill fails
  `%dill-no-boot`, because its dawn point has no gw `fief`. A gw-era
  (gw/release) pill boots, but jael `%dawn` then derives the Ames channel
  keys with the old ring layout (bytes 33–64 as a separate seed). The `-A`
  upgrade keeps those cached keys, because `+sy-priv` ignores a resend of the
  same life and ring. As a result every browser poke dies with
  `mesa: packet crashed %exit` in `+open-path`.

  To make the pill:
  1. Boot a throwaway pier from `~/gw-building/gw-solid.pill` with
     `-A $S/urbit-final/pkg/arvo`.
  2. Run the strand
     `(slam (slap .^(vase %ca /=base=/lib/pill/hoon) (ream %solid)) !>([/=base=/sys ~ | now | ~]))`.
  3. Write the result into clay as `/gw-final-solid/pill` with mark `%pill`.
     Do this rather than returning it over khan: a reply that large ends in
     `newt: write canceled`.
  4. Mount `%base`, copy the file out, then delete the pier.

  The pill used for the recorded run has sha256 `6b3c98de…449e2018` and is
  10,120,100 B.
- `$S/pkg` is the `web/build.sh` wasm package. `$S/node/node_modules` holds
  `playwright`, with chromium headless shell installed. `mesa-ws-relay` comes
  from `cargo build --release`, in the repo's `target/`.

Run:

```
export MESA_LIVE_DIR=$S MESA_E2E_NODE_MODULES=$S/node/node_modules
node tools/browser-e2e/urbit-live.mjs boot      # fresh pier, about 1.5 minutes; refuses if $S/pier exists
node tools/browser-e2e/urbit-live.mjs configure # reinstall the fixtures on an existing pier
node tools/browser-e2e/urbit-live.mjs node      # web/mesa-host.js scenarios L1–L4
node tools/browser-e2e/urbit-live.mjs browser   # headless Chromium driving web/test.html
node tools/browser-e2e/urbit-live.mjs tail      # a guest of a second domain: tail, evidence, 704 B, the ceiling
node tools/browser-e2e/urbit-live.mjs rewrap    # restart a guest with its ring re-wrapped
node tools/browser-e2e/urbit-live.mjs config    # print the resolved paths and ports; starts nothing
```

The pier is `$MESA_LIVE_PIER` (default `$S/pier`) and evidence goes to
`$MESA_LIVE_EVIDENCE` (default `$S/urbit-evidence`). Every port has its own
variable, so a second harness, or another project's rig, can run beside this
one. The defaults are the ports above:

| variable | default | what |
|---|---|---|
| `MESA_LIVE_PORT_AMES` | 39400 | the ship's Ames UDP port |
| `MESA_LIVE_PORT_HTTP` | 39480 | the ship's HTTP port |
| `MESA_LIVE_PORT_GATEWAY` | 39429 | the dawn gateway (boot only) |
| `MESA_LIVE_PORT_RELAY_NODE`, `_LANE_NODE` | 39402, 39410 | relay and its UDP lane for `node`, `tail`, `rewrap` |
| `MESA_LIVE_PORT_RELAY_BROWSER`, `_LANE_BROWSER` | 39403, 39411 | the same for `browser` |
| `MESA_LIVE_PORT_WEB` | 39430 | the page server |

The ship's ports are passed to vere on every start, so an existing pier moves
with them. A value that is not a port, or two that collide, is refused before
anything starts.

What the run does:

- The ship's identity is fixed:
  `~dorref-tapsun-fodmes-falwep--dacrys-wolseg-dovpyx-bitwep`, domain
  `%mesa-test`. Its feed goes to `-k`.
- A local HTTP gateway on 39429 answers vere's `--gateway` lamp and turf
  fetches with empty values.
- The ship is driven through khan over `<pier>/.urb/conn.sock`.
- `boot` checks that the kernel really is gw/final, and writes
  `kernel-checks.json`. The check compares the pit pass for a
  `'libmesa-contact-c'` ring, which must have `ugn = cry`, and the ship's own
  `%deed` against libmesa's pass, fig and key.
- After first contact, `node` checks that the guest's chum in Ames holds
  `slar` of the guest's live key. This catches the stale-key hazard above.
- Each scenario passes only on effects:
  - an exact-SHA-256 `browser-probe delivery` line in the ship's log, counted
    once;
  - a positive `browser-probe ack` for each ship-to-guest message;
  - accepted and settlement records in the guest store;
  - decoded read values;
  - relay close counters.
- Evidence goes to `$S/urbit-evidence/{node,browser}/<run>/`:
  - `summary.json`;
  - `ship-probe-lines.txt`;
  - `relay-close.jsonl`;
  - guest logs;
  - screenshots;
  - every khan command under `commands/`.

Two facts from the live run:

- A public read of an Urbit `%grow` of `noun+[%octs w d]` returns the jammed
  page, `jam([%noun %octs w d])`, not the raw `d`. For example, `/large` is
  4,134 B for 4,115 B of data. mesa-peer publications return raw bytes. The
  harness cues the value with its own decoder and with the wasm export
  `decodePublicBytes`, and checks that both give the bytes.
- The guest logs `session receive: Profile(Coordinate)` (rejected) once or
  twice per run. The run still passes.

**`tail`: a guest of a second domain.** `configure` installs
`fixtures/mesa-test-guest.hoon` a second time under the agent name `cheap`
(`MESA_LIVE_TAIL_DOMAIN`). Jael names a domain after the agent that sent
`%anex`, so the ship, itself a `%mesa-test` comet, now serves two domains.
`tail` and `rewrap` install it on a pier that was configured before it
existed. The guests are assembled by the harness as §4.11 describes, with
`dat = mat(%cheap)|mat(1)|mat(provider)|mat(subject)`, and never get a name
whose default sponsor is a galaxy. `tail` runs four guests through
`web/mesa-host.js` and builds a fifth identity that never reaches the ship
(sizes vary by a byte with the width of the two names):

| guest | pass | proof | proof page datagram | result |
|---|---|---|---|---|
| typical: `google`, a 21-digit subject, 86 B of evidence | 190 B | 243 B or less | 425 B or less | first contact, plea delivered |
| widest tail (16 B provider, 128 B subject), evidence padded | 704 B | 758 B | 942 B | first contact; 24 B and 16,000 B pleas, a 4,100 B message back, both public reads |
| ceiling: evidence padded until the proof is one fragment | 970 B (971 B when both names are 125 bits wide) | 1,024 B | 1,208 B | first contact, plea delivered |
| one byte more | 971 B (972 B) | 1,025 B | none | `new MesaPeer` throws `internal: proof: Limit` |
| stranger: allowed in `%mesa-test`'s provider only | 190 B | 243 B or less | 425 B or less | asked for its proof again and again; no settlement in 15 s; unknown to jael |

For each admitted guest the run checks an exact-SHA delivery line counted
once, the Ames channel key, and jael: `%pynt` holds the guest at life 1 with
exactly the pass it presented, and `%dome` files it under `%cheap`. First
contact took about 1.6 s in each case, the same as a `%mesa-test` guest. The
ceiling is found per run, as the largest pass whose proof to this ship is at
most 1,024 B; it is at least 970 B because the pass ends in a `0x01` byte
(§4.11). The relay, which closes a session on any message over 1,472 B,
dropped nothing.

**`rewrap`: the same ring around new evidence.** One seed and one `dat`, two
rings: 86 B of evidence (a 190 B pass), then 457 B (a 561 B pass). The
provider is told the first pass only.

1. Under the first ring: first contact, plea `4/f/1`, a 300 B message back.
   Jael holds the first pass.
2. The guest stops and starts again on the second ring over the same store
   (`rewrap` in the guest plan; the stored envelope is untouched). The ship
   is told nothing. The checkpoint restores at the revision the first ring
   left. Pleas of 500 B and 16,000 B go out as `4/f/2` and `4/f/3` and are
   delivered once each; a 4,100 B message arrives on the backward flow; a
   public read works. The ship asks no provider anything, jael still holds
   the first pass, and the Ames channel key is unchanged.
3. The provider is told the second pass and then withdraws its vouch
   (`[%snob ship]`), while the guest is away. The guest returns on the second
   ring. The ship peeks for the proof, the provider answers for the second
   pass, plea `4/f/4` is delivered once, and jael now holds the second pass
   at the same life.

Teeth, each run once against the ship: a restarted guest that is not given
the second ring fails step 2's "runs on the second ring"; a provider that is
not told the second pass before it withdraws fails all of step 3 (the plea
never settles, so the soft block is real); a guest allowed only in
`%mesa-test`'s provider fails `tail` at first contact.

## 10. Ownership and order

| Owner | Owns (may edit) | Must not edit |
|---|---|---|
| Step 0 (done with this document) | root `Cargo.toml` members, skeleton `crates/mesa-wasm/{Cargo.toml,src/lib.rs}` and `crates/mesa-ws-relay/{Cargo.toml,src/lib.rs}`, `doc/26-browser-client.md` | |
| BUILDER-RELAY | `crates/mesa-ws-relay/**` | everything else, including root `Cargo.toml` |
| BUILDER-WASM | `crates/mesa-wasm/**`; cfg-gated portability edits listed in §8 (none expected) | `crates/mesa-ws-relay`, `web/`, `tools/` |
| BUILDER-WEB (after both) | `web/**`, `tools/browser-e2e/**` | crates, except to report defects back to the owners |

Shared-file rules:

- `Cargo.lock` changes as each builder adds dependencies. Both builders may
  let cargo rewrite it, and resolution converges because both see the same
  manifests. Before any commit, `cargo tree --locked -p mesa-wasm -p mesa-ws-relay`
  must succeed. CI's `check-embedding-deps.py` uses `--locked`, so a stale lock
  fails CI.
- No builder commits unless its task says so. Stage explicit paths only.
  Nothing is ever pushed: this branch is local and the repository belongs to
  colleagues.
- `.github/workflows/ci.yml` is not changed. The new crates must pass the
  existing CI commands as they stand.

BUILDER-RELAY and BUILDER-WASM are independent. The only contract between
them is §3, and each tests its own side without the other. BUILDER-WEB starts
when Gate A is green for both.

## 11. Limits and open questions

1. **Admission on live ships.** Interop is proven only against pinned
   `9f437ff` disposable piers with exact-pass fixture providers. The live
   network runs gw/release `d59b63d`, which doc/15 calls non-interchangeable,
   and admits `%gw-btc` through Bitcoin custody. A guest identity needs a
   guest-domain Jael provider on the receiving ship before any live ship
   admits it. That provider is Groundwire product work, outside this plan.
2. **Remote key source.** The remote key is static config in the MVP. The
   proof-read follow-up (§4.10) removes the static key but still needs a trust
   anchor for domain authority.
3. **Rekey.** Rekey and life > 1 are out of scope. No `Announcement`, and no
   `Session::activate_local`. Remote rekey (`Session::install_remote`) has
   never been run live.
4. **One peer per `MesaPeer`.** A multi-peer page instantiates one `MesaPeer`
   (one `MesaHost`) per remote, each with its own world key, timer and
   WebSocket, all sharing one identity under one per-origin lock. The demo
   uses two: the session remote and a publisher.
5. **Rollback.** Browser storage offers no rollback protection (§5.4). The
   consequence is silent loss (false `settled ok`) plus possible duplicate
   delivery, not merely re-sending. Bundle moves and the `localStorage`
   revision mirror narrow it within one browser; nothing covers copies on two
   devices.
6. **Lane churn.** A relay reconnect changes the lane. Vere follows on the
   next hop-0 packet from the guest. Mesa peeks carry no requester identity,
   so after any lane change, ship-to-guest delivery (B2's direction) resumes
   only after the guest's next poke. Pong-based liveness (§6.2.6) keeps idle
   guests on one lane. Linger with resume tokens is the follow-up if this
   hurts.
7. **Vere drops packets from unresolved peers.** Vere drops packets from
   peers that are not yet fully resolved, so the first packets of a fresh
   identity can be lost. The 6 s read deadline with retries up to 1 s, plus
   stall recovery (§5.1), cover this; phase 6 used 30 fixed 100 ms attempts
   within 6 s.
8. **Vere line numbers.** Vere behaviour in §1.7 was read from a local
   checkout at `74666af089`, not from the pinned `828244e7`.
9. **Graduation changes the `@p`.** The name commits to `dat` (§4.9), so a
   guest that becomes a `%gw-btc` comet gets a new `@p`. Linking the two is
   application work.
10. **gw/release rings.** Rings here are gw/final layout (§4.7). The client
    rejects gw/release rings and never exports a bare `'C'` atom, but nothing
    stops a user from hand-feeding the inner hex to gw/release tooling.

## 12. Review notes

The first draft was reviewed on 2026-12-10. Every finding was checked against
the code before it was answered. Where two reviewers raised the same defect,
the entries are merged.

| # | Finding | Decision |
|---|---|---|
| R1 | `sendPlea` fails on a fresh world (`UnknownFlow`) and on a second unsettled plea (`Backpressure`); `enqueued` record lacks the bytes (blocker, raised twice) | **Accepted.** Verified in `ordered.rs` 331–346. Plea outbox and pump (§5.1), tagged `enqueued` record with payload, `sendPlea` promise (§5.4), native test 6 with teeth |
| R2 | `Session::recover()` never called; `Stalled` unhandled | **Accepted.** Verified (§1.9). Recover at construction, on reconnect, and on a stall backoff timer; `stalled` effect; native tests 7 and 8 |
| R3 | Congestion control is not actually on (`Engine::new` is fixed policy); `ws.send` never drops | **Accepted.** `Engine::with_policy` with exponential retry and AIMD ≤ 16, reader `Fixed{4}`, `bufferedAmount` bound, transfer state in `status()`, native test 10, B5 assertion |
| R4 | Ring layout collides with gw/release (two seeds after the `'C'` tag) | **Accepted.** Verified `++nol` at `d59b63d`. Genesis-equals-derived-key rule (§4.6), envelope and layout warning (§4.7), native test 4 |
| R5 | Relay lane stability: idle close churns lanes, lowest-free reuse misdelivers, B4/C7 restart races, PIT deviation unrecorded (raised by three findings) | **Accepted.** Pong-based liveness with a 6 h idle cap, least-recently-freed ports with quarantine, ephemeral ports in production, single-port pools per relay plus waiting for `close` in e2e, §6.2.7 deviation note, §11.6 |
| R6 | Attachment generations: `SetAttachment` leaves generation 0; no detach while down | **Accepted in part.** Init and reconnect use `ReplaceAttachment` with fresh generations (§5.1). Detaching on close is **rejected**: with no attachment `Engine` refuses reads and `SendPage` with `NoRoute` (§1.11), which would make `Session` fail mid-command (for example translating a committed `Receipt`). The read deadline and stall recovery bound the wasted attempts instead |
| R7 | Durability: send-before-next-call vs in-order effects; `decide` before durability; weak teeth; `FileStore` fsync and atomicity | **Accepted.** Two-pass batches (API rule 3), side-effect-free `decide` and post-durable `accepted` event (rule 5), different-bytes teeth (native test 7), one-file `FileStore` with directory fsync (§5.4.8) |
| R8 | Single-writer lock keyed by unknown `@p`; `saveIdentity` not durable before send | **Accepted.** Per-origin `mesa-web:identity` lock before load or generate; add-only strict `saveIdentity` awaited before connect (§5.4.7) |
| R9 | Gate C step 6 and B3: session-mode `mesa-peer` never publishes; one `MesaPeer` cannot reach the publisher (raised twice) | **Accepted.** Verified (§1.13). Second `MesaHost` for the publisher through relay P, lane 39311, reader presets (§7, §9) |
| R10 | Rollback and ring import give false `settled ok`; graduation changes the `@p` (raised twice) | **Accepted in part.** Documented as silent loss (§5.4, §11.5), bundle-only export/import with source deletion, `localStorage` revision mirror, §4.9 and §11.9. A random high first bone is **rejected**: it needs an agent-side contract that does not exist, and `mesa-peer` and the fixtures fix bone 4. The proposed test that the failure "is not reported ok" is **rejected as written**, because the protocol cannot detect it; native test 11 pins the documented failure instead, and B7 tests the bundle path |
| R11 | Gate C/D cannot work with a random in-page identity | **Accepted.** `test.html` + `mesaTest.importBundle` with Gate B's fixed-seed identity; configs written before the page loads (§9 Gate C) |
| R12 | No handshake timeout or pre-upgrade cap (slowloris) | **Accepted.** §6.2.1, integration tests |
| R13 | `--max-per-ip` meaningless behind a reverse proxy | **Accepted, simplified.** `--trusted-proxy` with right-most untrusted `X-Forwarded-For`. `Forwarded` is not parsed; the proxy must set `X-Forwarded-For` |
| R14 | Drive-by flooding through visitors' browsers | **Accepted.** Origin check required when listening publicly or behind a trusted proxy unless `--any-origin`; global token bucket; guest-sized per-session defaults; 403 test |
| R15 | Key exposure through the demo page (no CSP, DOM sinks, `autostart` with attacker settings) | **Accepted.** CSP, `textContent`-only rule, `autostart` rule, test-only `mesaTest`, dedicated origin, Gate C step 7 |
| R16 | Shape gate is prefix-only and overstated | **Accepted.** Full `mesa_v1::decode` and `identity_control::decode`; allowlist named the boundary; `--allow` sanity refusals; bad-mug teeth |
| R17 | Connected-socket anti-hijack, Origin and per-IP caps untested | **Accepted.** Integration tests with `send_to` teeth |
| R18 | `ECONNREFUSED` on connected UDP would kill sessions | **Accepted.** Counted as `udp_refused`; refused-target test |
| R19 | Node cannot load a `--target web` package with default `init()` | **Accepted.** `initSync` with file bytes (§5.4, Gate A) |
| R20 | `reconnected` advances timers before changing the gate | **Accepted.** Gate change first; discard rule; native test 9 |
| R21 | Gate D size assertion uncheckable; queue test unreliable | **Accepted.** `--trace` `dgram` lines; `--queue 1` with small `SO_RCVBUF` and a deadline |
