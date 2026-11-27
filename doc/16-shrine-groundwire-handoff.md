# Fresh-context handoff: Shrine, suite-C PKI and Mesa-v1 peers

**Phase-7 handoff, 2026-11-27.** [libmesa PR #15](https://github.com/gwbtc/libmesa/pull/15)
is merged into `main` at `8ae492ab504e5aacc92da5e2e352179dbd040b4b`.
The reviewed head was `2f1a49339d71d9712999b1060c09b624e3642632`.
The shared engine supports Mesa-v1; `mesa-urbit` supplies its bounded Urbit edge. Read
[the validation record](25-mesa-profile-validation.md),
[the normative API](../spec/18-mesa-profile.md), and
[the live evidence](../investigation/phase6/README.md) before starting new work.

Mesa-v1 is the new-engine default. The explicit experimental constructors,
ABI 1 and `libmesa-flow/2` checkpoints remain compatible. No state conversion
or managed-inbox migration is included. The current request authorizes this
documentation update only. Start the fresh context with source investigation
and an implementation plan; stop for review before implementing phase 7.

The next project boundary is real host-provided Groundwire verification and
joint Shrine UDP integration. Preserve Shrine-to-Shrine acceptance before
Shrine-to-Urbit. Host-harness tests do not satisfy that gate. The fixed verifier
used by live tests is an exact-pass fixture, not a production verifier.

## Read first

1. [Roadmap](14-shrine-groundwire-roadmap.md), especially phase 7.
2. [Mesa profile contract](../spec/18-mesa-profile.md) and the new C events.
3. [Retention and Urbit crash semantics](24-retention-and-urbit-crash-semantics.md).
4. [Authority admission](../spec/16-authority-admission.md) and
   [local activation](../spec/17-local-activation.md). Specification 18 governs
   the Mesa-v1/profile boundary where older documents describe future work.
5. [Pinned integration reference](15-shrine-groundwire-reference.md), as a
   historical snapshot. Use the Shrine and Enki pins below instead of its old
   `ic-net` baseline.

## Settled direction

- Put reusable Mesa-v1 framing/protection/transfer/flow mechanisms in the core
  crates. Limit `mesa-urbit` to serialization, naming, service conventions and
  required old-Ames identity controls. Freeze experimental profile development;
  preserve explicit restores and fixtures without reinterpreting old state.
- Shrine uses the UDP adapter. Live Shrine-to-Shrine acceptance precedes
  Shrine-to-Urbit; host-harness tests do not substitute for that joint gate.
- Shrine integration is first. Urbit-Mesa communication with existing Urbit nodes
  is second. Replacing Ames in Vere is a separate future project.
- Primary peers use suite-C/Groundwire identities on either runtime.
  Azimuth-ID interoperability and its associated bootstrap work wait.
- Shrine has no existing Jael. Supply all relevant kernel-side PKI mechanisms
  as Mesa modules, with Jael independently selectable. Verifiers stay external.
- OS hosts choose and orchestrate modules and provide verifiers. Later, a
  composed wrapper and standalone verifier plugins serve non-OS hosts.
- Keep immutable refcounted `[dat wid]` values, no nouns in core/public APIs,
  explicit mutation, stable configuration descriptions and batched processing.
- Raw CORE, raw FLOW, transport adapters and managed inbox stay separate.
  Shrine's named-read publication path does not require the managed inbox.
- Phases 1–6 are merged. Phase 6 implements Mesa-v1 and the Urbit-Mesa profile;
  phase 7 supplies real verification and joint host acceptance. Keep general
  transport and inbox expansion off that path.

## Selected Shrine baseline

The user selected [shrine-plan PR #69](https://github.com/axsys-org/shrine-plan/pull/69)
as the implementation baseline. It replaces the earlier `ic-net` reference for
new work. The PR was open when checked on 2026-11-27, stacked on PR #68, with
base `ic-net-pure` and head `ic-net-udp`. Use its head commit, not GitHub's
synthetic test-merge commit.

| Component | Pinned revision and source |
|---|---|
| Merged libmesa phase 6 | `8ae492ab504e5aacc92da5e2e352179dbd040b4b`, PR #15 |
| Selected Shrine PR #69 head | `63ba386e9da651ffc3c2c5e70b1d4bab9acbd4fd`, `ic-net-udp` |
| Enki actually locked by that Shrine head | `2cc5f3336edb65797c97f1e89b90928e9f244540`, `flake.lock` |
| Companion [Enki PR #69](https://github.com/axsys-org/enki/pull/69) observed head | `50bbe2bc9d36966fadb5dc2d3128b6389d83a565`, `ic-mesa-main`; open when checked |
| libmesa used by the locked Enki | `c3d34bf473f1912a575243783e399b2001f4a658`, phase 5, `pkg/mesa/Cargo.toml` |

Dependency evidence: [Shrine lockfile](https://github.com/axsys-org/shrine-plan/blob/63ba386e9da651ffc3c2c5e70b1d4bab9acbd4fd/flake.lock),
[locked Enki manifest](https://github.com/axsys-org/enki/blob/2cc5f3336edb65797c97f1e89b90928e9f244540/pkg/mesa/Cargo.toml),
and [locked Enki API](https://github.com/axsys-org/enki/blob/2cc5f3336edb65797c97f1e89b90928e9f244540/pkg/mesa/API.md).

The Shrine PR describes one shared UDP socket, runtime-held private keys,
Mesa signing, world key changes, durable mark handling, and expanded network
checks. These are PR claims, not newly executed acceptance results. This
handoff verified PR metadata, Shrine's lockfile, and the locked Enki's Mesa
manifest and API reference. It did not build or audit the Shrine implementation.

The selected Shrine baseline already includes a UDP migration. It still uses
phase-5 libmesa. Audit the bridge changes required by phase 6 before wiring
verification: constructors, namespaces, private operations, admission/profile
events, durable activation and final-send fencing. The locked Enki also exposes
low-level noun operations; their presence is not evidence of nouns in libmesa's
core. Keep any required codecs at an explicit boundary.

Coordinate dependency and bridge updates with Shrine's authors. Do not silently
substitute the newer Enki PR head for the lockfile revision or treat PR #69 as
merged. Refresh status before implementation and record any agreed revision
change. General Shrine migration remains separately owned; identify the narrow
prerequisites for verifier integration before proposing edits.

The primary scope is suite-C comets / Groundwire IDs, whether Shrine or Urbit.
Old-Ames identity controls remain required by the pinned Urbit peers; that
does not put Azimuth-ID peers back on the critical path.

## Baseline and workspace care

The baseline table above is authoritative for this handoff. Earlier phase-1
branches and PR #11 references describe history, not the current API target.

Local repositories used for source reading:

```text
/Users/armitage/r/gwbtc/libmesa
/Users/armitage/r/axsys-org/gh/shrine-plan
/Users/armitage/r/gwbtc/urbit
/Users/armitage/r/gwbtc/groundwire
```

Check repository instructions, branch state and worktrees before editing.
Earlier inspection found unrelated Shrine work; its current state was not
rechecked for this documentation update. Read pinned files or use an isolated
worktree rather than changing an occupied checkout. Preserve other authors'
work. Fetching a reference does not authorize implementing or merging it.

## Implemented raw-host scope and next boundary

The raw-host PR adds validated configuration, stable descriptions and owned
state views, batched Rust/C results, trusted credential/attachment generation
checks, and shared UDP routing. Publication retirement uses the existing
monotonic prefix fence, tested through 1,000 cycles and host reconstruction.
The C UDP harness transfers among three peers under faults, then reconstructs
one raw host and verifies another read. These are not actual Shrine worlds.
Shrine's authors still own migration and joint live acceptance.

Use the completed phase-6 implementation and validation for the next phase. The experimental
Hoon endpoint speaks libmesa-exp-v2, and libmesa-flow/2 is not Urbit-Mesa
plea/boon messaging. Proofs, spaces, crypto contexts and identity controls
need their recorded fixtures and implementation acceptance tests.

Do not silently retain the old requirement to patch Urbit's rekey announcements.
The revised target is shared Mesa-v1 mechanisms plus a narrow Urbit-Mesa
boundary. Old-Ames `%keys`/open identity controls remain required; full
old-Ames messaging and relationship migration remain separate work.

## Ownership and durability

The **embedding host** is Shrine's runtime, not the underlying Unix system and
not an application in Shrine's namespace. A **host application** publishes or
receives application data. The **verifier** interprets Groundwire evidence and
its ledger view. **Mesa** supplies transport/profile screening, authority and
activation state machines, transfer/flow mechanisms, and traffic gates.

First contact starts in Mesa's UDP transport/profile path. Mesa screens the
candidate and emits a correlated `Verify` request. The host dispatches that
request to its verifier; Mesa consumes the result and proposes an authority
update. The host durably commits the update, confirms it, and synchronizes
permissions before promotion and application delivery. Unknown-peer ordinary
payloads do not become host application requests. All stages retain bounded
resource use, deadlines and cancellation.

The provider must return results through its registered capability and exact
request ticket. Registration generation, incarnation, peer revision and evidence
digest prevent obsolete results from authorizing a different candidate. Ledger
view tracking and reorganization detection belong to the verifier. Distinguish
an unavailable provider, an unready provider, a rejected candidate and an
explicit withdrawal; they have different effects on existing permissions.

Local activation persists private material before committing a manifest that
references it. The host commits the manifest and epoch, confirms activation,
synchronizes affected engines/sessions, and releases announcements and traffic.
Withdrawal must also reach retained output through the final-send fence. Audit
the profile/session bridge explicitly; a core synchronization call alone does
not prove that every admission or session gate has changed.

Use the host's durable transactions and the latest authority/activation
checkpoints. Ordered delivery joins its relevant application effect or dedup
record with Mesa's acceptance state before acknowledgment. This does not require
a checkpoint transaction per packet or use of the managed inbox. Full-world
rollback needs an external epoch/currentness fence outside the restored world.
After restart, restored authority records alone do not grant traffic permission.

## Phase 7 execution plan

### 7.1 — Establish the verifier and host contract

Read the selected Shrine/Enki code and pinned Groundwire verifier before
choosing an implementation. Inventory existing Bitcoin/light-client code,
custody parsing, evidence acquisition, local identity publication and chain-view
tracking. Map source functions to Mesa's provider requests, results, readiness
and withdrawal events. Choose Jael orchestration or host orchestration around
the same authority module; do not create a second authority ledger.

Resolve world identity versus network persona, chain trust/currentness policy,
private-key storage, external rollback epochs and bounded proof handling.
The current Urbit-Mesa proof intake expects one 1,024-byte fragment. Determine
whether real proofs fit; report any required protocol work instead of hiding it
inside the verifier. Separate evidence verification from identity creation and
transaction authoring so this work does not silently become a wallet project.

**Gate:** present a source-to-contract inventory, proposed implementation
locations, bridge prerequisites, open decisions and executable test plan for
review. Do not start implementation during the handoff investigation.

### 7.2 — Implement real Groundwire verification

After approval, implement the host provider against an identified ledger view.
Validate custody, name/domain/key bindings and life/rift claims. Report
readiness, currency and withdrawals. Test valid proofs, invalid custody,
substitution, stale evidence, provider restart, obsolete tickets and a real
chain reorganization/withdrawal. Compare with the pinned Groundwire reference
where possible; fixed positive verdicts do not satisfy this gate.

Use a supported controlled chain environment. Use regtest only if the chosen
stack supports it. Record the chain parameters and trust assumptions. Keep
provider outages distinct from evidence of revoked authority.

**Gate:** reproducible provider tests exercise real custody evidence and ledger
changes, including negative results and withdrawal.

### 7.3 — Wire Shrine transactions and module coordination

Coordinate the necessary Shrine/Enki bridge changes with their authors. Connect
screened verification, provider lifecycle, authority commits, key activation,
restore/revalidation, traffic gates and bounded scheduling. Preserve immutable
refcounted `[dat wid]` buffers, stable configuration, explicit mutation and
batched events/results. Avoid new per-packet syscall requirements. Congestion
and transfer retry policy stay in the engine; the host supplies time and I/O.

Test crashes before and after each durable confirmation, late provider results,
retained sends after withdrawal, key retirement and old-world restoration.
Define Shrine publication/landing and application payload semantics explicitly.

**Gate:** the actual Shrine runtime exercises these boundaries. A Rust or C
embedding harness is supporting evidence, not a substitute.

### 7.4 — Pass Shrine-to-Shrine over UDP

Run two Groundwire-identified Shrine worlds with real verification. Exercise
public/private operations, publication and landing, retained buffers, restart,
same-rift rotation, evidence-only refresh, withdrawal/readmission and breach.
Include loss, duplication, reordering, timeout, cancellation, simultaneous
rotation and dropped announcements. A preconfigured-peer smoke run may happen
earlier, but the acceptance gate includes the complete PKI lifecycle.

**Gate:** record separate passing Shrine-to-Shrine results before starting
Shrine-to-Urbit acceptance.

### 7.5 — Pass Shrine-to-Urbit and record joint evidence

Run against the pinned existing suite-C Urbit stack over direct UDP, using a
fresh or already-Mesa peer. Exercise first contact and public/private operations
in both directions, application acceptance/rejection, closure, restart and the
identity lifecycle cases above. Use the same real provider, including outage,
stale results and chain withdrawal. Use Urbit-to-Urbit as a reference when
isolating mismatches. Specify the application codec; byte transfer alone does
not establish Shrine namespace/Gall interoperability.

Record exact source/runtime/pill hashes, dependency pins, identity provenance,
provider chain view, packet captures, host commits and application outcomes.
Exclude private seeds. Use `investigation/phase6/README.md` for the completed
live baseline; `investigation/native/reference.json` records the earlier
investigation and its historical limits.

**Gate:** repeatable joint lifecycle tests pass. Report deployment constraints
and unsupported profiles explicitly; a successful first packet is insufficient.

Keep verifier implementation, host wiring and joint acceptance as separately
reviewable changes. Submit focused libmesa fixes if integration exposes gaps.
Standalone verifier plugins, the composed wrapper and managed-inbox expansion
remain phase 8. Azimuth peers, automatic old-Ames migration, general relay
discovery and replacing Vere networking remain outside this phase.

## Decisions and external dependencies to resolve

| Decision | Evidence or owner needed |
|---|---|
| Phase-6 bridge/API and capacity requirements | Shrine PR #69 and its locked Enki, compared with merged libmesa PR #15; coordinate with Shrine/Enki authors |
| Shrine world identity versus Groundwire network persona | Joint host design; inspect PR #69 rather than assuming the historical `pass.foil` mapping is unchanged |
| Urbit-Mesa target | Pinned source, companion, executable and pill in `investigation/native/reference.json`; deployment claims require matching those pins |
| Required control subset and oversized proof handling | Kernel/source traces; current proof intake expects one 1,024-byte fragment |
| Real Groundwire authority provider | Host team; interface must cover readiness, view, generations, verdicts and withdrawals |
| Durable PKI activation and restored-world epochs | Host transaction and secret-storage design; keep independent of the inbox |
| Application service and payload mapping | Joint Shrine/Urbit application contract, after Urbit-Mesa profile mapping |

A configured route may bootstrap connectivity. A configured positive verdict
does not prove Groundwire PKI. Likewise, a successful signed read does not
prove private access control, durable acceptance or rekey recovery.

## Validation status

The follow-up review on `2f1a49339d71d9712999b1060c09b624e3642632` confirmed
both phase-6 fixes: closure waits for outstanding same-flow delivery decisions,
and payload authentication uses the correct credential domain. Both final-head
CI runs passed: [push](https://github.com/gwbtc/libmesa/actions/runs/46057582782)
and [PR](https://github.com/gwbtc/libmesa/actions/runs/46057590022).
The completed push run recorded 275 passing workspace tests. This documentation
update did not rerun those tests or perform a new live exchange.

Phase 6 has shared Rust mechanism tests, a C UDP harness, 13 new Rust-process
SIGKILL boundaries and live exchanges with the pinned Urbit stack. Read
[the phase-6 validation report](25-mesa-profile-validation.md) for exact commands
and remaining limits. Earlier [phase-5](20-local-activation-validation.md) and
[phase-4](19-authority-admission-validation.md) reports remain historical evidence.

The final default is Mesa-v1. Explicit experimental callers preserve their old
behavior. The managed inbox stays on `libmesa-flow/2`; no Shrine changes,
Urbit kernel changes, or real Groundwire verifier are included.
