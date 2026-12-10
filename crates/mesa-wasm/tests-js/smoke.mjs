// Node smoke test of the built mesa-wasm package (doc/26 §9 Gate A).
//
//   node crates/mesa-wasm/tests-js/smoke.mjs <pkg-dir> [expected-digest]
//
// Loads the --target web package with initSync (never the default init(),
// whose fetch rejects file: URLs in node), then:
//   1. prints runScript() (the determinism exchange; compare with
//      `cargo run -p mesa-wasm --example script`), and checks its digest
//      against the optional second argument;
//   2. mints, round-trips and rejects identities through the JS API, and
//      decodes a public page with decodePublicBytes;
//   3. runs two MesaPeers over an in-memory wire through the JS API, as the
//      host loop does (sends first, commit -> confirm, deliver -> decide).
// Exits non-zero on any failure.
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const pkg = path.resolve(process.argv[2] ?? "pkg");
const expected = process.argv[3];
const wasm = await import(pathToFileURL(path.join(pkg, "mesa_wasm.js")).href);
wasm.initSync({ module: fs.readFileSync(path.join(pkg, "mesa_wasm_bg.wasm")) });

let failures = 0;
function check(cond, what) {
  console.log(`${cond ? "ok  " : "FAIL"} ${what}`);
  if (!cond) failures++;
}
const hex = (b) => Buffer.from(b).toString("hex");

// 1. Determinism script.
const lines = wasm.runScript().split("\n");
for (const l of lines) console.log(`script ${l}`);
const digest = lines.find((l) => l.startsWith("digest "))?.slice(7);
check(lines.includes("exchange ok"), "script exchange completes in wasm");
if (expected) check(digest === expected, `script digest matches native (${digest})`);

// 2. Identities.
const seedA = new Uint8Array(32).fill(0x11);
const seedB = new Uint8Array(32).fill(0x22);
const a = wasm.generateIdentity(seedA, "mesa-test");
const b = wasm.generateIdentity(seedB, "mesa-test");
check(a.ship.startsWith("~") && a.ship.includes("--"), `comet-width name ${a.ship}`);
check(a.liveKey.length === 64 && a.domain === "mesa-test", "live key and domain");
const again = wasm.identityFromRing(a.ring, "mesa-test");
check(again.ship === a.ship && hex(again.pass) === hex(a.pass), "identityFromRing round-trips");
let refused = false;
try {
  const bad = Uint8Array.from(a.ring);
  bad[40] ^= 1; // corrupt the genesis field: not a gw/final life-1 ring
  wasm.identityFromRing(bad, "mesa-test");
} catch (e) {
  refused = !String(e.message).includes(hex(a.ring.slice(33, 65)));
}
check(refused, "foreign-layout ring refused without echoing bytes");

// 2b. decodePublicBytes: the page a public read of an Urbit %grow returns.
{
  // jam([%noun %octs 4 0x201]) as vere prints it: width 4 over two bytes.
  const page = Uint8Array.from(Buffer.from("01dfedadce1df0dfc6e8e661820a10", "hex"));
  const bytes = wasm.decodePublicBytes(page);
  check(bytes instanceof Uint8Array && hex(bytes) === "01020000", "decodePublicBytes returns width bytes, zero bytes kept");
  const refuses = (input) => {
    try {
      wasm.decodePublicBytes(input);
      return false;
    } catch (e) {
      return String(e.message).includes("public page");
    }
  };
  // [%json %octs 4 ..], raw bytes, and nothing at all.
  check(
    refuses(Uint8Array.from(Buffer.from("015f6deecd1df0dfc6e8e661029f62462a0e", "hex"))) &&
      refuses(Uint8Array.of(1, 2, 3, 4)) &&
      refuses(new Uint8Array(0)),
    "decodePublicBytes refuses another mark, raw bytes and an empty page",
  );
}

// 3. Two peers over an in-memory wire.
const config = (other) =>
  JSON.stringify({
    domain: "mesa-test",
    local_life: 1,
    remote: { ship: other.ship, life: 1, rift: 0, key: other.liveKey, domain: "mesa-test" },
    agent: "mesa-bytes",
    bone: 4,
    max_attempts: 30,
    retry_ms: 100,
    retry_max_ms: 1000,
    timeout_ms: 6000,
    window_max: 16,
    reader_window: 4,
  });
const incarnation = (n) => {
  const i = new Uint8Array(16);
  i[0] = n;
  return i;
};
let now = 0;
const peers = [
  new wasm.MesaPeer(config(b), a.ring, undefined, incarnation(1), now),
  new wasm.MesaPeer(config(a), b.ring, undefined, incarnation(2), now),
];
check(peers[0].ship === a.ship && peers[0].remote === b.ship, "MesaPeer names");
const wire = [];
const host = peers.map(() => ({ revision: 0, records: [], settled: [], logs: [], kinds: [] }));
function handle(i, effects) {
  for (const e of effects) if (e.kind === "send") wire.push([i, e.bytes]);
  for (const e of effects) {
    switch (e.kind) {
      case "send":
        break;
      case "commit": {
        if (e.baseRevision !== host[i].revision) throw new Error("CAS");
        host[i].revision = e.revision;
        host[i].records.push({ record: JSON.parse(e.record), payload: e.payload });
        handle(i, peers[i].confirm(e.token, now));
        break;
      }
      case "deliver":
        host[i].kinds.push(e.messageKind);
        handle(i, peers[i].decide(e.id, true, now));
        break;
      case "settled":
        host[i].settled.push(e.ok);
        break;
      default:
        host[i].logs.push(`${e.kind}: ${e.text}`);
    }
    e.free();
  }
}
handle(0, peers[0].tick(now));
handle(1, peers[1].tick(now));
const plea = new Uint8Array(5000).map((_, i) => (i * 7 + 1) & 255 || 1);
handle(0, peers[0].sendPlea(new TextEncoder().encode("hello from wasm"), "t1", now));
handle(0, peers[0].sendPlea(plea, "t2", now));
for (let round = 0; round < 100000 && host[0].settled.length < 2; round++) {
  if (wire.length) {
    const [from, bytes] = wire.shift();
    handle(1 - from, peers[1 - from].receive(bytes, now));
    continue;
  }
  const next = Math.min(...peers.map((p) => p.deadline() ?? Infinity));
  if (!Number.isFinite(next)) break;
  now = Math.max(now, next);
  handle(0, peers[0].tick(now));
  handle(1, peers[1].tick(now));
}
const accepted = host[1].records.filter((r) => r.record.type === "accepted");
const enqueued = host[0].records.filter((r) => r.record.type === "enqueued");
check(host[0].settled.join() === "true,true", "two pleas settled ok");
check(
  accepted.length === 2 &&
    new TextDecoder().decode(accepted[0].payload) === "hello from wasm" &&
    hex(accepted[1].payload) === hex(plea),
  "B accepted both pleas with exact bytes, in order",
);
check(
  enqueued.map((r) => r.record.tag).join() === "t1,t2" &&
    hex(enqueued[1].payload) === hex(plea),
  "enqueued records carry tags and payloads",
);
check(host[1].kinds.join() === "plea,plea", `deliver effects name their kind (${host[1].kinds.join()})`);
const cp = peers[0].checkpoint();
check(cp.length > 0 && JSON.parse(new TextDecoder().decode(cp)).revision === host[0].revision,
  "checkpoint is the last committed revision");
const status = JSON.parse(peers[0].status());
check(status.generation === 1 && status.outbox === 0 && status.pending === false, "status()");
let threw = false;
try {
  peers[0].confirm("1:999", now);
} catch {
  threw = true;
}
check(threw, "unknown token throws");
const restored = new wasm.MesaPeer(config(b), a.ring, cp, incarnation(3), now);
check(JSON.parse(restored.status()).revision === host[0].revision, "restore from checkpoint");
restored.free();
for (const p of peers) p.free();

const wasmBytes = fs.statSync(path.join(pkg, "mesa_wasm_bg.wasm")).size;
console.log(`wasm size ${wasmBytes} bytes`);
console.log(failures ? `smoke FAILED (${failures})` : "smoke ok");
process.exit(failures ? 1 : 0);
