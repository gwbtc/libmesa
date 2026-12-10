// Unit tests for the JS host loop (web/mesa-host.js, doc/26 §5.4) against a
// scripted fake wasm module, a fake WebSocket and an in-memory store. These
// reach paths the end-to-end gates cannot steer: a wasm trap, the first
// WebSocket open, a rolled-back store, two hosts on one world, stop() during a
// commit write, boon deliveries and pleas dropped by a closed flow.
//
//   node tools/browser-e2e/host-unit.mjs
//
// Exits non-zero on any failure. No network, no wasm build needed.
import { MesaHost, parseBundle } from "../../web/mesa-host.js";

let failures = 0;
const check = (cond, what) => {
  console.log(`${cond ? "ok  " : "FAIL"} ${what}`);
  if (!cond) failures++;
};
const tick = () => new Promise((r) => setTimeout(r, 0));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(cond, what, ms = 2000) {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(5);
  }
}

// ---- fakes ------------------------------------------------------------------

function effect(kind, fields = {}) {
  return { kind, ...fields, free() {} };
}

/** A wasm module whose MesaPeers run a per-test script. */
function fakeWasm(script = {}) {
  const peers = [];
  class MesaPeer {
    constructor(config) {
      this.config = JSON.parse(config);
      this.calls = [];
      this.trappedBorrow = false;
      peers.push(this);
    }
    call(name, args) {
      if (this.trappedBorrow) throw new Error("recursive use of an object detected which would lead to unsafe aliasing in rust");
      this.calls.push(name);
      return (script[name]?.(this, ...args) ?? []).map((e) => (e.free ? e : effect(e.kind, e)));
    }
    tick(...a) {
      return this.call("tick", a);
    }
    receive(...a) {
      return this.call("receive", a);
    }
    sendPlea(...a) {
      return this.call("sendPlea", a);
    }
    decide(...a) {
      return this.call("decide", a);
    }
    confirm(...a) {
      return this.call("confirm", a);
    }
    readPublic(...a) {
      return this.call("readPublic", a);
    }
    reconnected(...a) {
      return this.call("reconnected", a);
    }
    deadline() {
      if (this.trappedBorrow) throw new Error("recursive use of an object detected");
      return undefined;
    }
    status() {
      if (this.trappedBorrow) throw new Error("recursive use of an object detected");
      return JSON.stringify({ generation: 1 });
    }
    free() {}
  }
  return { MesaPeer, peers };
}

/** A WebSocket that opens on the next macrotask; the test can push messages. */
class FakeWS {
  static all = [];
  constructor(url, protocol) {
    this.url = url;
    this.protocol = protocol;
    this.readyState = 0;
    this.bufferedAmount = 0;
    this.sent = [];
    FakeWS.all.push(this);
    if (FakeWS.refuse) {
      setTimeout(() => this.onerror?.(), 0);
    } else {
      setTimeout(() => {
        if (this.readyState !== 0) return;
        this.readyState = 1;
        this.onopen?.();
      }, 0);
    }
  }
  send(b) {
    this.sent.push(b);
  }
  close() {
    if (this.readyState === 3) return;
    this.readyState = 3;
    setTimeout(() => this.onclose?.({ code: 1000 }), 0);
  }
  deliver(bytes) {
    this.onmessage?.({ data: new Uint8Array(bytes).buffer });
  }
}

class MemoryStore {
  constructor() {
    this.worlds = new Map();
    this.recs = [];
    this.commitDelay = 0;
  }
  async loadWorld(key) {
    return this.worlds.get(key) ?? null;
  }
  async commit(key, { baseRevision, revision, checkpoint, record, payload }) {
    if (this.commitDelay) await sleep(this.commitDelay);
    const cur = this.worlds.get(key)?.revision ?? 0;
    if (cur !== baseRevision) throw new Error(`commit CAS failed: stored ${cur}, base ${baseRevision}`);
    this.worlds.set(key, { checkpoint: new Uint8Array(checkpoint), revision });
    this.recs.push({ key, revision, record, payload });
  }
  async records(key) {
    return this.recs.filter((r) => r.key === key);
  }
}

const SHIP = "~sampel-palnet";
const config = (remote) => ({ domain: "mesa-test", remote: { ship: remote, life: 1, rift: 0, key: "00".repeat(32), domain: "mesa-test" } });
function host(wasm, store, remote = "~zod", extra = {}) {
  const events = [];
  const h = new MesaHost({
    wasm,
    store,
    identity: { ship: SHIP, ring: new Uint8Array(8) },
    relayUrl: "ws://127.0.0.1:39999/mesa",
    to: "127.0.0.1:39998",
    config: config(remote),
    mirror: null,
    WebSocketImpl: FakeWS,
    onEvent: (e) => events.push(e),
    ...extra,
  });
  h.events = events;
  return h;
}
const commit = (revision, record, token = `1:${revision}`) =>
  effect("commit", {
    record: JSON.stringify(record),
    bytes: new Uint8Array([revision]),
    payload: null,
    revision,
    baseRevision: revision - 1,
    token,
  });

// ---- 1. bundle validation -------------------------------------------------------

{
  const bundle = (records) => ({
    format: "libmesa-guest-bundle/v1",
    identity: { format: "libmesa-current-ring/v1", framing: "mat", ring: "00ff", domain: "mesa-test" },
    worlds: { "~a>~b": { checkpoint: "7b7d", revision: 1, records } },
  });
  const refused = (records) => {
    try {
      parseBundle(bundle(records));
      return false;
    } catch (e) {
      return /bad bundle record/.test(e.message);
    }
  };
  check(refused([{ revision: 1, record: null }]), "bundle: record null is refused");
  check(refused([{ revision: 1, record: [] }]), "bundle: record array is refused");
  check(refused([{ revision: 1, record: {} }]), "bundle: record without a string type is refused");
  check(refused([null]), "bundle: null entry is refused");
  check(!refused([{ revision: 1, record: { type: "accepted", id: "4/b/1" }, payload: "00" }]), "bundle: a well-formed record passes");
}

// ---- 2. the first open recovers ---------------------------------------------------

{
  const wasm = fakeWasm();
  const h = host(wasm, new MemoryStore());
  await h.start();
  await until(() => h.opens === 1, "first open");
  await until(() => !h.draining, "idle");
  const peer = wasm.peers[0];
  check(peer.calls.includes("reconnected"), "first open calls reconnected() (a fresh lane restores stalled work)");
  check(h.events.some((e) => e.type === "ws" && e.state === "open" && e.first), "first open is reported");
  await h.stop();
}

// ---- 3. a trap poisons every host on the module; status() stays usable -------------

{
  const wasm = fakeWasm({
    receive(peer) {
      peer.trappedBorrow = true; // as a stuck WasmRefCell borrow flag would
      throw new WebAssembly.RuntimeError("unreachable");
    },
  });
  const store = new MemoryStore();
  const a = host(wasm, store, "~zod");
  const b = host(wasm, store, "~nec");
  await a.start();
  await b.start();
  await until(() => a.opens === 1 && b.opens === 1, "both open");
  FakeWS.all.find((w) => w === a.ws).deliver([1, 2, 3]);
  await until(() => a.poisoned, "a poisoned");
  let st;
  let threw = null;
  try {
    st = a.status();
  } catch (e) {
    threw = e;
  }
  check(threw === null, `status() of a trapped host does not throw (${threw?.message ?? "ok"})`);
  check(st?.host?.poisoned?.includes("unreachable"), "status() reports the poison");
  check(!!b.poisoned, "a trap poisons the other host on the same module");
  check(b.events.some((e) => e.type === "fatal"), "the other host reports fatal");
  check(b.ws === null && a.ws === null, "both sockets closed");
  const c = host(wasm, store, "~bus");
  let refused = false;
  try {
    await c.start();
  } catch (e) {
    refused = /trapped/.test(e.message);
  }
  check(refused, "a new host refuses a trapped module");
  await a.stop();
  await b.stop();
}

// ---- 4. rollback detection (§5.4 item 11) -------------------------------------------

{
  const store = new MemoryStore();
  store.worlds.set(`${SHIP}>~zod`, { checkpoint: new Uint8Array([1]), revision: 3 });
  const mirror = (v) => ({ get: () => v, set() {}, clear() {} });
  const wasm = fakeWasm();
  const behind = host(wasm, store, "~zod", { mirror: mirror(5) });
  let msg = "";
  try {
    await behind.start();
  } catch (e) {
    msg = e.message;
  }
  check(/rolled back/.test(msg) && /below 5/.test(msg), `a store behind the mirror is refused (${msg})`);
  check(wasm.peers.length === 0, "no peer is constructed for a rolled-back world");
  const equal = host(wasm, store, "~zod", { mirror: mirror(3) });
  await equal.start();
  check(equal.revision === 3, "a store level with the mirror starts");
  await equal.stop();
}

// ---- 5. one host per world per page -------------------------------------------------

{
  const store = new MemoryStore();
  const wasm = fakeWasm();
  const first = host(wasm, store, "~zod");
  const second = host(wasm, store, "~zod");
  const [r1, r2] = await Promise.allSettled([first.start(), second.start()]);
  check(r1.status === "fulfilled", "the first host on a world starts");
  check(r2.status === "rejected" && /already running/.test(r2.reason.message), "a second host on the same world is refused");
  check(wasm.peers.length === 1, "only one peer exists for the world");
  const other = host(wasm, store, "~nec");
  await other.start();
  check(true, "a host on another world starts alongside");
  await first.stop();
  const third = host(wasm, store, "~zod");
  await third.start();
  check(true, "after stop() the world can run again");
  await third.stop();
  await other.stop();
}

// ---- 6. stop() quiesces: the write in flight finishes, nothing after it lands --------

{
  const store = new MemoryStore();
  store.commitDelay = 50;
  let batch = 0;
  const wasm = fakeWasm({
    tick() {
      batch++;
      // The construction-time tick yields two commits in one batch.
      return batch === 1 ? [commit(1, { type: "open" }), commit(2, { type: "other" })] : [];
    },
    confirm() {
      return [];
    },
  });
  const h = host(wasm, store, "~zod");
  const started = h.start();
  await sleep(10); // the first commit write is in flight
  let resolvedAt = null;
  const stopped = h.stop().then(() => {
    resolvedAt = store.recs.length;
  });
  await stopped;
  await started.catch(() => {});
  check(resolvedAt === 1, `stop() resolves after the in-flight write (records then: ${resolvedAt})`);
  await sleep(120);
  check(store.recs.length === 1, `nothing is persisted after stop() (records: ${store.recs.length})`);
  check(!wasm.peers[0].calls.includes("confirm"), "a stopped host never confirms");
}

// ---- 7. boons are never put to decide(); pleas are --------------------------------

{
  let decided = [];
  const asked = [];
  const wasm = fakeWasm({
    receive(peer, bytes) {
      return [effect("deliver", { id: bytes[0] === 1 ? "4/f/1" : "4/b/1", messageKind: bytes[0] === 1 ? "boon" : "plea", bytes: new Uint8Array(bytes) })];
    },
    decide(peer, id, accept) {
      decided.push([id, accept]);
      return [];
    },
  });
  const h = host(wasm, new MemoryStore(), "~zod", {
    decide: (bytes, id) => {
      asked.push(id);
      return false;
    },
  });
  await h.start();
  await until(() => h.opens === 1, "open");
  h.ws.deliver([1]);
  h.ws.deliver([2]);
  await until(() => decided.length === 2, "two decisions");
  check(JSON.stringify(decided) === JSON.stringify([["4/f/1", true], ["4/b/1", false]]), `boon accepted, plea rejected (${JSON.stringify(decided)})`);
  check(asked.join() === "4/b/1", "the decide callback sees only the plea");
  const ev = h.events.filter((e) => e.type === "deliver").map((e) => e.kind);
  check(ev.join() === "boon,plea", "deliver events carry the kind");
  await h.stop();
}

// ---- 8. a plea dropped by a closed flow rejects its sendPlea promise ------------------

{
  const wasm = fakeWasm({
    sendPlea(peer, bytes, tag) {
      return [effect("settled", { id: undefined, ok: false, text: "flow closed", tag })];
    },
  });
  const h = host(wasm, new MemoryStore(), "~zod");
  await h.start();
  const r = await Promise.race([
    h.sendPlea(new Uint8Array([1]), "t1").then(
      () => "resolved",
      (e) => `rejected: ${e.message}`,
    ),
    sleep(1000).then(() => "pending"),
  ]);
  check(/^rejected: plea t1 dropped unsent/.test(r), `sendPlea settles when the flow drops the plea (${r})`);
  check(h.events.some((e) => e.type === "settled" && e.tag === "t1" && e.ok === false), "the drop is reported with its tag");
  await h.stop();
}

await tick();
console.log(failures ? `host-unit FAILED (${failures})` : "host-unit ok");
process.exit(failures ? 1 : 0);
