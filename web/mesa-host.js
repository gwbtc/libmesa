// JS host loop for the libmesa browser client (doc/26 §5.4).
//
// One ES module with no dependencies. It runs unchanged in Chromium and in
// node >= 22: it uses only WebSocket, performance.now, crypto.getRandomValues
// and setTimeout (plus IndexedDB, localStorage and navigator.locks when they
// exist). The demo page and both end-to-end harnesses import it.
//
// The wasm module is passed in already initialised: browsers call
// `await init()`, node calls `initSync({module: bytes})`.

export const ENVELOPE_FORMAT = "libmesa-current-ring/v1";
export const BUNDLE_FORMAT = "libmesa-guest-bundle/v1";
export const SUBPROTOCOL = "mesa-pact.v1";
export const LOCK_NAME = "mesa-web:identity";
const MIRROR_PREFIX = "mesa-web:rev:";
const INBOX_CAP = 1024;
const BUFFERED_CAP = 65536;
const BACKOFF_MIN = 250;
const BACKOFF_MAX = 5000;
const CONNECT_TIMEOUT = 10000;

// ---- bytes ---------------------------------------------------------------

export function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export function fromHex(s) {
  if (typeof s !== "string" || s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) {
    throw new Error("expected an even-length hex string");
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function randomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/** 16 fresh random bytes, redrawn if all zero (doc/26 §5.4.6). */
export function freshIncarnation() {
  for (;;) {
    const i = randomBytes(16);
    if (i.some((b) => b !== 0)) return i;
  }
}

export const nowMs = () => Math.floor(performance.now());

export function worldKey(local, remote) {
  return `${local}>${remote}`;
}

// ---- identity envelope and bundles (doc/26 §4.7, §5.4.10) ----------------

/** The only stored or exported form of a ring. Never store the bare atom. */
export function makeEnvelope(identity) {
  return {
    format: ENVELOPE_FORMAT,
    framing: "mat",
    ring: toHex(identity.ring),
    domain: identity.domain,
  };
}

export function checkEnvelope(env) {
  if (!env || typeof env !== "object" || Array.isArray(env)) throw new Error("identity envelope must be an object");
  if (env.format !== ENVELOPE_FORMAT) throw new Error(`identity envelope format must be ${ENVELOPE_FORMAT}`);
  if (env.framing !== "mat") throw new Error('identity envelope framing must be "mat"');
  if (typeof env.domain !== "string" || !env.domain) throw new Error("identity envelope needs a domain");
  if (typeof env.ring !== "string" || env.ring.length < 2) throw new Error("identity envelope needs a ring");
  fromHex(env.ring); // shape check only; the message never echoes the bytes
  return { format: ENVELOPE_FORMAT, framing: "mat", ring: env.ring, domain: env.domain };
}

/**
 * Validate an export bundle. Accepts a JSON string or a parsed object. A bare
 * ring, a bare envelope or anything else is refused (doc/26 §4.7, §5.4.10).
 */
export function parseBundle(input) {
  let b = input;
  if (typeof input === "string") {
    try {
      b = JSON.parse(input);
    } catch {
      throw new Error(`not a ${BUNDLE_FORMAT} bundle`);
    }
  }
  if (!b || typeof b !== "object" || Array.isArray(b) || b.format !== BUNDLE_FORMAT) {
    throw new Error(`only ${BUNDLE_FORMAT} bundles can be imported (no bare rings)`);
  }
  const identity = checkEnvelope(b.identity);
  const worlds = {};
  const src = b.worlds ?? {};
  if (typeof src !== "object" || Array.isArray(src)) throw new Error("bundle worlds must be an object");
  for (const [key, w] of Object.entries(src)) {
    if (!w || typeof w !== "object" || Array.isArray(w)) throw new Error("bad bundle world");
    if (!Number.isSafeInteger(w.revision) || w.revision < 0) throw new Error("bad bundle world revision");
    fromHex(w.checkpoint);
    const records = Array.isArray(w.records) ? w.records : [];
    for (const r of records) {
      const rec = r?.record;
      if (
        !r ||
        typeof r !== "object" ||
        rec === null ||
        typeof rec !== "object" ||
        Array.isArray(rec) ||
        typeof rec.type !== "string" ||
        !Number.isSafeInteger(r.revision)
      ) {
        throw new Error("bad bundle record");
      }
      if (r.payload != null) fromHex(r.payload);
    }
    worlds[key] = { checkpoint: w.checkpoint, revision: w.revision, records };
  }
  return { format: BUNDLE_FORMAT, identity, worlds };
}

/**
 * Import a bundle into a store that holds no identity. The ring is checked by
 * the wasm module first, so a gw/release ring is refused before it is stored.
 */
export async function importBundle({ wasm, store, bundle }) {
  const parsed = parseBundle(bundle);
  if (await store.loadIdentity()) throw new Error("this store already holds an identity");
  const id = wasm.identityFromRing(fromHex(parsed.identity.ring), parsed.identity.domain);
  const ship = id.ship;
  id.free();
  await store.importBundle(parsed);
  return ship;
}

// ---- per-origin single writer (doc/26 §5.4.7) -----------------------------

let lockState = null; // null | Promise<boolean>

/**
 * Take the per-origin identity lock and hold it for the page's lifetime.
 * Resolves true when held; false when another tab holds it.
 */
export function acquireIdentityLock() {
  if (lockState) return lockState;
  const locks = globalThis.navigator?.locks;
  if (!locks) return Promise.reject(new Error("navigator.locks is unavailable"));
  lockState = new Promise((resolve, reject) => {
    locks
      .request(LOCK_NAME, { ifAvailable: true }, (lock) => {
        if (!lock) {
          resolve(false);
          return undefined;
        }
        resolve(true);
        return new Promise(() => {}); // held until the page unloads
      })
      .catch(reject);
  });
  lockState.then((held) => {
    if (!held) lockState = null;
  });
  return lockState;
}

/**
 * Take the lock, then load or create the one identity. `create` is called only
 * when nothing is stored; it returns "generate", a bundle to import, or null
 * (stay without an identity). Resolves to `{identity, envelope}` or null. The
 * returned `identity` is a wasm `Identity`; its ring is secret.
 *
 * Node harnesses pass `lock: false` and run one process per identity instead.
 */
export async function openIdentity({ wasm, store, domain, create = () => null, lock = true }) {
  if (lock && !(await acquireIdentityLock())) {
    throw new Error("the guest identity is open in another tab");
  }
  let env = await store.loadIdentity();
  if (!env) {
    const choice = await create();
    if (choice === "generate") {
      const seed = randomBytes(32);
      const id = wasm.generateIdentity(seed, domain);
      seed.fill(0);
      env = makeEnvelope(id);
      id.free();
      await store.saveIdentity(env); // add-only, strict; awaited before any connect
    } else if (choice && typeof choice === "object") {
      await importBundle({ wasm, store, bundle: choice });
      env = await store.loadIdentity();
    } else {
      return null;
    }
  }
  env = checkEnvelope(env);
  const identity = wasm.identityFromRing(fromHex(env.ring), env.domain);
  return { identity, envelope: env };
}

// ---- revision mirror (doc/26 §5.4.11) -------------------------------------

export function localStorageMirror(storage = globalThis.localStorage) {
  if (!storage) return null;
  return {
    get: (key) => {
      const v = storage.getItem(MIRROR_PREFIX + key);
      return v == null ? null : Number(v);
    },
    set: (key, revision) => storage.setItem(MIRROR_PREFIX + key, String(revision)),
    clear: (key) => storage.removeItem(MIRROR_PREFIX + key),
  };
}

// ---- IndexedDB store (doc/26 §5.4.8) ---------------------------------------

export const STALE_EXPORT = "the store changed after the export (a commit landed); export again before deleting";

/** {world key: revision} maps hold the same worlds at the same revisions. */
export function sameRevisions(a, b) {
  const ka = Object.keys(a);
  return ka.length === Object.keys(b).length && ka.every((k) => b[k] === a[k]);
}

/** {world key: revision} of a bundle, for `deleteAll({expect})`. */
export function bundleRevisions(bundle) {
  return Object.fromEntries(Object.entries(bundle.worlds).map(([k, w]) => [k, w.revision]));
}

const req = (r) =>
  new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
const done = (tx) =>
  new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("transaction failed"));
    tx.onabort = () => reject(tx.error ?? new Error("transaction aborted"));
  });

export class IndexedDbStore {
  constructor(db) {
    this.db = db;
  }

  static async open(name = "mesa-web") {
    const open = indexedDB.open(name, 1);
    open.onupgradeneeded = () => {
      const db = open.result;
      db.createObjectStore("identity");
      db.createObjectStore("worlds");
      const records = db.createObjectStore("records", { autoIncrement: true });
      records.createIndex("world", "world");
    };
    return new IndexedDbStore(await req(open));
  }

  tx(stores, mode) {
    return this.db.transaction(stores, mode, mode === "readwrite" ? { durability: "strict" } : undefined);
  }

  async loadIdentity() {
    return (await req(this.tx(["identity"], "readonly").objectStore("identity").get("self"))) ?? null;
  }

  async saveIdentity(envelope) {
    const tx = this.tx(["identity"], "readwrite");
    tx.objectStore("identity").add(checkEnvelope(envelope), "self"); // add: fails if "self" exists
    await done(tx);
  }

  async loadWorld(key) {
    const w = await req(this.tx(["worlds"], "readonly").objectStore("worlds").get(key));
    return w ? { checkpoint: w.checkpoint, revision: w.revision } : null;
  }

  async commit(key, { baseRevision, revision, checkpoint, record, payload }) {
    const tx = this.tx(["worlds", "records"], "readwrite");
    const worlds = tx.objectStore("worlds");
    const finished = done(tx);
    const current = await req(worlds.get(key));
    if ((current?.revision ?? 0) !== baseRevision) {
      tx.abort();
      await finished.catch(() => {});
      throw new Error(`commit CAS failed: stored ${current?.revision ?? 0}, base ${baseRevision}`);
    }
    worlds.put({ checkpoint: new Uint8Array(checkpoint), revision }, key);
    tx.objectStore("records").add({
      world: key,
      revision,
      record,
      payload: payload ? new Uint8Array(payload) : null,
    });
    await finished;
  }

  async records(key) {
    const all = await req(this.tx(["records"], "readonly").objectStore("records").index("world").getAll(key));
    return all.map((r) => ({ revision: r.revision, record: r.record, payload: r.payload }));
  }

  async worldKeys() {
    return (await req(this.tx(["worlds"], "readonly").objectStore("worlds").getAllKeys())).map(String);
  }

  /**
   * One readonly transaction over all three stores, so the bundle is a
   * snapshot: a commit lands wholly before or wholly after it. Stop every
   * MesaHost first (item 10), or a commit after the snapshot is not in it.
   */
  async exportBundle() {
    const tx = this.tx(["identity", "worlds", "records"], "readonly");
    const finished = done(tx);
    const worlds = tx.objectStore("worlds");
    const [identity, keys, values, records] = await Promise.all([
      req(tx.objectStore("identity").get("self")),
      req(worlds.getAllKeys()),
      req(worlds.getAll()),
      req(tx.objectStore("records").getAll()),
    ]);
    await finished;
    if (!identity) throw new Error("no identity to export");
    const out = {};
    keys.forEach((k, i) => {
      out[String(k)] = { checkpoint: toHex(values[i].checkpoint), revision: values[i].revision, records: [] };
    });
    for (const r of records) {
      out[r.world]?.records.push({
        revision: r.revision,
        record: r.record,
        payload: r.payload ? toHex(r.payload) : null,
      });
    }
    return { format: BUNDLE_FORMAT, identity, worlds: out };
  }

  async importBundle(bundle) {
    const b = parseBundle(bundle);
    const tx = this.tx(["identity", "worlds", "records"], "readwrite");
    tx.objectStore("identity").add(b.identity, "self");
    for (const [key, w] of Object.entries(b.worlds)) {
      tx.objectStore("worlds").add({ checkpoint: fromHex(w.checkpoint), revision: w.revision }, key);
      for (const r of w.records) {
        tx.objectStore("records").add({
          world: key,
          revision: r.revision,
          record: r.record,
          payload: r.payload == null ? null : fromHex(r.payload),
        });
      }
    }
    await done(tx);
  }

  /**
   * Delete the identity and every world: after a confirmed export only.
   * `expect` ({world key: revision}, from the bundle) makes the delete refuse,
   * atomically, if any world changed since the export.
   */
  async deleteAll({ expect } = {}) {
    const tx = this.tx(["identity", "worlds", "records"], "readwrite");
    const finished = done(tx);
    const worlds = tx.objectStore("worlds");
    const [keys, values] = await Promise.all([req(worlds.getAllKeys()), req(worlds.getAll())]);
    const current = Object.fromEntries(keys.map((k, i) => [String(k), values[i].revision]));
    if (expect && !sameRevisions(current, expect)) {
      tx.abort();
      await finished.catch(() => {});
      throw new Error(STALE_EXPORT);
    }
    for (const s of ["identity", "worlds", "records"]) tx.objectStore(s).clear();
    await finished;
    return Object.keys(current);
  }
}

// ---- the host loop (doc/26 §5.4) ---------------------------------------------

const TARGET = /^(\d{1,3}\.){3}\d{1,3}:\d{1,5}$/;

// Per wasm module: its live hosts, and whether it has trapped (API rule 7).
const hostsOf = new WeakMap(); // wasm module -> Set<MesaHost>
const trapped = new WeakSet(); // wasm modules that raised a RuntimeError
// Per store: world keys with a running host. Two hosts on one world would be
// two writers on one flow state (§5.4.7 within a page).
const runningWorlds = new WeakMap(); // store -> Set<world key>

const isTrap = (e) => typeof WebAssembly !== "undefined" && e instanceof WebAssembly.RuntimeError;

/**
 * A trap leaves the instance unusable (a Rust borrow flag can stay set, so
 * every later call throws). Poison every host that shares the module.
 */
function moduleTrapped(wasm, e) {
  trapped.add(wasm);
  for (const h of hostsOf.get(wasm) ?? []) h.poison(e);
}

export class MesaHost {
  /**
   * identity: a wasm Identity, or {ship, ring}. config: the §5.3 object.
   * onEvent(event): {type: "accepted"|"settled"|"read"|"stalled"|"log"|
   *   "send"|"receive"|"commit"|"ws"|"fatal", ...}.
   * decide(bytes, id) -> boolean, free of side effects (API rule 5).
   * hooks.afterPersist(record): test-only crash point between a durable
   *   commit and confirm.
   */
  constructor({
    wasm,
    store,
    identity,
    relayUrl,
    to,
    config,
    onEvent = () => {},
    decide = () => true,
    hooks = {},
    mirror = localStorageMirror(),
    WebSocketImpl = globalThis.WebSocket,
  }) {
    if (to != null && to !== "" && !TARGET.test(to)) throw new Error("to must be A.B.C.D:PORT");
    this.wasm = wasm;
    this.store = store;
    this.ring = new Uint8Array(identity.ring);
    this.ship = identity.ship;
    this.relayUrl = relayUrl;
    this.to = to || "";
    this.config = config;
    this.onEvent = onEvent;
    this.decideFn = decide;
    this.hooks = hooks;
    this.mirror = mirror;
    this.WebSocketImpl = WebSocketImpl;
    this.key = worldKey(identity.ship, config.remote.ship);
    this.claimed = false;
    this.idleWaiters = [];
    this.inbox = [];
    this.inboxPackets = 0;
    this.draining = false;
    this.timer = null;
    this.reconnectTimer = null;
    this.backoff = BACKOFF_MIN;
    this.ws = null;
    this.opens = 0;
    this.stopped = false;
    this.poisoned = null;
    this.revision = 0;
    this.readSeq = 0;
    this.waiters = new Map(); // tag -> {resolve, reject}
    this.counters = {
      sent: 0,
      sendDrops: 0,
      received: 0,
      inboxDrops: 0,
      textFrames: 0,
      reconnects: 0,
      connectFailures: 0,
      commits: 0,
    };
  }

  emit(event) {
    try {
      this.onEvent(event);
    } catch (e) {
      console.error("onEvent threw", e);
    }
  }

  /**
   * checkpoint -> new MesaPeer -> tick -> connect. Refuses a world another
   * host in this page is running, a module that has trapped, and a store
   * whose revision is below the rollback mirror (item 11).
   */
  async start() {
    if (this.peer || this.claimed) throw new Error("host already started");
    if (this.stopped) throw new Error("host is stopped");
    if (trapped.has(this.wasm)) throw new Error("the wasm module trapped; reload to restore from storage");
    let running = runningWorlds.get(this.store);
    if (!running) runningWorlds.set(this.store, (running = new Set()));
    if (running.has(this.key)) throw new Error(`world ${this.key} is already running in this page`);
    running.add(this.key);
    this.claimed = true;
    try {
      const world = await this.store.loadWorld(this.key);
      if (this.stopped) return;
      const mirrored = this.mirror?.get(this.key) ?? null;
      if (mirrored != null && mirrored > (world?.revision ?? 0)) {
        throw new Error(
          `the store was rolled back: stored revision ${world?.revision ?? 0} is below ${mirrored}; refusing to run this world`,
        );
      }
      this.revision = world?.revision ?? 0;
      this.peer = new this.wasm.MesaPeer(
        JSON.stringify(this.config),
        this.ring,
        world ? new Uint8Array(world.checkpoint) : undefined,
        freshIncarnation(),
        nowMs(),
      );
    } catch (e) {
      this.release();
      throw e;
    }
    let hosts = hostsOf.get(this.wasm);
    if (!hosts) hostsOf.set(this.wasm, (hosts = new Set()));
    hosts.add(this);
    this.restoredRevision = this.revision;
    // Collect the construction-time recover() before connecting (§5.4.3).
    await this.post({ type: "tick" });
    if (this.stopped || this.poisoned) {
      this.freePeer();
      return;
    }
    this.connect();
  }

  /** Give the world back so another host in this page may run it. */
  release() {
    if (!this.claimed) return;
    this.claimed = false;
    runningWorlds.get(this.store)?.delete(this.key);
    hostsOf.get(this.wasm)?.delete(this);
  }

  freePeer() {
    if (this.draining || !this.peer) return;
    const p = this.peer;
    this.peer = null;
    try {
      p.free();
    } catch {
      /* a trapped instance may refuse even this */
    }
  }

  // ---- mailbox ----

  post(input) {
    if (this.stopped || this.poisoned) {
      input.reject?.(new Error(this.poisoned ? "host is poisoned" : "host is stopped"));
      return Promise.resolve();
    }
    if (input.type === "packet") {
      if (this.inboxPackets >= INBOX_CAP) {
        this.counters.inboxDrops++;
        return Promise.resolve();
      }
      this.inboxPackets++;
    }
    return new Promise((resolve) => {
      input.done = resolve;
      this.inbox.push(input);
      if (!this.draining) this.drain();
    });
  }

  async drain() {
    this.draining = true;
    while (this.inbox.length && !this.stopped && !this.poisoned) {
      const input = this.inbox.shift();
      if (input.type === "packet") this.inboxPackets--;
      try {
        await this.handle(input);
      } catch (e) {
        if (isTrap(e)) moduleTrapped(this.wasm, e);
        else this.poison(e);
        input.reject?.(e);
      }
      input.done();
      this.arm();
    }
    for (const input of this.inbox.splice(0)) {
      input.reject?.(new Error("host stopped"));
      input.done();
    }
    this.inboxPackets = 0;
    this.draining = false;
    if (this.stopped) {
      this.freePeer();
      this.release();
    }
    for (const w of this.idleWaiters.splice(0)) w();
  }

  async handle(input) {
    const now = nowMs();
    const p = this.peer;
    switch (input.type) {
      case "tick":
        return this.apply(p.tick(now));
      case "packet":
        this.counters.received++;
        this.emit({ type: "receive", length: input.bytes.length });
        return this.apply(p.receive(input.bytes, now));
      case "open":
        // Every open is a fresh lane, the first included: sends made before
        // it were dropped, and work may have stalled while no relay was up
        // (spec/11: a fresh lane restores stalled work).
        this.emit({ type: "ws", state: "open", first: input.first });
        return this.apply(p.reconnected(now));
      case "close":
        this.emit({ type: "ws", state: "closed", code: input.code });
        return undefined;
      case "plea": {
        let effects;
        try {
          effects = p.sendPlea(input.bytes, input.tag, now);
        } catch (e) {
          if (e instanceof WebAssembly.RuntimeError) throw e;
          this.waiters.delete(input.tag);
          input.reject(e);
          return undefined;
        }
        return this.apply(effects);
      }
      case "read": {
        let effects;
        try {
          effects = p.readPublic(input.id, input.path, now);
        } catch (e) {
          if (e instanceof WebAssembly.RuntimeError) throw e;
          this.emit({ type: "read", id: input.id, ok: false, text: String(e.message ?? e) });
          return undefined;
        }
        return this.apply(effects);
      }
      default:
        throw new Error(`unknown input ${input.type}`);
    }
  }

  arm() {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    if (this.stopped || this.poisoned || !this.peer) return;
    const d = this.peer.deadline();
    if (d === undefined) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      this.post({ type: "tick" });
    }, Math.max(0, d - nowMs()));
  }

  poison(e) {
    if (this.poisoned) return;
    this.poisoned = e;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.emit({ type: "fatal", text: String(e?.message ?? e) });
    for (const w of this.waiters.values()) w.reject(e);
    this.waiters.clear();
    this.closeSocket();
    this.release();
  }

  // ---- effects: two passes (API rule 3) ----

  async apply(effects) {
    for (const e of effects) if (e.kind === "send") this.sendNow(e.bytes);
    for (const e of effects) {
      try {
        await this.handleEffect(e);
      } finally {
        e.free();
      }
    }
  }

  async handleEffect(e) {
    switch (e.kind) {
      case "send":
        return;
      case "commit": {
        // A stopped host persists nothing more: dropping an unconfirmed
        // proposal is the same as dying before the write (API rule 4), and
        // stop() promises that the store is quiet once it resolves.
        if (this.stopped) return;
        const record = JSON.parse(e.record);
        const payload = e.payload ?? null;
        const revision = e.revision;
        // Atomic, CAS on baseRevision. A failure or an uncertain outcome
        // poisons the host: never confirm, restore from storage instead.
        await this.store.commit(this.key, {
          baseRevision: e.baseRevision,
          revision,
          checkpoint: e.bytes,
          record,
          payload,
        });
        this.revision = revision;
        this.counters.commits++;
        this.mirror?.set(this.key, revision);
        this.hooks.afterPersist?.(record);
        this.emit({ type: "commit", record, revision });
        if (record.type === "accepted") {
          this.emit({ type: "accepted", id: record.id, kind: record.kind, bytes: payload });
        } else if (record.type === "enqueued") {
          const w = this.waiters.get(record.tag);
          if (w) {
            this.waiters.delete(record.tag);
            w.resolve({ id: record.id });
          }
        }
        if (this.peer && !this.stopped) await this.apply(this.peer.confirm(e.token, nowMs()));
        return;
      }
      case "deliver": {
        const bytes = e.bytes;
        const kind = e.messageKind ?? "plea";
        // Only a plea can be rejected; a boon is always accepted (the peer
        // would accept it anyway).
        let accept = true;
        if (kind === "plea") {
          try {
            accept = !!this.decideFn(bytes, e.id);
          } catch {
            accept = false;
          }
        }
        this.emit({ type: "deliver", id: e.id, kind, length: bytes.length, accept });
        if (this.peer && !this.stopped) await this.apply(this.peer.decide(e.id, accept, nowMs()));
        return;
      }
      case "settled": {
        const tag = e.tag;
        if (tag != null) {
          const w = this.waiters.get(tag);
          if (w) {
            this.waiters.delete(tag);
            w.reject(new Error(`plea ${tag} dropped unsent: ${e.text ?? "flow closed"}`));
          }
        }
        this.emit({ type: "settled", id: e.id, ok: e.ok, text: e.text, tag });
        return;
      }
      case "read":
        this.emit({ type: "read", id: Number(e.id), ok: e.ok, bytes: e.bytes, text: e.text });
        return;
      case "stalled":
        this.emit({ type: "stalled", text: e.text });
        return;
      default:
        this.emit({ type: e.kind, text: e.text });
    }
  }

  sendNow(bytes) {
    const ws = this.ws;
    if (ws && ws.readyState === 1 && ws.bufferedAmount <= BUFFERED_CAP) {
      ws.send(bytes);
      this.counters.sent++;
      this.emit({ type: "send", length: bytes.length });
    } else {
      this.counters.sendDrops++; // loss: endpoint retries cover it
    }
  }

  // ---- transport ----

  connect() {
    if (this.stopped || this.poisoned) return;
    const url = this.to ? `${this.relayUrl}?to=${this.to}` : this.relayUrl;
    let ws;
    try {
      ws = new this.WebSocketImpl(url, SUBPROTOCOL);
    } catch (e) {
      this.emit({ type: "log", text: `connect failed: ${e.message ?? e}` });
      this.scheduleReconnect();
      return;
    }
    ws.binaryType = "arraybuffer";
    this.ws = ws;
    let opened = false;
    // One exit path per socket. Browsers fire close after error; node 23's
    // WebSocket fires only error on a refused connect and stays CONNECTING,
    // so an error before open counts as the failure. A handshake that never
    // finishes is cut off by the connect timeout.
    const gone = (code) => {
      if (ws !== this.ws) return;
      clearTimeout(connectTimer);
      this.ws = null;
      if (!opened) this.counters.connectFailures++;
      try {
        ws.close();
      } catch {
        /* already closed */
      }
      this.post({ type: "close", code });
      this.scheduleReconnect();
    };
    const connectTimer = setTimeout(() => {
      if (!opened) gone(0);
    }, CONNECT_TIMEOUT);
    ws.onopen = () => {
      if (ws !== this.ws) return;
      clearTimeout(connectTimer);
      opened = true;
      this.backoff = BACKOFF_MIN;
      this.opens++;
      if (this.opens > 1) this.counters.reconnects++;
      this.post({ type: "open", first: this.opens === 1 });
    };
    ws.onmessage = (m) => {
      if (ws !== this.ws) return;
      if (typeof m.data === "string") {
        this.counters.textFrames++;
        return;
      }
      this.post({ type: "packet", bytes: new Uint8Array(m.data) });
    };
    ws.onerror = () => {
      if (!opened) gone(0);
    };
    ws.onclose = (ev) => gone(ev?.code);
  }

  scheduleReconnect() {
    if (this.stopped || this.poisoned || this.reconnectTimer) return;
    const wait = this.backoff;
    this.backoff = Math.min(this.backoff * 2, BACKOFF_MAX);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, wait);
  }

  closeSocket() {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    const ws = this.ws;
    this.ws = null;
    if (ws) {
      try {
        ws.close(1000);
      } catch {
        /* already closing */
      }
    }
  }

  // ---- commands ----

  /** Resolves with {id} once the plea's "enqueued" record is durable. */
  sendPlea(bytes, tag) {
    if (typeof tag !== "string" || tag.length < 1 || tag.length > 64) {
      return Promise.reject(new Error("tag must be 1..64 characters"));
    }
    if (this.waiters.has(tag)) return Promise.reject(new Error(`tag ${tag} is already in flight`));
    return new Promise((resolve, reject) => {
      this.waiters.set(tag, { resolve, reject });
      this.post({ type: "plea", bytes: new Uint8Array(bytes), tag, reject });
    });
  }

  /** Returns the host-chosen read id; the result arrives as a "read" event. */
  readPublic(path) {
    const id = ++this.readSeq;
    this.post({ type: "read", id, path });
    return id;
  }

  wsState() {
    if (!this.ws) return this.stopped ? "stopped" : "closed";
    return ["connecting", "open", "closing", "closed"][this.ws.readyState] ?? "unknown";
  }

  /** Host counters, plus the peer's status while the peer is usable. */
  status() {
    let peer = null;
    if (this.peer && !this.poisoned && !trapped.has(this.wasm)) {
      try {
        peer = JSON.parse(this.peer.status());
      } catch (e) {
        if (isTrap(e)) moduleTrapped(this.wasm, e);
        else this.poison(e);
      }
    }
    return {
      ...peer,
      host: {
        ...this.counters,
        ws: this.wsState(),
        opens: this.opens,
        revision: this.revision,
        restoredRevision: this.restoredRevision,
        poisoned: this.poisoned ? String(this.poisoned.message ?? this.poisoned) : null,
      },
    };
  }

  /**
   * Stop: close the socket, persist nothing more. Resolves once the input in
   * progress (and any commit write it started) has finished, so the store is
   * quiet: export after this resolves (item 10).
   */
  stop() {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.closeSocket();
    for (const w of this.waiters.values()) w.reject(new Error("host stopped"));
    this.waiters.clear();
    if (!this.draining) {
      this.freePeer();
      this.release();
      return Promise.resolve();
    }
    // The world is released when the input in progress finishes, so a new
    // host never loads a revision an in-flight write is about to replace.
    return new Promise((resolve) => this.idleWaiters.push(resolve));
  }
}
