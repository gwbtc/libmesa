// Demo page wiring (doc/26 §7). Every value from the query string, the
// network or storage reaches the DOM through textContent or attribute
// setters only.
import init, * as wasm from "./pkg/mesa_wasm.js";
import {
  IndexedDbStore,
  MesaHost,
  bundleRevisions,
  fromHex,
  localStorageMirror,
  openIdentity,
  toHex,
  worldKey,
} from "./mesa-host.js";

const $ = (id) => document.getElementById(id);
const SETTINGS_KEY = "mesa-web:last-settings";
const FIELDS = ["relay", "to", "ship", "key", "life", "domain", "agent", "rrelay", "rto", "rship", "rkey", "rlife", "rdomain"];
const LOG_CAP = 400;

const st = {
  store: null,
  identity: null, // {ship, ring, liveKey, domain}
  session: null,
  reader: null,
  readsViaSession: false, // the publisher is the session's ship (§7 Read)
  connecting: null, // the connect() in progress
  exported: null, // {world key: revision} of the last export, for the delete check
  settled: 0,
  stalls: 0,
};

// ---- DOM helpers ----------------------------------------------------------------

function setText(id, text) {
  $(id).textContent = String(text);
}

function log(kind, text = "") {
  const li = document.createElement("li");
  const t = new Date().toISOString().slice(11, 23);
  li.textContent = `${t} ${kind} ${text}`;
  const ol = $("log");
  ol.append(li);
  while (ol.children.length > LOG_CAP) ol.firstElementChild.remove();
  ol.scrollTop = ol.scrollHeight;
}

function preview(bytes) {
  try {
    const s = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    if (!/[\u0000-\u0008\u000e-\u001f]/.test(s)) return s;
  } catch {
    /* not UTF-8 */
  }
  return `hex ${toHex(bytes.slice(0, 64))}${bytes.length > 64 ? "…" : ""}`;
}

function field(name) {
  return $(`f-${name}`).value.trim();
}

function settings() {
  return Object.fromEntries(FIELDS.map((f) => [f, field(f)]));
}

function sameSettings(a, b) {
  return !!a && !!b && FIELDS.every((f) => (a[f] ?? "") === (b[f] ?? ""));
}

function storedSettings() {
  try {
    return JSON.parse(localStorage.getItem(SETTINGS_KEY) ?? "null");
  } catch {
    return null;
  }
}

function peerConfig(ship, key, life, domain, agent) {
  if (!/^[0-9a-fA-F]{64}$/.test(key)) throw new Error("remote key must be 64 hex characters");
  const lifeN = Number(life || 1);
  if (!Number.isSafeInteger(lifeN) || lifeN < 1) throw new Error("remote life must be a positive integer");
  return {
    domain: st.identity.domain,
    local_life: 1,
    remote: { ship, life: lifeN, rift: 0, key: key.toLowerCase(), domain: domain || "mesa-test" },
    agent: agent || "mesa-bytes",
    bone: 4,
    max_attempts: 30,
    retry_ms: 100,
    retry_max_ms: 1000,
    timeout_ms: 6000,
    window_max: 16,
    reader_window: 4,
  };
}

// ---- identity -------------------------------------------------------------------

function showIdentity() {
  const id = st.identity;
  setText("ship", id ? id.ship : "none");
  setText("live-key", id ? id.liveKey : "–");
  setText("domain", id ? id.domain : "–");
  $("generate").disabled = !!id;
  $("import-file").disabled = !!id;
  $("export").disabled = !id;
  $("connect").disabled = !id;
}

async function loadIdentity(create) {
  const opened = await openIdentity({ wasm, store: st.store, domain: "mesa-test", create });
  if (!opened) return null;
  const { identity } = opened;
  st.identity = { ship: identity.ship, ring: identity.ring, liveKey: identity.liveKey, domain: identity.domain };
  identity.free();
  showIdentity();
  await refreshStored();
  return st.identity;
}

async function importBundleText(text) {
  if (st.identity) throw new Error("an identity is already stored in this browser");
  const bundle = JSON.parse(text); // parseBundle re-validates the shape
  const id = await loadIdentity(() => bundle);
  if (!id) throw new Error("import failed");
  log("identity", `imported ${id.ship}`);
  return id.ship;
}

// Export is a snapshot (doc/26 §5.4.10): the hosts stop first, so no commit
// lands after the bundle is read, and the delete that follows refuses if one
// did (for example after a reconnect).
async function exportBundle() {
  if (st.session || st.reader || st.connecting) {
    await st.connecting?.catch(() => {});
    await stopHosts();
    log("session", "disconnected for export");
  }
  const bundle = await st.store.exportBundle();
  st.exported = bundleRevisions(bundle);
  const blob = new Blob([JSON.stringify(bundle)], { type: "application/json" });
  const a = $("export-link");
  if (a.href) URL.revokeObjectURL(a.href);
  a.href = URL.createObjectURL(blob);
  $("export-done").classList.remove("hidden");
  setText(
    "identity-msg",
    "Disconnected for export. Save the bundle, then delete it from this browser so only one copy is live. Connecting again first makes the bundle stale.",
  );
  return bundle;
}

async function deleteAfterExport() {
  await stopHosts();
  if (!st.exported) throw new Error("export the bundle first");
  const keys = await st.store.deleteAll({ expect: st.exported });
  st.exported = null;
  const mirror = localStorageMirror();
  for (const k of keys) mirror?.clear(k);
  localStorage.removeItem(SETTINGS_KEY);
  st.identity = null;
  $("export-done").classList.add("hidden");
  showIdentity();
  setText("identity-msg", "Identity and worlds deleted from this browser.");
}

// ---- stored state -------------------------------------------------------------------

function sessionKey() {
  const ship = field("ship");
  return st.identity && ship ? worldKey(st.identity.ship, ship) : null;
}

async function refreshStored() {
  const key = sessionKey();
  if (!key) return;
  const w = await st.store.loadWorld(key);
  setText("stored-revision", w ? w.revision : 0);
  await renderReceived();
}

async function renderReceived() {
  const key = sessionKey();
  const ul = $("received");
  ul.replaceChildren();
  if (!key) return;
  for (const r of await st.store.records(key)) {
    if (r.record?.type !== "accepted" || !r.payload) continue;
    const li = document.createElement("li");
    li.textContent = preview(r.payload);
    li.dataset.id = r.record.id;
    ul.append(li);
  }
}

// ---- connections ------------------------------------------------------------------

function onEvent(which, e) {
  switch (e.type) {
    case "send":
    case "receive":
      log(`${which} ${e.type}`, `${e.length} B`);
      return;
    case "commit":
      log(`${which} commit`, `rev ${e.revision} ${JSON.stringify(e.record)}`);
      if (which === "session") setText("stored-revision", e.revision);
      return;
    case "accepted":
      log(`${which} accepted`, `${e.id} ${e.bytes ? e.bytes.length : 0} B`);
      renderReceived().catch((err) => log("error", `received list: ${err.message ?? err}`));
      return;
    case "deliver":
      log(`${which} deliver`, `${e.kind ?? "plea"} ${e.id} ${e.length} B ${e.accept ? "accept" : "reject"}`);
      return;
    case "settled":
      if (e.ok) st.settled++;
      log(which, `${e.ok ? "settled ok" : "settled nack"} ${e.id ?? e.tag ?? ""} ${e.text ?? ""}`);
      return;
    case "read":
      log(`${which} read`, `${e.id} ${e.ok ? "ok" : "failed"} ${e.bytes ? `${e.bytes.length} B` : e.text ?? ""}`);
      setText("read-result", e.ok ? "ok" : `failed: ${e.text ?? ""}`);
      setText("read-len", e.bytes ? e.bytes.length : "–");
      setText("read-preview", e.bytes ? preview(e.bytes) : "–");
      return;
    case "stalled":
      st.stalls++;
      log(`${which} stalled`, e.text);
      return;
    case "ws":
      log(`${which} ws`, e.state + (e.code ? ` ${e.code}` : ""));
      return;
    case "fatal":
      log(`${which} FATAL`, `${e.text} (reload to restore from storage)`);
      setText("connection-msg", "The client stopped after an error; reload the page to restore from storage.");
      return;
    default:
      log(`${which} ${e.type}`, e.text ?? "");
  }
}

/** Stop both hosts; resolves once neither can write to the store. */
async function stopHosts() {
  const hosts = [st.session, st.reader].filter(Boolean);
  st.session = null;
  st.reader = null;
  st.readsViaSession = false;
  await Promise.all(hosts.map((h) => h.stop()));
}

function sameShip(a, b) {
  const norm = (x) => (x ?? "").trim().toLowerCase().replace(/^~/, "");
  return norm(a) !== "" && norm(a) === norm(b);
}

/** Start one host; it is visible to Disconnect before its first await. */
async function startHost(slot, which, opts) {
  const host = new MesaHost({ wasm, store: st.store, identity: st.identity, ...opts, onEvent: (e) => onEvent(which, e) });
  st[slot] = host;
  try {
    await host.start();
  } catch (e) {
    if (st[slot] === host) st[slot] = null;
    await host.stop();
    throw e;
  }
  return st[slot] === host ? host : null; // null: disconnected meanwhile
}

async function startHosts() {
  const s = settings();
  const config = peerConfig(s.ship, s.key, s.life, s.domain, s.agent);
  localStorage.setItem(SETTINGS_KEY, JSON.stringify(s));
  const host = await startHost("session", "session", { relayUrl: s.relay, to: s.to, config });
  if (!host) return;
  log("session", `started ${host.key} at revision ${host.revision}`);
  if (sameShip(s.rship, s.ship)) {
    // A second host on the same world would be a second writer on one flow
    // state; the session's own reader serves public reads from its ship.
    st.readsViaSession = true;
    log("publisher", "same ship as the session: public reads use the session connection");
  } else if (s.rrelay && s.rship && s.rkey) {
    const reader = await startHost("reader", "publisher", {
      relayUrl: s.rrelay,
      to: s.rto,
      config: peerConfig(s.rship, s.rkey, s.rlife, s.rdomain, s.agent),
    });
    if (!reader) return;
    log("publisher", `started ${reader.key}`);
  }
  setText("connection-msg", "");
}

/** Reentrant: a second call while one is in progress joins it. */
function connect() {
  if (!st.identity) return Promise.reject(new Error("generate or import an identity first"));
  if (st.connecting) return st.connecting;
  if (st.session) return Promise.resolve();
  st.connecting = startHosts().finally(() => {
    st.connecting = null;
  });
  return st.connecting;
}

async function sendPlea(bytes, tag) {
  if (!st.session) throw new Error("not connected");
  const r = await st.session.sendPlea(bytes, tag);
  log("plea", `${tag} durable as ${r.id}`);
  return r;
}

function readerHost() {
  return st.reader ?? (st.readsViaSession ? st.session : null);
}

function readPublic(path) {
  const h = readerHost();
  if (!h) throw new Error("no publisher connection");
  return h.readPublic(path);
}

function refreshStatus() {
  const h = st.session;
  if (!h) {
    setText("ws-state", "idle");
    return;
  }
  const s = h.status();
  setText("ws-state", s.host.ws);
  setText("reconnects", s.host.reconnects);
  setText("stalls", st.stalls);
  setText("revision", s.host.revision);
  setText("settled-count", st.settled);
  const w = s.session;
  if (w) setText("window", `${w.window ?? "–"} (min ${w.window_min}, peak ${w.window_peak}, decreases ${w.window_decreases})`);
  const r = readerHost();
  if (r) setText("read-ws", r === st.session ? `${r.wsState()} (session)` : r.wsState());
}

// ---- wiring -------------------------------------------------------------------------

function guard(fn, msgId) {
  return async (...args) => {
    try {
      await fn(...args);
    } catch (e) {
      setText(msgId, e.message ?? String(e));
      log("error", e.message ?? String(e));
    }
  };
}

function applyQuery() {
  const q = new URLSearchParams(location.search);
  for (const f of FIELDS) {
    const v = q.get(f);
    if (v != null) $(`f-${f}`).value = v; // attribute setter, never markup
  }
  return q.get("autostart") === "1";
}

async function boot() {
  const autostart = applyQuery();
  await init();
  st.store = await IndexedDbStore.open();
  showIdentity();
  await loadIdentity(() => null);

  $("generate").addEventListener(
    "click",
    guard(async () => {
      const id = await loadIdentity(() => "generate");
      log("identity", `generated ${id.ship}`);
    }, "identity-msg"),
  );
  $("export").addEventListener("click", guard(exportBundle, "identity-msg"));
  $("export-delete").addEventListener("click", guard(deleteAfterExport, "identity-msg"));
  $("import-file").addEventListener(
    "change",
    guard(async () => {
      const f = $("import-file").files[0];
      if (f) await importBundleText(await f.text());
    }, "identity-msg"),
  );
  $("connect").addEventListener("click", guard(connect, "connection-msg"));
  $("disconnect").addEventListener(
    "click",
    guard(async () => {
      await stopHosts();
      log("session", "disconnected");
    }, "connection-msg"),
  );
  $("f-ship").addEventListener("change", guard(refreshStored, "connection-msg"));
  $("send").addEventListener(
    "click",
    guard(async () => {
      const text = $("send-text").value;
      const bytes = $("send-mode").value === "hex" ? fromHex(text.trim()) : new TextEncoder().encode(text);
      await sendPlea(bytes, `ui-${Date.now()}`);
    }, "connection-msg"),
  );
  $("read").addEventListener(
    "click",
    guard(async () => {
      setText("read-result", "reading…");
      readPublic($("read-path").value.trim());
    }, "connection-msg"),
  );
  setInterval(() => {
    try {
      refreshStatus();
    } catch (e) {
      log("error", `status: ${e.message ?? e}`);
    }
  }, 300);

  // autostart only for a fresh origin or the exact settings of the last
  // session: a crafted link must not connect a stored @p elsewhere.
  if (autostart) {
    if (!st.identity) {
      await loadIdentity(() => "generate");
      await connect();
    } else if (sameSettings(settings(), storedSettings())) {
      await connect();
    } else {
      setText("connection-msg", "autostart skipped: these settings differ from the last session. Check them and press Connect.");
    }
  }
}

export const app = {
  ready: null,
  importBundle: importBundleText,
  sendPlea,
  readPublic,
  connect,
  exportBundle,
  deleteAfterExport,
  status: () => ({
    identity: st.identity ? { ship: st.identity.ship, liveKey: st.identity.liveKey } : null,
    session: st.session?.status() ?? null,
    reader: st.reader?.status() ?? null,
    readsViaSession: st.readsViaSession,
    settled: st.settled,
    stalls: st.stalls,
  }),
  records: async () => {
    const key = sessionKey();
    if (!key) return [];
    return (await st.store.records(key)).map((r) => ({
      revision: r.revision,
      record: r.record,
      payload: r.payload ? toHex(r.payload) : null,
    }));
  },
  storedWorld: async () => {
    const key = sessionKey();
    const w = key ? await st.store.loadWorld(key) : null;
    return w ? { revision: w.revision } : null;
  },
};

app.ready = boot().then(
  () => setText("boot", "ready"),
  (e) => {
    setText("boot", `failed: ${e.message ?? e}`);
    throw e;
  },
);
