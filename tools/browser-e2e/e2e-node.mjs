// Gate B: node end to end (doc/26 §9). Runs the browser host loop
// (web/mesa-host.js + FileStore) in node processes against native mesa-peer
// counterparts through two mesa-ws-relay instances.
//
//   node tools/browser-e2e/e2e-node.mjs [B1 B2 ...]
//
// Expects the binaries in $MESA_E2E_BIN and the wasm package in $MESA_E2E_PKG
// (run-node.sh builds them). Prints one JSON summary line per scenario and
// exits non-zero if any check fails.
import http from "node:http";
import crypto from "node:crypto";
import path from "node:path";
import { FileStore } from "./fs-store.mjs";
import { bundleRevisions, importBundle } from "../../web/mesa-host.js";
import {
  PKG,
  PORTS,
  PUBLIC_LARGE,
  PUBLIC_SMALL,
  RELAY_P,
  RELAY_S,
  TO_P,
  TO_S,
  freshDir,
  guestConfig,
  hex,
  identities,
  loadWasm,
  pattern,
  publisherConfig,
  reapExcept,
  relayDrained,
  sessionPeerConfig,
  sleep,
  startGuest,
  startPeer,
  startRelay,
} from "./lib.mjs";

const wasm = await loadWasm();
const ids = identities(wasm);
const logDir = freshDir("node");
const only = process.argv.slice(2);

let relayS = await startRelay("relay-s", PORTS.relayS, PORTS.session, PORTS.laneS, [], logDir);
const relayP = await startRelay("relay-p", PORTS.relayP, PORTS.publisher, PORTS.laneP, [], logDir);

// ---- helpers --------------------------------------------------------------------

class Checks {
  constructor() {
    this.list = [];
  }
  ok(cond, what) {
    this.list.push({ ok: !!cond, what });
    return !!cond;
  }
  get failed() {
    return this.list.filter((c) => !c.ok).map((c) => c.what);
  }
}

async function newStore(dir, withIdentity = true) {
  const store = await FileStore.open(path.join(dir, "store"));
  if (withIdentity) await store.saveIdentity(ids.browser.envelope);
  return store;
}

const sessionHost = () => ({ name: "session", relayUrl: RELAY_S, to: TO_S, config: guestConfig(ids.session) });
const readerHost = () => ({ name: "reader", relayUrl: RELAY_P, to: TO_P, config: guestConfig(ids.publisher) });

/** Wait for a new `open` on relay `r` after line index `from`. */
const relayOpen = (r, from) => r.waitLine((l) => l.event === "open", 15000, from);

async function finishGuest(guest) {
  guest.send("exit\n");
  const fin = await guest.waitLine((l) => l.event === "final", 10000);
  await guest.exited;
  return fin;
}

const records = (fin, host = "session") => fin.hosts[host].records;
const ofType = (fin, type, host = "session") => records(fin, host).filter((r) => r.record.type === type);

/**
 * One guest + one session mesa-peer. `peerFirst` starts the peer before the
 * guest (needed when the guest may die before its WebSocket opens).
 */
async function sessionRun({ dir, pleas = [], expect, peerExtra = {}, peerFirst = false, relay = relayS }) {
  const store = path.join(dir, "store");
  const plan = { pkg: PKG, store, hosts: [sessionHost()], pleas, expect, timeoutMs: 40000 };
  let peer;
  if (peerFirst) peer = startPeer("session-peer", sessionPeerConfig(ids, dir, peerExtra), dir);
  const mark = relay.lines.length;
  const guest = startGuest("guest", plan, dir);
  await relayOpen(relay, mark);
  if (!peerFirst) peer = startPeer("session-peer", sessionPeerConfig(ids, dir, peerExtra), dir);
  const ready = await guest.waitLine((l) => l.event === "ready" || l.event === "timeout", 45000);
  const report = await peer.report;
  const fin = await finishGuest(guest);
  await relayDrained(relay);
  return { ready, report, fin, guest };
}

function pleaChecks(c, fin, report, pleas) {
  const effects = (report.effects ?? []).map((e) => e.hex);
  c.ok(
    JSON.stringify(effects) === JSON.stringify(pleas.map((p) => p.hex)),
    `report effects hold exactly the ${pleas.length} pleas, once each, in order (got ${effects.length})`,
  );
  const settled = ofType(fin, "settlement");
  c.ok(settled.length === pleas.length && settled.every((r) => r.record.ok === true), `${pleas.length} settlement ok records`);
  for (const p of pleas) {
    const enq = ofType(fin, "enqueued").filter((r) => r.record.tag === p.tag);
    c.ok(enq.length === 1 && enq[0].payload === p.hex, `enqueued record for ${p.tag} carries the exact plea`);
  }
  c.ok(!fin.hosts.session.fatal, "no fatal host error");
}

// ---- scenarios ----------------------------------------------------------------

const scenarios = {};
const pleasB1 = (salt = 0) => [
  { host: "session", tag: `p24-${salt}`, hex: hex(pattern(24, 1 + salt)) },
  { host: "session", tag: `p16000-${salt}`, hex: hex(pattern(16000, 2 + salt)) },
];

// B1: browser -> peer, 24 B and 16,000 B back to back (fragmented).
scenarios.B1 = async (c) => {
  const dir = freshDir("node", "b1");
  await newStore(dir);
  const pleas = pleasB1();
  // Peer first, so the path is lossless from the first packet. The session
  // window is reported, not asserted: on loopback a 100 ms first retry can
  // fire before mesa-peer answers a 16,000 B poke, so a window decrease
  // happens here too in some runs (spurious timeout, not loss). B5's
  // window_decreases check is therefore weak evidence; drops.test > 0 plus
  // exact delivery is what proves retries crossed the WebSocket leg.
  const { ready, report, fin } = await sessionRun({ dir, pleas, expect: { settlements: 2 }, peerFirst: true });
  c.ok(ready.event === "ready", "guest reached two settlements");
  pleaChecks(c, fin, report, pleas);
  const big = relayS.events("close").at(-1);
  c.ok(big && big.ws_in >= 16, `relay carried the fragmented transfer (ws_in ${big?.ws_in})`);
  c.ok(big && big.udp_out === big.ws_in && big.udp_in === big.ws_out, "no relay drops on the lossless path");
  return { session: fin.hosts.session.status.session, close: big };
};

// B7: export the B1 bundle, import into an empty store, send a third plea.
scenarios.B7 = async (c) => {
  const b1 = path.join(freshDir("node", "b7"), "..", "b1");
  const dir = path.join(path.dirname(b1), "b7");
  const src = await FileStore.open(path.join(b1, "store"));
  const bundle = await src.exportBundle();
  c.ok(Object.keys(bundle.worlds).length === 1, "bundle holds the B1 world");
  const dst = await newStore(dir, false);
  for (const [what, bad] of [
    ["bare ring hex", ids.browser.ring],
    ["bare envelope", ids.browser.envelope],
  ]) {
    let refused = false;
    try {
      await importBundle({ wasm, store: dst, bundle: bad });
    } catch (e) {
      refused = !String(e.message).includes(ids.browser.ring.slice(0, 16));
    }
    c.ok(refused, `importing a ${what} is refused`);
  }
  c.ok((await dst.loadIdentity()) === null, "refused imports left the store empty");
  const ship = await importBundle({ wasm, store: dst, bundle: JSON.stringify(bundle) });
  c.ok(ship === ids.browser.ship, "bundle import restores the same @p");
  // The source deletes after a confirmed export, and only if nothing changed since.
  await src.deleteAll({ expect: bundleRevisions(bundle) });
  c.ok((await src.loadIdentity()) === null, "source store deleted after export");
  const third = { host: "session", tag: "b7-third", hex: hex(pattern(300, 7)) };
  const { ready, report, fin } = await sessionRun({
    dir,
    pleas: [third],
    expect: { settlements: 3 },
    peerExtra: { world: path.join(b1, "peer-world.json") },
  });
  c.ok(ready.event === "ready", "third plea settled");
  const enq = ofType(fin, "enqueued").find((r) => r.record.tag === third.tag);
  c.ok(enq?.record.id === "4/f/3", `third plea went out as sequence 3 (${enq?.record.id})`);
  const effects = report.effects.map((e) => e.hex);
  c.ok(effects.length === 3 && effects.filter((h) => h === third.hex).length === 1, "report holds the third plea once, after B1's two");
};

// B2: peer -> browser, 4,100 B.
scenarios.B2 = async (c) => {
  const dir = freshDir("node", "b2");
  await newStore(dir);
  const msg = hex(pattern(4100, 3));
  const { ready, report, fin } = await sessionRun({ dir, expect: { accepted: 1 }, peerExtra: { send: msg } });
  c.ok(ready.event === "ready", "guest accepted the plea");
  const acc = ofType(fin, "accepted");
  c.ok(acc.length === 1 && acc[0].payload === msg, "one accepted record with the exact 4,100 bytes");
  const ev = fin.hosts.session.accepted;
  c.ok(ev.length === 1 && ev[0].durable && ev[0].hex === msg, "onEvent(accepted) fired once, after the record was durable");
  c.ok(report.settlements.length === 1, `report has one settlement (${report.settlements.length})`);
};

// B3: public reads from the publisher through relay P.
scenarios.B3 = async (c) => {
  const dir = freshDir("node", "b3");
  await newStore(dir);
  const small = pattern(24, 5);
  const large = pattern(4115, 6);
  const plan = {
    pkg: PKG,
    store: path.join(dir, "store"),
    hosts: [readerHost()],
    reads: [
      { host: "reader", path: PUBLIC_SMALL },
      { host: "reader", path: PUBLIC_LARGE },
    ],
    expect: { reads: 2 },
    timeoutMs: 30000,
  };
  const mark = relayP.lines.length;
  const guest = startGuest("guest", plan, dir);
  await relayOpen(relayP, mark);
  const pub = startPeer(
    "publisher",
    publisherConfig(ids, dir, [
      [PUBLIC_SMALL, small],
      [PUBLIC_LARGE, large],
    ], { duration_ms: 8000 }),
    dir,
  );
  const ready = await guest.waitLine((l) => l.event === "ready" || l.event === "timeout", 35000);
  const fin = await finishGuest(guest);
  await pub.report;
  await relayDrained(relayP);
  c.ok(ready.event === "ready", "both reads finished");
  const reads = Object.fromEntries(fin.hosts.reader.reads.map((r) => [r.id, r]));
  c.ok(reads[1]?.ok && reads[1].hex === hex(small), "24 B public read returns exact bytes");
  c.ok(reads[2]?.ok && reads[2].hex === hex(large), "4,115 B public read returns exact bytes");
};

// B4a: crash after the enqueue commit is durable, before confirm.
scenarios.B4a = async (c) => {
  const dir = freshDir("node", "b4a");
  await newStore(dir);
  const plea = { host: "session", tag: "b4-crash", hex: hex(pattern(2000, 8)) };
  const plan = { pkg: PKG, store: path.join(dir, "store"), hosts: [sessionHost()], pleas: [plea], expect: { settlements: 1 }, timeoutMs: 40000 };
  const peer = startPeer("session-peer", sessionPeerConfig(ids, dir), dir);
  const g1 = startGuest("guest1", plan, dir, { MESA_E2E_CRASH: "enqueue:after_persist" });
  const exit1 = await g1.exited;
  c.ok(exit1.signal === "SIGKILL" && g1.events("crash").length === 1, "guest killed itself at enqueue:after_persist");
  await relayDrained(relayS);
  const g2 = startGuest("guest2", plan, dir);
  const ready = await g2.waitLine((l) => l.event === "ready" || l.event === "timeout", 40000);
  const report = await peer.report;
  const fin = await finishGuest(g2);
  await relayDrained(relayS);
  c.ok(g2.events("plea-skipped").length === 1, "restart reconciled the durable enqueued record (no re-send)");
  c.ok(ready.event === "ready", "restored guest settled the plea");
  c.ok(report.effects.length === 1 && report.effects[0].hex === plea.hex, `report has exactly one effect (${report.effects.length})`);
  c.ok(ofType(fin, "settlement").length === 1, "browser has exactly one settlement");
  c.ok(fin.hosts.session.status.host.restoredRevision > 0, "restart restored a checkpoint");
};

// B4b: crash after the accept commit is durable, before confirm.
scenarios.B4b = async (c) => {
  const dir = freshDir("node", "b4b");
  await newStore(dir);
  const msg = hex(pattern(4100, 9));
  const plan = { pkg: PKG, store: path.join(dir, "store"), hosts: [sessionHost()], expect: { accepted: 1 }, timeoutMs: 40000 };
  const mark = relayS.lines.length;
  const g1 = startGuest("guest1", plan, dir, { MESA_E2E_CRASH: "accept:after_persist" });
  await relayOpen(relayS, mark);
  const peer = startPeer("session-peer", sessionPeerConfig(ids, dir, { send: msg }), dir);
  const exit1 = await g1.exited;
  c.ok(exit1.signal === "SIGKILL" && g1.events("crash").length === 1, "guest killed itself at accept:after_persist");
  await relayDrained(relayS);
  const g2 = startGuest("guest2", plan, dir);
  const ready = await g2.waitLine((l) => l.event === "ready" || l.event === "timeout", 40000);
  const report = await peer.report;
  const fin = await finishGuest(g2);
  await relayDrained(relayS);
  c.ok(ready.event === "ready", "restored guest holds the accepted record");
  const acc = ofType(fin, "accepted");
  c.ok(acc.length === 1 && acc[0].payload === msg, `exactly one accepted record (${acc.length})`);
  c.ok(report.settlements.length === 1, `report has one settlement (${report.settlements.length})`);
};

// B8 (beyond doc/26 §9): the relay goes away mid-session and comes back. The
// host reconnects with backoff, calls reconnected() (a new attachment
// generation), and the plea that was retrying into the gap settles once.
scenarios.B8 = async (c) => {
  const dir = freshDir("node", "b8");
  await newStore(dir);
  const plea = { host: "session", tag: "b8", hex: hex(pattern(6000, 11)) };
  const plan = { pkg: PKG, store: path.join(dir, "store"), hosts: [sessionHost()], pleas: [plea], expect: { settlements: 1 }, timeoutMs: 40000 };
  const mark = relayS.lines.length;
  const guest = startGuest("guest", plan, dir);
  await relayOpen(relayS, mark);
  await guest.waitLine((l) => l.event === "plea-durable", 10000);
  await sleep(1000); // the poke retries into a lane with no listener
  await relayS.kill("SIGTERM");
  const down = relayS.events("close").at(-1);
  c.ok(down?.reason === "shutdown" && down.drops.udp_refused > 0, `first session refused, then shut down (${down?.reason})`);
  const peer = startPeer("session-peer", sessionPeerConfig(ids, dir, { duration_ms: 20000 }), dir);
  await sleep(1000);
  relayS = await startRelay("relay-s", PORTS.relayS, PORTS.session, PORTS.laneS, [], logDir);
  const ready = await guest.waitLine((l) => l.event === "ready" || l.event === "timeout", 40000);
  const report = await peer.report;
  const fin = await finishGuest(guest);
  await relayDrained(relayS);
  c.ok(ready.event === "ready", "plea settled after the relay came back");
  const st = fin.hosts.session.status;
  // Every open, the first included, moves to a new generation.
  c.ok(
    st.host.reconnects >= 1 && st.generation === st.host.opens + 1,
    `reconnected: generation ${st.generation}, opens ${st.host.opens}, reconnects ${st.host.reconnects}`,
  );
  c.ok(report.effects.length === 1 && report.effects[0].hex === plea.hex, `report holds the plea once (${report.effects.length})`);
  c.ok(ofType(fin, "settlement").length === 1, "one settlement");
  return { generation: st.generation, reconnects: st.host.reconnects, stalls: fin.hosts.session.stalls.length, sendDrops: st.host.sendDrops };
};

// B6: relay negatives.
function upgradeStatus(query) {
  return new Promise((resolve, reject) => {
    const r = http.request({
      host: "127.0.0.1",
      port: PORTS.relayS,
      path: `/mesa${query}`,
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": crypto.randomBytes(16).toString("base64"),
        "Sec-WebSocket-Protocol": "mesa-pact.v1",
      },
    });
    r.on("response", (res) => {
      res.resume();
      resolve(res.statusCode);
    });
    r.on("upgrade", (res, socket) => {
      socket.destroy();
      resolve(res.statusCode);
    });
    r.on("error", reject);
    r.end();
  });
}

scenarios.B6 = async (c) => {
  const dir = freshDir("node", "b6");
  const mark = relayS.lines.length;
  const status = await upgradeStatus("?to=127.0.0.1:39329");
  c.ok(status === 403, `non-allowlisted target gets 403 (${status})`);
  const refuse = await relayS.waitLine((l) => l.event === "refuse", 5000, mark);
  c.ok(refuse.status === 403 && refuse.reason === "allow", "relay logs refuse 403 allow");
  const peer = startPeer("session-peer", sessionPeerConfig(ids, dir, { duration_ms: 3000 }), dir);
  const ws = new WebSocket(`${RELAY_S}?to=${TO_S}`, "mesa-pact.v1");
  ws.binaryType = "arraybuffer";
  const closed = new Promise((resolve) => {
    ws.onclose = (e) => resolve(e.code);
  });
  await new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = reject;
  });
  ws.send(new Uint8Array(1473).fill(0x5a));
  const code = await Promise.race([closed, sleep(5000).then(() => "timeout")]);
  c.ok(code === 1009, `1473 B send closes the session (code ${code})`);
  await relayDrained(relayS);
  const close = relayS.events("close").at(-1);
  c.ok(close?.reason === "oversize" && close.udp_out === 0, `relay close reason oversize, udp_out 0 (${close?.reason})`);
  const report = await peer.report;
  c.ok(report.packets.filter((p) => p.direction === "receive").length === 0, "mesa-peer report shows no packet");
};

// B5: B1 through a lossy relay (every 5th datagram dropped each way).
scenarios.B5 = async (c) => {
  await relayS.kill("SIGTERM");
  relayS = await startRelay("relay-s-lossy", PORTS.relayS, PORTS.session, PORTS.laneS, ["--test-drop-every", "5"], logDir);
  try {
    const dir = freshDir("node", "b5");
    await newStore(dir);
    const pleas = pleasB1(10);
    const { ready, report, fin } = await sessionRun({
      dir,
      pleas,
      expect: { settlements: 2 },
      peerFirst: true,
      peerExtra: { duration_ms: 20000 },
    });
    c.ok(ready.event === "ready", "guest reached two settlements through loss");
    pleaChecks(c, fin, report, pleas);
    const close = relayS.events("close").at(-1);
    c.ok(close?.drops?.test > 0, `relay dropped datagrams (drops.test ${close?.drops?.test})`);
    const s = fin.hosts.session.status.session;
    c.ok(s.window_decreases > 0, `AIMD reacted: window_decreases ${s.window_decreases} (min ${s.window_min}, peak ${s.window_peak})`);
    return { session: s, drops: close?.drops };
  } finally {
    await relayS.kill("SIGTERM");
    relayS = await startRelay("relay-s", PORTS.relayS, PORTS.session, PORTS.laneS, [], logDir);
  }
};

// ---- run --------------------------------------------------------------------

const order = ["B1", "B7", "B2", "B3", "B4a", "B4b", "B8", "B6", "B5"];
let failures = 0;
for (const name of order) {
  if (only.length && !only.includes(name) && !(name === "B7" && only.includes("B7"))) continue;
  if (name === "B7" && only.length && !only.includes("B1")) {
    // B7 needs B1's world.
    await scenarios.B1(new Checks());
  }
  const c = new Checks();
  const t0 = Date.now();
  let info;
  try {
    info = await scenarios[name](c);
  } catch (e) {
    c.ok(false, `threw: ${e.stack ?? e}`);
  }
  // Leave no guest or peer behind for the next scenario (only a failed
  // scenario can leave one); the relays are shared and stay up.
  const reaped = await reapExcept([relayS, relayP]);
  if (reaped.length) {
    c.ok(false, `left running and killed: ${reaped.join(", ")}`);
    await relayDrained(relayS).catch(() => {});
    await relayDrained(relayP).catch(() => {});
  }
  const ok = c.failed.length === 0;
  if (!ok) failures++;
  console.log(
    JSON.stringify({ gate: "B", scenario: name, ok, ms: Date.now() - t0, checks: c.list.length, failed: c.failed, info }),
  );
}
await relayS.kill("SIGTERM");
await relayP.kill("SIGTERM");
console.log(JSON.stringify({ gate: "B", ok: failures === 0, failures }));
process.exit(failures ? 1 : 0);
