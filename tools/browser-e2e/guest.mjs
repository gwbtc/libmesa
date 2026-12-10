// The node "browser": runs web/mesa-host.js with FileStore, exactly as the
// page runs it with IndexedDB (doc/26 §9 Gate B).
//
//   node guest.mjs PLAN.json
//
// PLAN: {pkg, store, hosts: [{name, relayUrl, to, config}],
//        pleas: [{host, tag, hex}], reads: [{host, path}],
//        expect: {settlements, accepted, reads}, timeoutMs,
//        rewrap: {ring}}
//
// `rewrap.ring` (hex) replaces the stored ring for this run only: the same
// seed and dat wrapped around other evidence, so the same @p and the same
// stored worlds. The stored envelope is add-only and is not changed. A ring
// that names another ship is refused. Prints "rewrapped" with the SHA-256 of
// the pass now in use.
//
// Prints JSON lines on stdout: "started", then "ready" (expectations met) or
// "timeout", then keeps serving until stdin says "exit" (or closes), then
// "final" with records and status, and exits. The process holds one identity
// (no lock in node; one process per identity).
//
// MESA_E2E_CRASH=enqueue:after_persist | accept:after_persist makes the
// process SIGKILL itself after that commit is durable and before confirm.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { pathToFileURL } from "node:url";
import { FileStore } from "./fs-store.mjs";
import { MesaHost, fromHex, openIdentity, toHex } from "../../web/mesa-host.js";

const plan = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const verbose = process.env.MESA_E2E_VERBOSE === "1";
const out = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);

const wasm = await import(pathToFileURL(path.join(plan.pkg, "mesa_wasm.js")).href);
wasm.initSync({ module: fs.readFileSync(path.join(plan.pkg, "mesa_wasm_bg.wasm")) });

const store = await FileStore.open(plan.store);
const opened = await openIdentity({ wasm, store, domain: "mesa-test", lock: false });
if (!opened) {
  out({ event: "error", text: "no identity in store" });
  process.exit(2);
}
let identity = { ship: opened.identity.ship, ring: opened.identity.ring };
opened.identity.free();
if (plan.rewrap) {
  let again;
  try {
    again = wasm.identityFromRing(fromHex(plan.rewrap.ring), opened.envelope.domain);
  } catch (e) {
    out({ event: "error", text: `rewrap: ${e.message}` });
    process.exit(2);
  }
  if (again.ship !== identity.ship) {
    out({ event: "error", text: `rewrap: the ring names ${again.ship}, the store holds ${identity.ship}` });
    process.exit(2);
  }
  const pass = again.pass;
  identity = { ship: again.ship, ring: again.ring };
  again.free();
  out({ event: "rewrapped", ship: identity.ship, pass_bytes: pass.length, pass_sha256: crypto.createHash("sha256").update(pass).digest("hex") });
}

const crash = process.env.MESA_E2E_CRASH ?? "";
const [crashChange, crashPoint] = crash.split(":");
const crashRecord = { enqueue: "enqueued", accept: "accepted" }[crashChange];
if (crash && (!crashRecord || crashPoint !== "after_persist")) {
  out({ event: "error", text: `unsupported MESA_E2E_CRASH ${crash}` });
  process.exit(2);
}

const hosts = {};
const state = {}; // per host: reads, settled, accepted events, stalls, logs
for (const h of plan.hosts) {
  const s = { reads: [], settled: [], accepted: [], stalls: [], logs: 0, lastLogs: [], fatal: null };
  state[h.name] = s;
  const host = new MesaHost({
    wasm,
    store,
    identity,
    relayUrl: h.relayUrl,
    to: h.to,
    config: h.config,
    mirror: null,
    hooks: {
      afterPersist(record) {
        if (crashRecord && record.type === crashRecord) {
          out({ event: "crash", host: h.name, record });
          process.kill(process.pid, "SIGKILL");
        }
      },
    },
    onEvent(e) {
      if (verbose) out({ event: "host", host: h.name, e: { ...e, bytes: e.bytes ? e.bytes.length : undefined } });
      switch (e.type) {
        case "read":
          s.reads.push({ id: e.id, ok: e.ok, hex: e.bytes ? toHex(e.bytes) : null, text: e.text ?? null });
          break;
        case "settled":
          s.settled.push({ id: e.id ?? null, ok: e.ok, text: e.text ?? null, tag: e.tag ?? null });
          break;
        case "accepted": {
          // Durable at the moment the event fires: the record is on disk now.
          const file = store.worldFile(host.key);
          const onDisk = JSON.parse(fs.readFileSync(file, "utf8")).records.some(
            (r) => r.record.type === "accepted" && r.record.id === e.id,
          );
          s.accepted.push({ id: e.id, hex: e.bytes ? toHex(e.bytes) : null, durable: onDisk });
          break;
        }
        case "stalled":
          s.stalls.push(e.text);
          break;
        case "fatal":
          s.fatal = e.text;
          out({ event: "fatal", host: h.name, text: e.text });
          break;
        case "log":
          s.logs++;
          s.lastLogs.push(e.text);
          if (s.lastLogs.length > 20) s.lastLogs.shift();
          break;
        default:
      }
      check();
    },
  });
  hosts[h.name] = host;
}

async function summary() {
  const res = {};
  for (const [name, host] of Object.entries(hosts)) {
    const records = (await store.records(host.key)).map((r) => ({
      revision: r.revision,
      record: r.record,
      payload: r.payload ? toHex(r.payload) : null,
    }));
    res[name] = { key: host.key, records, status: host.status(), ...state[name] };
  }
  return { ship: identity.ship, hosts: res };
}

const expect = plan.expect ?? {};
let ready = false;
let checking = false;
async function check() {
  if (ready || checking) return;
  checking = true;
  try {
    let settlements = 0;
    let accepted = 0;
    let reads = 0;
    for (const host of Object.values(hosts)) {
      for (const r of await store.records(host.key)) {
        if (r.record.type === "settlement") settlements++;
        if (r.record.type === "accepted") accepted++;
      }
    }
    for (const s of Object.values(state)) reads += s.reads.length;
    if (
      settlements >= (expect.settlements ?? 0) &&
      accepted >= (expect.accepted ?? 0) &&
      reads >= (expect.reads ?? 0)
    ) {
      ready = true;
      out({ event: "ready", settlements, accepted, reads });
    }
  } finally {
    checking = false;
  }
}

for (const host of Object.values(hosts)) await host.start();
out({ event: "started", ship: identity.ship, hosts: Object.keys(hosts) });

// Reconcile after a restart: a tag with a durable "enqueued" record was sent.
const pleaPromises = [];
for (const p of plan.pleas ?? []) {
  const host = hosts[p.host];
  const sent = (await store.records(host.key)).some((r) => r.record.type === "enqueued" && r.record.tag === p.tag);
  if (sent) {
    out({ event: "plea-skipped", tag: p.tag });
    continue;
  }
  pleaPromises.push(
    host.sendPlea(fromHex(p.hex), p.tag).then(
      (r) => out({ event: "plea-durable", tag: p.tag, id: r.id }),
      (e) => out({ event: "plea-error", tag: p.tag, text: String(e.message ?? e) }),
    ),
  );
}
for (const r of plan.reads ?? []) hosts[r.host].readPublic(r.path);
await check();

const timeout = setTimeout(() => {
  if (!ready) out({ event: "timeout" });
}, plan.timeoutMs ?? 30000);

const statusTimer = verbose
  ? setInterval(() => out({ event: "status", s: Object.fromEntries(Object.entries(hosts).map(([n, h]) => [n, h.status()])) }), 2000)
  : null;

const rl = readline.createInterface({ input: process.stdin });
let finishing = false;
async function finish() {
  if (finishing) return;
  finishing = true;
  clearTimeout(timeout);
  if (statusTimer) clearInterval(statusTimer);
  await Promise.race([Promise.allSettled(pleaPromises), new Promise((r) => setTimeout(r, 100))]);
  out({ event: "final", ready, ...(await summary()) });
  for (const host of Object.values(hosts)) host.stop();
  rl.close();
  setTimeout(() => process.exit(0), 50);
}
rl.on("line", (line) => {
  if (line.trim() === "exit") finish();
});
rl.on("close", finish);
