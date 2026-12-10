// Gate D (doc/26 §9): the browser client against a REAL Urbit ship running
// the gw/final kernel, through mesa-ws-relay. Disposable test pier only:
// never point this at an operational ship.
//
//   node tools/browser-e2e/urbit-live.mjs boot      # create + configure the pier, then stop it
//   node tools/browser-e2e/urbit-live.mjs node      # node host loop (web/mesa-host.js) scenarios
//   node tools/browser-e2e/urbit-live.mjs browser   # headless Chromium driving web/test.html
//   node tools/browser-e2e/urbit-live.mjs tail      # a guest of another domain: dat tail, evidence, 704 B pass, the one-fragment ceiling
//   node tools/browser-e2e/urbit-live.mjs rewrap    # restart a guest with its ring re-wrapped around new evidence
//   node tools/browser-e2e/urbit-live.mjs all       # boot if the pier is missing, then node, browser, tail, rewrap
//   node tools/browser-e2e/urbit-live.mjs config    # print the resolved paths and ports, start nothing
//
// Environment (see doc/26 §9 Gate D for how to obtain each input):
//   MESA_LIVE_DIR          scratch root (required): pier, logs, urbit-evidence/
//   MESA_LIVE_VERE         gw-vere executable (vere e8986f4 from the release tarball)
//   MESA_LIVE_PILL         a solid pill BUILT FROM gw/final (doc/26 Gate D; not an older pill)
//   MESA_LIVE_ARVO         <gw/final checkout>/pkg/arvo; becomes the kernel during boot
//   MESA_E2E_BIN           directory holding mesa-ws-relay (default: repo target/release)
//   MESA_E2E_PKG           wasm package directory (web/build.sh output)
//   MESA_E2E_NODE_MODULES  node_modules holding playwright (browser mode)
//   MESA_LIVE_LOOM         loom exponent (default 31)
//   MESA_LIVE_PIER         the pier (default $MESA_LIVE_DIR/pier)
//   MESA_LIVE_EVIDENCE     where logs and evidence go (default $MESA_LIVE_DIR/urbit-evidence)
//   MESA_LIVE_TAIL_DOMAIN  the second domain, for `tail` and `rewrap` (default cheap)
//
// Ports (all loopback), each with its own variable so that two harnesses can
// run side by side: ship Ames UDP 39400 (MESA_LIVE_PORT_AMES), ship HTTP
// 39480 (_HTTP), gateway 39429 (_GATEWAY), node relay 39402 (_RELAY_NODE)
// and its lane 39410 (_LANE_NODE), browser relay 39403 (_RELAY_BROWSER) and
// its lane 39411 (_LANE_BROWSER), page 39430 (_WEB). The ship's ports are
// given to vere on every start, so an existing pier moves with them.
//
// Every process is started here, tracked by PID, and stopped here. The ship
// is stopped with SIGTERM to its king; if it has not exited after 30 s the
// king and then its serf are SIGKILLed by PID (safe for a disposable pier).
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "../..");
const LIVE = process.env.MESA_LIVE_DIR;
if (!LIVE) {
  console.error("MESA_LIVE_DIR is required (scratch root for the pier and evidence)");
  process.exit(2);
}
const VERE = process.env.MESA_LIVE_VERE ?? path.join(LIVE, "runtime/x/gw-vere");
const PILL = process.env.MESA_LIVE_PILL ?? path.join(LIVE, "runtime/gw-final-solid.pill");
const ARVO = process.env.MESA_LIVE_ARVO ?? path.join(LIVE, "urbit-final/pkg/arvo");
const BIN = process.env.MESA_E2E_BIN ?? path.join(REPO, "target/release");
const PKG = process.env.MESA_E2E_PKG ?? path.join(LIVE, "pkg");
const LOOM = process.env.MESA_LIVE_LOOM ?? "31";
const PIER = path.resolve(process.env.MESA_LIVE_PIER || path.join(LIVE, "pier"));
const EVID = path.resolve(process.env.MESA_LIVE_EVIDENCE || path.join(LIVE, "urbit-evidence"));
const FIXTURES = path.join(HERE, "fixtures");

const usageError = (text) => {
  console.error(text);
  process.exit(2);
};
/** A port from the environment, or its default. Anything but 1..65535 is refused. */
function portFrom(name, fallback) {
  const v = process.env[name];
  if (v === undefined || v === "") return fallback;
  if (!/^[1-9]\d{0,4}$/.test(v) || Number(v) > 65535) usageError(`${name}=${v}: expected a port, 1..65535`);
  return Number(v);
}
const PORT = {
  ames: portFrom("MESA_LIVE_PORT_AMES", 39400),
  http: portFrom("MESA_LIVE_PORT_HTTP", 39480),
  gateway: portFrom("MESA_LIVE_PORT_GATEWAY", 39429),
  relayN: portFrom("MESA_LIVE_PORT_RELAY_NODE", 39402),
  laneN: portFrom("MESA_LIVE_PORT_LANE_NODE", 39410),
  relayB: portFrom("MESA_LIVE_PORT_RELAY_BROWSER", 39403),
  laneB: portFrom("MESA_LIVE_PORT_LANE_BROWSER", 39411),
  web: portFrom("MESA_LIVE_PORT_WEB", 39430),
};
{
  // UDP: the ship's Ames port and the two lanes. TCP: everything else.
  const clash = (names) => {
    const seen = new Map();
    for (const n of names) {
      if (seen.has(PORT[n])) usageError(`ports ${seen.get(PORT[n])} and ${n} are both ${PORT[n]}`);
      seen.set(PORT[n], n);
    }
  };
  clash(["ames", "laneN", "laneB"]);
  clash(["http", "gateway", "relayN", "relayB", "web"]);
}
const SHIP_TO = `127.0.0.1:${PORT.ames}`;
const DOMAIN = "mesa-test";
// A second PKI domain on the same ship, served by a second copy of the
// provider fixture. Guests of this domain carry a dat tail and evidence.
const TAIL_DOMAIN = process.env.MESA_LIVE_TAIL_DOMAIN || "cheap";
if (!/^[a-z][a-z0-9-]{0,30}$/.test(TAIL_DOMAIN) || TAIL_DOMAIN === DOMAIN || TAIL_DOMAIN === "browser-probe") {
  usageError(`MESA_LIVE_TAIL_DOMAIN=${TAIL_DOMAIN}: expected an agent name other than ${DOMAIN}`);
}
const MODES = ["boot", "configure", "node", "browser", "tail", "rewrap", "all", "config"];
const mode = process.argv[2] ?? "all";
if (!MODES.includes(mode)) usageError(`usage: urbit-live.mjs ${MODES.join("|")}`);
if (mode === "config") {
  console.log(JSON.stringify({ dir: LIVE, pier: PIER, evidence: EVID, tail_domain: TAIL_DOMAIN, ports: PORT }, null, 2));
  process.exit(0);
}
const AGENT = "browser-probe";
const PUBLIC_SMALL = `publ/1/g/x/1/${AGENT}//1/small`;
const PUBLIC_LARGE = `publ/1/g/x/1/${AGENT}//1/large`;

fs.mkdirSync(EVID, { recursive: true });
fs.mkdirSync(path.join(EVID, "commands"), { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (b) => Buffer.from(b).toString("hex");
const sha256 = (b) => crypto.createHash("sha256").update(b).digest("hex");
const stamp = () => new Date().toISOString();
const say = (o) => {
  const line = JSON.stringify({ t: stamp(), ...o });
  console.log(line);
  fs.appendFileSync(path.join(EVID, "run.jsonl"), `${line}\n`);
};

/** Same bytes as lib.mjs pattern(n, salt) and +pattern in browser-probe.hoon. */
function pattern(n, salt = 0) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + 7 + salt * 13) & 255;
  return out;
}

// ---- nouns: jam / cue / @uw / @ux --------------------------------------------------

const atomOf = (bytes) => {
  let a = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) a = (a << 8n) | BigInt(bytes[i]);
  return a;
};
const cord = (s) => atomOf(new TextEncoder().encode(s));
const bitlen = (a) => (a === 0n ? 0n : BigInt(a.toString(2).length));
function bytesOf(a, width) {
  const out = new Uint8Array(width ?? Number((bitlen(a) + 7n) / 8n));
  for (let i = 0; i < out.length; i++) {
    out[i] = Number(a & 255n);
    a >>= 8n;
  }
  return out;
}

/** jam without back-references (valid input to +cue). Cells are [head, tail]. */
function jam(noun) {
  let out = 0n;
  let pos = 0n;
  const put = (bits, len) => {
    out |= bits << pos;
    pos += len;
  };
  const mat = (a) => {
    if (a === 0n) return put(1n, 1n);
    const b = bitlen(a);
    const c = bitlen(b);
    put(0n, c);
    put(1n, 1n);
    put(b & ((1n << (c - 1n)) - 1n), c - 1n);
    put(a, b);
  };
  const go = (n) => {
    if (Array.isArray(n)) {
      put(1n, 1n);
      put(0n, 1n);
      go(n[0]);
      go(n[1]);
    } else {
      put(0n, 1n);
      mat(BigInt(n));
    }
  };
  go(noun);
  return out;
}

/** +cue with back-references; returns [head, tail] arrays and BigInt atoms. */
function cue(a) {
  const refs = new Map();
  const bit = (i) => (a >> i) & 1n;
  const rub = (i) => {
    let c = 0n;
    while (bit(i + c) === 0n) {
      c++;
      if (c > 64n) throw new Error("cue: bad length");
    }
    if (c === 0n) return [1n, 0n];
    const b = ((a >> (i + c + 1n)) & ((1n << (c - 1n)) - 1n)) | (1n << (c - 1n));
    const v = (a >> (i + c + c)) & ((1n << b) - 1n);
    return [c + c + b, v];
  };
  const go = (i) => {
    if (bit(i) === 0n) {
      const [w, v] = rub(i + 1n);
      refs.set(i, v);
      return [w + 1n, v];
    }
    if (bit(i + 1n) === 0n) {
      const [wh, h] = go(i + 2n);
      const [wt, t] = go(i + 2n + wh);
      const n = [h, t];
      refs.set(i, n);
      return [2n + wh + wt, n];
    }
    const [w, v] = rub(i + 2n);
    if (!refs.has(v)) throw new Error("cue: bad back-reference");
    return [w + 2n, refs.get(v)];
  };
  return go(0n)[1];
}

const UW = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-~";
function scotUw(a) {
  if (a === 0n) return "0w0";
  const d = [];
  while (a > 0n) {
    d.unshift(UW[Number(a & 63n)]);
    a >>= 6n;
  }
  const g = [];
  while (d.length) g.unshift(d.splice(Math.max(0, d.length - 5)).join(""));
  return `0w${g.join(".")}`;
}
function scotUx(a) {
  const h = a.toString(16);
  const g = [];
  for (let i = h.length; i > 0; i -= 4) g.unshift(h.slice(Math.max(0, i - 4), i));
  return `0x${g.join(".")}`;
}

// ---- identities --------------------------------------------------------------------

const wasm = await import(pathToFileURL(path.join(PKG, "mesa_wasm.js")).href);
wasm.initSync({ module: fs.readFileSync(path.join(PKG, "mesa_wasm_bg.wasm")) });

function identity(seed) {
  const id = wasm.generateIdentity(seed, DOMAIN);
  const out = {
    seed: hex(seed),
    ship: id.ship,
    key: id.liveKey,
    pass: hex(id.pass),
    ring: hex(id.ring),
    envelope: { format: "libmesa-current-ring/v1", framing: "mat", ring: hex(id.ring), domain: DOMAIN },
  };
  id.free();
  return out;
}
const fixedSeed = (label) => crypto.createHash("sha256").update(`libmesa browser e2e ${label}`).digest();
// The ship's identity is deterministic, so the pier and the harness agree.
const SHIP = identity(fixedSeed("urbit-ship"));

// A life-1 suite-C pass is 'c' | genesis | live | mat(dat), with genesis = live
// and dat = q:(mat %domain) (doc/26 §4): the domain is mat-framed twice.
const MAT_DOMAIN = hex(bytesOf(matAtom(matAtom(cord(DOMAIN)))));
function matAtom(a) {
  // q:(mat a) as an atom; 520 bits into the pass, so byte-aligned there.
  const b = bitlen(a);
  const c = bitlen(b);
  return (1n << c) | ((b & ((1n << (c - 1n)) - 1n)) << (c + 1n)) | (a << (c + c));
}
const passFromKey = (key) => `63${key}${key}${MAT_DOMAIN}`;
if (passFromKey(SHIP.key) !== SHIP.pass) throw new Error("pass layout check failed for the ship identity");

const shipName = (p) => p.replace(/^~/, "");

/**
 * Ames drops a comet whose default sponsor is a galaxy before it asks any
 * provider (+al-take-proof wants a star or a comet). The default sponsor is
 * the name's low 16 bits, so those names end in a word whose first syllable
 * is "doz" (a zero high byte): one seed in 256. Nothing in libmesa filters
 * them; a minter draws another seed.
 */
const usableName = (p) => !/-doz[a-z]{3}$/.test(p);
function usableSeed(domain = DOMAIN) {
  for (;;) {
    const seed = crypto.randomBytes(32);
    const id = wasm.generateIdentity(seed, domain);
    const ship = id.ship;
    id.free();
    if (usableName(ship)) return seed;
  }
}

// ---- identities with a dat tail and evidence (doc/26 §4.11) ---------------------------
//
// The shape comet.cheap mints, assembled here bit by bit as a minter would:
//   dat = mat(%domain) | mat(1) | mat(provider) | mat(subject)
//   xtr = any bytes ending in 0x01, so the atom is minimal
//   ring = 'C' | seed | genesis | mat(dat) | xtr,  pass = 'c' | genesis | live | mat(dat) | xtr
// The provider fixture checks no evidence: it admits an exact pass.

/** The bit length of q:(mat a). */
const matBits = (a) => (a === 0n ? 1n : 2n * bitlen(bitlen(a)) + bitlen(a));
/** Atoms laid end to end from bit 0, each as its mat. */
function mats(atoms) {
  let out = 0n;
  let pos = 0n;
  for (const a of atoms) {
    out |= matAtom(a) << pos;
    pos += matBits(a);
  }
  return out;
}
const tailDat = (domain, provider, subject) => mats([cord(domain), 1n, cord(provider), cord(subject)]);
/** tag | first[32] | second[32] | mat(dat) | xtr, as bytes. */
function layout(tag, first, second, dat, xtr) {
  const a = BigInt(tag) | (atomOf(first) << 8n) | (atomOf(second) << 264n) | (matAtom(dat) << 520n) | (atomOf(xtr) << (520n + matBits(dat)));
  return bytesOf(a);
}
/** n evidence bytes: 0x01, a pattern, and the final 0x01. */
function evidence(n, salt) {
  const xtr = pattern(n, salt);
  xtr[0] = 1;
  xtr[n - 1] = 1;
  return xtr;
}
/** The evidence length that makes a pass over `dat` exactly `bytes` long. */
const evidenceBytesFor = (dat, bytes) => bytes - Number((520n + matBits(dat)) / 8n);

/**
 * A life-1 identity in TAIL_DOMAIN for `seed`, with this tail and evidence.
 * The ring is assembled here; the wasm module imports it and derives the
 * pass and the name, which must agree with the layout above.
 */
function tailedIdentity(seed, { provider, subject, xtr }) {
  const plain = wasm.generateIdentity(seed, TAIL_DOMAIN);
  const key = Buffer.from(plain.liveKey, "hex");
  plain.free();
  const dat = tailDat(TAIL_DOMAIN, provider, subject);
  const ring = layout(0x43, seed, key, dat, xtr);
  const id = wasm.identityFromRing(ring, TAIL_DOMAIN);
  const out = {
    ship: id.ship,
    key: id.liveKey,
    pass: hex(id.pass),
    ring: hex(id.ring),
    envelope: { format: "libmesa-current-ring/v1", framing: "mat", ring: hex(id.ring), domain: TAIL_DOMAIN },
    dat: hex(bytesOf(dat)),
    xtr: hex(xtr),
    layoutPass: hex(layout(0x63, key, key, dat, xtr)),
  };
  id.free();
  return out;
}
/** A seed whose name under this tail is usable (see usableName). */
function tailedSeed(tail) {
  for (;;) {
    const seed = crypto.randomBytes(32);
    if (usableName(tailedIdentity(seed, { ...tail, xtr: evidence(86, 0) }).ship)) return seed;
  }
}
/**
 * The first-contact proof a guest serves: jam([%open-packet pass sndr 1 rcvr
 * life]), as +al-take-proof cues it. One fragment holds 1,024 bytes.
 */
const proofBytes = (passHex, sender, receiver) =>
  bytesOf(jam([cord("open-packet"), [atomOf(Buffer.from(passHex, "hex")), [sender, [1n, [receiver, 1n]]]]])).length;
const ONE_FRAGMENT = 1024;

// ---- the gateway (dawn's lamp and turf; release vere is built with unsafe-dawn) -----

function startGateway() {
  const log = path.join(EVID, "gateway.log");
  const turf = [[cord("invalid"), [cord("native-test"), 0n]], 0n];
  const server = http.createServer((req, res) => {
    fs.appendFileSync(log, `${stamp()} ${req.method} ${req.url}\n`);
    let value;
    if (req.url.includes("=lamp=")) value = 0n;
    else if (req.url.includes("=turf=")) value = turf;
    else {
      res.writeHead(404).end();
      return;
    }
    const data = Buffer.from(bytesOf(jam(value)));
    res.writeHead(200, { "Content-Type": "application/x-urb-jam", "Content-Length": data.length });
    res.end(data);
  });
  return new Promise((resolve) => server.listen(PORT.gateway, "127.0.0.1", () => resolve(server)));
}

// ---- the ship ----------------------------------------------------------------------

const live = new Set();
function killAll() {
  for (const p of live) {
    try {
      process.kill(p.pid, "SIGKILL");
    } catch {
      /* gone */
    }
  }
}
process.on("exit", killAll);
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => process.exit(130));

/** A child whose stdout and stderr lines are kept, logged and awaitable. */
class Child {
  constructor(name, cmd, args, { logFile, env, stdin = "ignore" }) {
    this.name = name;
    this.lines = [];
    this.waiters = [];
    this.log = fs.createWriteStream(logFile, { flags: "a" });
    this.log.write(`\n==== ${stamp()} ${cmd} ${args.join(" ")}\n`);
    this.child = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: [stdin, "pipe", "pipe"] });
    this.pid = this.child.pid;
    live.add(this);
    for (const stream of [this.child.stdout, this.child.stderr]) {
      let buf = "";
      stream.on("data", (d) => {
        buf += d;
        let i;
        while ((i = buf.search(/[\r\n]/)) >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 1);
          if (line.length) this.onLine(line);
        }
      });
    }
    this.exited = new Promise((resolve) => {
      this.child.on("exit", (code, signal) => {
        live.delete(this);
        this.exit = { code, signal };
        this.log.write(`==== ${stamp()} exit ${JSON.stringify(this.exit)}\n`);
        for (const w of [...this.waiters]) w.check(true);
        resolve(this.exit);
      });
    });
  }
  onLine(line) {
    const clean = line.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "");
    this.log.write(`${clean}\n`);
    let obj;
    try {
      obj = JSON.parse(clean);
    } catch {
      obj = { text: clean };
    }
    this.lines.push(obj);
    for (const w of [...this.waiters]) w.check(false);
  }
  waitLine(pred, timeoutMs, from = 0) {
    return new Promise((resolve, reject) => {
      const w = {
        check: (ended) => {
          for (let i = from; i < this.lines.length; i++) {
            if (pred(this.lines[i])) {
              this.waiters.splice(this.waiters.indexOf(w), 1);
              clearTimeout(w.t);
              resolve(this.lines[i]);
              return;
            }
          }
          if (ended) {
            this.waiters.splice(this.waiters.indexOf(w), 1);
            clearTimeout(w.t);
            reject(new Error(`${this.name} exited before the expected line`));
          }
        },
      };
      w.t = setTimeout(() => {
        this.waiters.splice(this.waiters.indexOf(w), 1);
        reject(new Error(`${this.name}: timed out after ${timeoutMs} ms`));
      }, timeoutMs);
      this.waiters.push(w);
      w.check(this.exit !== undefined);
    });
  }
  text(from = 0) {
    return this.lines.slice(from).map((l) => l.text ?? JSON.stringify(l));
  }
  events(name, from = 0) {
    return this.lines.slice(from).filter((l) => l.event === name);
  }
  send(s) {
    this.child.stdin?.write(s);
  }
  async kill(signal = "SIGTERM") {
    if (this.exit === undefined) {
      try {
        process.kill(this.pid, signal);
      } catch {
        /* gone */
      }
    }
    return this.exited;
  }
}

function childPids(pid) {
  const r = spawnSync("ps", ["-A", "-o", "pid=,ppid="], { encoding: "utf8" });
  return r.stdout
    .split("\n")
    .map((l) => l.trim().split(/\s+/).map(Number))
    .filter(([, pp]) => pp === pid)
    .map(([p]) => p);
}
const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

let ship = null;
let serfPid = null;

function portBusy(proto, port) {
  const r = spawnSync("lsof", ["-nP", proto === "udp" ? `-iUDP:${port}` : `-iTCP:${port}`, ...(proto === "tcp" ? ["-sTCP:LISTEN"] : [])]);
  return r.status === 0;
}

async function startShip({ create }) {
  const args = ["-t", "-L", "--loom", LOOM, "-p", String(PORT.ames), "--http-port", String(PORT.http), "-b", "127.0.0.1", "--no-dock"];
  if (create) {
    const feed = path.join(LIVE, "ship.feed");
    // feed:jael [[%2 ~] who rift=0 [life=1 ring] ~]; private test material, mode 0600
    const shipAtom = shipAtomOf(SHIP.ship);
    const fed = [[2n, 0n], [shipAtom, [0n, [[1n, atomOf(Buffer.from(SHIP.ring, "hex"))], 0n]]]];
    fs.writeFileSync(feed, `${scotUw(jam(fed))}\n`, { mode: 0o600 });
    args.push("-B", PILL, "-A", ARVO, "-c", PIER, "-w", shipName(SHIP.ship), "-k", feed, "--gateway", `http://127.0.0.1:${PORT.gateway}`);
  } else {
    args.push(PIER);
  }
  ship = new Child("ship", VERE, args, { logFile: path.join(EVID, "ship.log"), stdin: "pipe" });
  say({ event: "ship-start", pid: ship.pid, create, args });
  return ship;
}

/** @p text -> atom, via the wasm identity parser's inverse: ask vere eval. */
function shipAtomOf(p) {
  const r = spawnSync(VERE, ["eval"], { input: `\`@ux\`${p}\n`, encoding: "utf8", timeout: 120000 });
  const m = r.stdout.replace(/\x1b\[[0-9;]*m/g, "").match(/0x[0-9a-f.]+/);
  if (!m) throw new Error(`could not parse ${p}: ${r.stdout} ${r.stderr}`);
  return BigInt(m[0].replace(/\./g, ""));
}

async function waitLive(timeoutMs) {
  // vere prints "pier (N): live" once the event log is replayed and the
  // ship is running; the dojo prompt follows.
  await ship.waitLine((l) => /pier \(\d+\): live/.test(l.text ?? ""), timeoutMs);
  const kids = childPids(ship.pid);
  serfPid = kids[0] ?? null;
  for (let i = 0; i < 600 && !fs.existsSync(path.join(PIER, ".urb/conn.sock")); i++) await sleep(100);
  say({ event: "ship-live", king: ship.pid, serf: serfPid });
}

async function stopShip() {
  if (!ship || ship.exit !== undefined) return;
  const king = ship.pid;
  const serf = serfPid ?? childPids(king)[0] ?? null;
  say({ event: "ship-stop", king, serf });
  try {
    process.kill(king, "SIGTERM");
  } catch {
    /* gone */
  }
  const done = await Promise.race([ship.exited.then(() => true), sleep(30000).then(() => false)]);
  if (!done) {
    say({ event: "ship-stop-hung", king });
    await ship.kill("SIGKILL");
  }
  for (let i = 0; serf && alive(serf) && i < 100; i++) await sleep(100);
  if (serf && alive(serf)) {
    say({ event: "serf-kill", serf });
    try {
      process.kill(serf, "SIGKILL");
    } catch {
      /* gone */
    }
  }
  ship = null;
  serfPid = null;
}

// ---- control: Hoon strands through khan --------------------------------------------
//
// The same %fyrd/%ted-eval exchange as investigation/native/control.py, except
// that the socket is opened by a path relative to the pier: a scratch pier's
// absolute .urb/conn.sock path exceeds macOS's 104-byte AF_UNIX limit.

const hoonCord = (s) => s.replace(/\\/g, "\\\\").replace(/'/g, "\\'").replace(/\n/g, "\\0a");
const SOCKET_EXCHANGE = `
import socket, sys
data = sys.stdin.buffer.read()
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(120)
    s.connect('.urb/conn.sock')
    s.sendall(data)
    def read(n):
        out = b''
        while len(out) < n:
            chunk = s.recv(n - len(out))
            if not chunk:
                raise EOFError('control socket closed')
            out += chunk
        return out
    head = read(5)
    sys.stdout.buffer.write(head + read(int.from_bytes(head[1:], 'little')))
`;

let commandSeq = 0;
function control(name, source, { install } = {}) {
  const file = path.join(EVID, "commands", `${Date.now()}-${String(++commandSeq).padStart(3, "0")}-${name}.hoon`);
  fs.writeFileSync(file, source);
  let src = source;
  if (install) {
    if (!/^\/[a-z0-9/-]+$/.test(install)) throw new Error(`bad install path ${install}`);
    src =
      "=/  m  (strand ,vase)\n" +
      `;<  ~  bind:m  (send-raw-card [%pass /write %arvo %c %info %base %& ~[[${install} %ins %hoon !>('${hoonCord(source)}')]]])\n` +
      "(pure:m !>('written'))";
  }
  const record = (o) =>
    fs.appendFileSync(path.join(EVID, "actions.jsonl"), `${JSON.stringify({ t: stamp(), name, file: path.basename(file), install, ...o })}\n`);
  const command = `[0 %fyrd %base %khan-eval %noun %ted-eval '${hoonCord(src)}']\n`;
  // `vere eval` writes stdout without blocking and exits: through a pipe its
  // output is cut at 8,192 bytes (a truncated request then hangs the socket).
  // Hand it a file instead.
  const viaFile = (args, input) => {
    const out = path.join(LIVE, `.control-${process.pid}.out`);
    const fd = fs.openSync(out, "w", 0o600);
    try {
      const r = spawnSync(VERE, args, { input, stdio: ["pipe", fd, "pipe"], timeout: 120000 });
      if (r.status !== 0) throw new Error(`control ${name}: vere ${args.join(" ")} failed: ${String(r.stderr).slice(-300)}`);
    } finally {
      fs.closeSync(fd);
    }
    const data = fs.readFileSync(out);
    fs.rmSync(out);
    return data;
  };
  const jammed = viaFile(["eval", "-jn"], command);
  const ex = spawnSync("python3", ["-I", "-c", SOCKET_EXCHANGE], { cwd: PIER, input: jammed, timeout: 130000, maxBuffer: 1 << 26 });
  if (ex.status !== 0) {
    record({ status: ex.status, signal: ex.signal, stderr: String(ex.stderr).slice(-2000) });
    throw new Error(`control ${name}: socket exchange failed (${ex.signal ?? ex.status}): ${String(ex.stderr).slice(-400)}`);
  }
  const result = viaFile(["eval", "-cn"], ex.stdout).toString("utf8").trim();
  const ok = result.includes("%avow 0");
  record({ ok, result: result.length > 4000 ? `${result.slice(0, 4000)}…` : result });
  if (!ok) throw new Error(`control ${name} failed: ${result.slice(0, 800)}`);
  return result;
}
const strand = (body) => `=/  m  (strand ,vase)\n${body}`;
/** The atoms of a %fyrd result noun, flattened in order (hex or decimal). */
const hexAtoms = (s) =>
  [...s.slice(s.indexOf("%noun") + 5).matchAll(/(?<![%\w])(0x[0-9a-f]+|\d+)(?![\w.])/g)].map((m) => BigInt(m[1]));

function pokeOur(name, agent, noun) {
  return control(name, strand(`;<  ~  bind:m  (poke-our %${agent} %noun !>(${noun}))\n(pure:m !>(%dispatched))\n`));
}
const allow = (id, provider = DOMAIN) =>
  pokeOur(`allow-${shipName(id.ship).slice(0, 13)}`, provider, `[%allow ${id.ship} ${scotUx(atomOf(Buffer.from(id.pass, "hex")))}]`);
/** Hoon @ud literal: dots every three digits from the right. */
const scotUd = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ".");
const sendFromShip = (name, to, bytes) =>
  pokeOur(name, AGENT, `[%send ${to} [%octs ${scotUd(bytes.length)} ${scotUx(atomOf(bytes))}]]`);

/** Lines the ship printed for browser-probe since line index `from`. */
function probeLines(from = 0) {
  return ship.text(from).filter((t) => t.includes("browser-probe "));
}
const deliveryLine = (who, bytes) => `'browser-probe delivery ${who} ${bytes.length} ${sha256(bytes)}'`;
const ACK_OK = /'browser-probe ack \/send\/~[a-z-]+ ok'/;
const countDeliveries = (who, bytes, from = 0) => probeLines(from).filter((t) => t.includes(deliveryLine(who, bytes))).length;

// ---- kernel identity checks ----------------------------------------------------------

function kernelChecks() {
  // gw/final's cric: a fresh life-1 suite-C pass is ['c' ugn cry (mat dat)]
  // with ugn = cry; gw/release's puts the tweaked key in the second field.
  const res = control(
    "kernel-pit",
    strand(
      "=/  c  (pit:nu:cric:crypto 512 (shaz 'libmesa-contact-c') %c q:(mat %mesa-test))\n" +
        "(pure:m !>([`@ux`fig:ex:c `@ux`pub:ex:c]))\n",
    ),
  );
  const [, pass] = hexAtoms(res);
  const pb = bytesOf(pass);
  const gwFinalLayout = pb[0] === 0x63 && hex(pb.slice(1, 33)) === hex(pb.slice(33, 65));
  // Our own deed: the pass the running jael holds for us.
  const deedRes = control(
    "own-deed",
    strand(
      ";<  our=@p  bind:m  get-our\n;<  now=@da  bind:m  get-time\n" +
        "=/  deed  .^([@ud =pass (unit @)] %j /(scot %p our)/deed/(scot %da now)/(scot %p our)/1)\n" +
        "=/  cic  (com:nu:cric:crypto pass.deed)\n" +
        "(pure:m !>([`@ux`pass.deed `@ux`fig:ex:cic `@ux`sgn:ded:ex:cic]))\n",
    ),
  );
  const [deedPass, deedFig, deedKey] = hexAtoms(deedRes);
  const out = {
    pit_pass: hex(pb),
    gw_final_layout: gwFinalLayout,
    deed_pass: hex(bytesOf(deedPass)),
    deed_pass_equals_libmesa: hex(bytesOf(deedPass)) === SHIP.pass,
    deed_fig_equals_ship: deedFig === shipAtomOf(SHIP.ship),
    deed_sign_key_le: hex(bytesOf(deedKey, 32)),
    libmesa_live_key: SHIP.key,
  };
  fs.writeFileSync(path.join(EVID, "kernel-checks.json"), `${JSON.stringify(out, null, 2)}\n`);
  return out;
}

/**
 * Does Ames hold the channel key that gw/final and libmesa derive for `id`
 * (slar of the peer's live key with the secret from (nol ring))? A pier whose
 * %dawn ran under a pre-#71 kernel keeps a key derived from the genesis bytes
 * even after -A upgrades it (urbit-evidence/attempt-1-upgraded-pier).
 */
function amesChannelKey(id) {
  const r = control(
    "ames-channel-key",
    strand(
      ";<  our=@p  bind:m  get-our\n;<  now=@da  bind:m  get-time\n" +
        "=/  cic  (nol:nu:cric:crypto .^(@ %j /(scot %p our)/vein/(scot %da now)/1))\n" +
        `=/  bro  (com:nu:cric:crypto ${scotUx(atomOf(Buffer.from(id.pass, "hex")))})\n` +
        "=/  want=@  (slar:ed:crypto cry:ded:ex:bro cry:ven:ex:cic)\n" +
        `=/  chum  .^(* %ax /(scot %p our)//(scot %da now)/chums/${id.ship})\n` +
        "=/  has  |-  ^-  ?  ?@  chum  =(chum want)  |($(chum -.chum) $(chum +.chum))\n" +
        "(pure:m !>(has))\n",
    ),
  );
  return /%avow 0 %noun 0\]$/.test(r.trim());
}

// ---- boot --------------------------------------------------------------------------

async function boot() {
  if (fs.existsSync(PIER)) throw new Error(`${PIER} exists; delete it (it is disposable) to boot afresh`);
  for (const f of [VERE, PILL, path.join(ARVO, "sys/zuse.hoon")]) if (!fs.existsSync(f)) throw new Error(`missing ${f}`);
  for (const [proto, p] of [["udp", PORT.ames], ["tcp", PORT.http], ["tcp", PORT.gateway]]) if (portBusy(proto, p)) throw new Error(`${proto} ${p} busy`);
  const pins = {
    vere: VERE,
    vere_sha256: sha256(fs.readFileSync(VERE)),
    vere_version: spawnSync(VERE, ["--version"], { encoding: "utf8" }).stdout.split("\n")[0],
    pill: PILL,
    pill_sha256: sha256(fs.readFileSync(PILL)),
    arvo: ARVO,
    arvo_commit: spawnSync("git", ["-C", ARVO, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim(),
    ship: { ship: SHIP.ship, key: SHIP.key, pass: SHIP.pass },
  };
  fs.writeFileSync(path.join(EVID, "pins.json"), `${JSON.stringify(pins, null, 2)}\n`);
  say({ event: "boot", ...pins });
  const gateway = await startGateway();
  try {
    await startShip({ create: true });
    await waitLive(3 * 3600 * 1000);
  } finally {
    gateway.close();
  }
  await configure();
  await stopShip();
}

/** Install the provider and the probe, start them, select Mesa, verify the kernel. */
async function configure() {
  control("ping", strand("(pure:m !>(%ok))\n"));
  control("install-provider", fs.readFileSync(path.join(FIXTURES, "mesa-test-guest.hoon"), "utf8"), { install: "/app/mesa-test/hoon" });
  control("install-probe", fs.readFileSync(path.join(FIXTURES, "browser-probe.hoon"), "utf8"), { install: `/app/${AGENT}/hoon` });
  control("install-tail-provider", fs.readFileSync(path.join(FIXTURES, "mesa-test-guest.hoon"), "utf8"), { install: `/app/${TAIL_DOMAIN}/hoon` });
  await startAgents();
  control("select-mesa", strand(";<  ~  bind:m  (send-raw-card [%pass /mode %arvo %a %load %mesa])\n(pure:m !>(%dispatched))\n"));
  const k = kernelChecks();
  say({ event: "configured", kernel: k });
}

const AGENTS = [DOMAIN, AGENT, TAIL_DOMAIN];
/** Is each of AGENTS running, in order? */
function agentsRunning() {
  const r = control(
    "agents-running",
    strand(
      ";<  our=@p  bind:m  get-our\n;<  now=@da  bind:m  get-time\n" +
        `(pure:m !>([${AGENTS.map((a) => `.^(? %gu /(scot %p our)/${a}/(scot %da now)/$)`).join(" ")}]))\n`,
    ),
  );
  const m = r.trim().match(/%avow 0 %noun ((?:[01] ?)+)\]$/);
  if (!m) throw new Error(`agents-running: ${r}`);
  return m[1].trim().split(" ").map((x) => x === "0");
}
/** Rein the three fixtures on %base and wait until each one runs. */
async function startAgents() {
  control(
    "rein",
    strand(`;<  ~  bind:m  (poke-our %hood %kiln-rein !>([%base (my ~[${AGENTS.map((a) => `[%${a} %.y]`).join(" ")}])]))\n(pure:m !>(%reined))\n`),
  );
  for (let i = 0; ; i++) {
    if (agentsRunning().every(Boolean)) break;
    if (i > 60) throw new Error(`agents not running: ${AGENTS.join(" ")}`);
    await sleep(2000);
  }
}
/** Is PKI domain `dom` registered with jael and live? */
function domainLive(dom) {
  const r = control(
    `dose-${dom}`,
    strand(
      ";<  our=@p  bind:m  get-our\n;<  now=@da  bind:m  get-time\n" +
        `=/  liv  .^((unit ?) %j /(scot %p our)/dose/(scot %da now)/${dom})\n` +
        "(pure:m !>(?~(liv 2 ?:(u.liv 0 1))))\n",
    ),
  );
  return /%avow 0 %noun 0\]$/.test(r.trim());
}
/**
 * The second domain's provider: a second copy of the provider fixture under
 * the agent name TAIL_DOMAIN, which is what makes it that domain's verifier
 * (jael names a domain after the agent that sent %anex). A pier configured
 * before this fixture existed gets it here.
 */
async function ensureTailProvider() {
  if (!agentsRunning()[AGENTS.indexOf(TAIL_DOMAIN)]) {
    control("install-tail-provider", fs.readFileSync(path.join(FIXTURES, "mesa-test-guest.hoon"), "utf8"), { install: `/app/${TAIL_DOMAIN}/hoon` });
    await startAgents();
  }
  for (let i = 0; !domainLive(TAIL_DOMAIN); i++) {
    if (i > 30) throw new Error(`jael does not serve domain ${TAIL_DOMAIN}`);
    await sleep(1000);
  }
}

/**
 * What jael holds for `id`: whether it knows the ship, at which life, whether
 * the pass at that life is exactly `passHex`, and whether the ship's domain
 * (the head of its dat) is `domain`.
 */
function jaelPoint(id, passHex, domain) {
  const r = control(
    "jael-point",
    strand(
      ";<  our=@p  bind:m  get-our\n;<  now=@da  bind:m  get-time\n" +
        `=/  pon  .^((unit point:jael) %j /(scot %p our)/pynt/(scot %da now)/(scot %p ${id.ship}))\n` +
        `=/  dom  .^((unit @tas) %j /(scot %p our)/dome/(scot %da now)/(scot %p ${id.ship}))\n` +
        "?~  pon  (pure:m !>([1 0 1 1]))\n" +
        "=/  key  (~(get by keys.u.pon) life.u.pon)\n" +
        `=/  same=?  ?~(key | =(pass.u.key ${scotUx(atomOf(Buffer.from(passHex, "hex")))}))\n` +
        `(pure:m !>([0 life.u.pon same =(dom \`%${domain})]))\n`,
    ),
  );
  const m = r.trim().match(/%avow 0 %noun ([01]) (\d+) ([01]) ([01])\]$/);
  if (!m) throw new Error(`jael-point: ${r}`);
  return { known: m[1] === "0", life: Number(m[2]), passIs: m[3] === "0", domainIs: m[4] === "0" };
}
/** Lines the ship printed for a provider fixture since line index `from`. */
const pkiLines = (from = 0) => ship.text(from).filter((t) => t.includes("%test-pki"));

async function ensureShip() {
  if (!fs.existsSync(PIER)) throw new Error(`no pier at ${PIER}; run the boot step first`);
  if (ship) return;
  if (portBusy("udp", PORT.ames)) throw new Error(`UDP ${PORT.ames} busy`);
  await startShip({ create: false });
  await waitLive(30 * 60 * 1000);
}

// ---- relays and node guests ---------------------------------------------------------

async function startRelay(name, listen, lane, extra = []) {
  const args = [
    "--listen", `127.0.0.1:${listen}`,
    "--allow", SHIP_TO,
    "--udp-bind", "127.0.0.1",
    "--udp-ports", `${lane}-${lane}`,
    "--port-quarantine-secs", "0",
    "--trace",
    ...extra,
  ];
  const r = new Child(name, path.join(BIN, "mesa-ws-relay"), args, { logFile: path.join(EVID, `${name}.log`) });
  await r.waitLine((l) => l.event === "listen", 10000);
  return r;
}

async function relayDrained(r, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const opens = r.events("open").map((l) => l.session);
    const closes = new Set(r.events("close").map((l) => l.session));
    if (opens.every((s) => closes.has(s))) return;
    if (Date.now() > deadline) throw new Error(`${r.name}: sessions not closed`);
    await sleep(50);
  }
}

function guestConfig(domain = DOMAIN) {
  return {
    domain,
    local_life: 1,
    remote: { ship: SHIP.ship, life: 1, rift: 0, key: SHIP.key, domain: DOMAIN },
    agent: AGENT,
    bone: 4,
    max_attempts: 30,
    retry_ms: 100,
    retry_max_ms: 1000,
    timeout_ms: 6000,
    window_max: 16,
    reader_window: 4,
  };
}

function startGuest(name, plan, dir, env = {}) {
  const file = path.join(dir, `${name}-plan.json`);
  fs.writeFileSync(file, JSON.stringify(plan, null, 2));
  return new Child(name, process.execPath, [path.join(HERE, "guest.mjs"), file], {
    env,
    stdin: "pipe",
    logFile: path.join(dir, `${name}.log`),
  });
}
async function finishGuest(g) {
  g.send("exit\n");
  const fin = await g.waitLine((l) => l.event === "final", 15000);
  await g.exited;
  return fin;
}

class Checks {
  constructor(name) {
    this.name = name;
    this.list = [];
  }
  ok(cond, what, evidence) {
    this.list.push({ ok: !!cond, what, ...(evidence ? { evidence } : {}) });
    say({ check: this.name, ok: !!cond, what });
    return !!cond;
  }
  get failed() {
    return this.list.filter((c) => !c.ok).map((c) => c.what);
  }
}

/** The jam of the [%noun %octs wid dat] page browser-probe publishes. */
const publicValue = (bytes) => bytesOf(jam([cord("noun"), [cord("octs"), [BigInt(bytes.length), atomOf(bytes)]]]));
function decodePublic(bytes) {
  const n = cue(atomOf(bytes));
  const [mark, [octs, [wid, dat]]] = n;
  if (mark !== cord("noun") || octs !== cord("octs")) throw new Error("not a [%noun %octs] page");
  return bytesOf(dat, Number(wid));
}

async function runNode() {
  const c = new Checks("node");
  await ensureShip();
  const run = `${Date.now()}`;
  const dir = path.join(EVID, "node", run);
  fs.mkdirSync(dir, { recursive: true });
  const { FileStore } = await import("./fs-store.mjs");
  const relay = await startRelay(`relay-node-${run}`, PORT.relayN, PORT.laneN);
  const guestId = identity(usableSeed());
  c.ok(passFromKey(guestId.key) === guestId.pass, "the guest pass is 'c'|live|live|mat(%mesa-test)");
  fs.writeFileSync(path.join(dir, "guest-identity.json"), JSON.stringify({ ship: guestId.ship, key: guestId.key, pass: guestId.pass }, null, 2));
  const store = await FileStore.open(path.join(dir, "store"));
  await store.saveIdentity(guestId.envelope);
  allow(guestId);
  const who = guestId.ship;
  const host = { name: "session", relayUrl: `ws://127.0.0.1:${PORT.relayN}/mesa`, to: SHIP_TO, config: guestConfig() };
  const plan = (extra) => ({ pkg: PKG, store: path.join(dir, "store"), hosts: [host], timeoutMs: 90000, ...extra });
  const p24 = pattern(24, 1);
  const p16k = pattern(16000, 2);
  const back = pattern(4100, 3);
  const p3 = pattern(500, 4);
  const back2 = pattern(300, 5);
  const shipMark0 = ship.lines.length;
  const out = { run, guest: who, ship: SHIP.ship };

  try {
    // L1 browser -> ship (first contact, fragmented 16,000 B), L2 ship -> browser,
    // L3 public reads. One guest process holds all three.
    const g1 = startGuest("guest-1", plan({
      pleas: [
        { host: "session", tag: "p24", hex: hex(p24) },
        { host: "session", tag: "p16000", hex: hex(p16k) },
      ],
      reads: [
        { host: "session", path: PUBLIC_SMALL },
        { host: "session", path: PUBLIC_LARGE },
      ],
      expect: { settlements: 2, accepted: 1, reads: 2 },
    }), dir);
    await relay.waitLine((l) => l.event === "open", 15000);
    const t0 = Date.now();
    await ship.waitLine((l) => (l.text ?? "").includes(deliveryLine(who, p16k)), 120000, shipMark0);
    out.l1_ms = Date.now() - t0;
    const shipMark1 = ship.lines.length;
    sendFromShip("send-4100", who, back);
    const ready1 = await g1.waitLine((l) => l.event === "ready" || l.event === "timeout", 120000);
    await ship.waitLine((l) => ACK_OK.test(l.text ?? ""), 60000, shipMark1);
    const fin1 = await finishGuest(g1);
    await relayDrained(relay);
    const recs1 = fin1.hosts.session.records;
    c.ok(ready1.event === "ready", `guest 1 reached 2 settlements, 1 accepted, 2 reads (${ready1.event})`);
    c.ok(countDeliveries(who, p24, shipMark0) === 1, "L1: the ship's Gall agent printed one delivery of the 24 B plea with its exact SHA-256");
    c.ok(countDeliveries(who, p16k, shipMark0) === 1, "L1: the ship's Gall agent printed one delivery of the 16,000 B plea with its exact SHA-256");
    c.ok(amesChannelKey(guestId), "L1: the ship's Ames holds the gw/final channel key for the guest (slar of its live key)");
    const settled1 = recs1.filter((r) => r.record.type === "settlement");
    c.ok(settled1.length === 2 && settled1.every((r) => r.record.ok), "L1: two settlement ok records in the browser store");
    const acc1 = recs1.filter((r) => r.record.type === "accepted");
    c.ok(acc1.length === 1 && acc1[0].payload === hex(back), "L2: one accepted record holding the ship's exact 4,100 B message");
    c.ok(fin1.hosts.session.accepted.length === 1 && fin1.hosts.session.accepted[0].durable, "L2: onEvent(accepted) fired after the record was durable");
    c.ok(probeLines(shipMark1).filter((t) => ACK_OK.test(t)).length === 1, "L2: the ship's poke-ack is positive, once");
    const reads = fin1.hosts.session.reads;
    const small = reads.find((r) => r.id === 1 || r.id === "1");
    const large = reads.find((r) => r.id === 2 || r.id === "2");
    const expectSmall = pattern(24, 5);
    const expectLarge = pattern(4115, 6);
    c.ok(small?.ok && hex(decodePublic(Buffer.from(small.hex, "hex"))) === hex(expectSmall), "L3: public read of /small decodes to the exact 24 B");
    c.ok(large?.ok && hex(decodePublic(Buffer.from(large.hex, "hex"))) === hex(expectLarge), "L3: public read of /large decodes to the exact 4,115 B");
    const viaWasm = (r) => hex(wasm.decodePublicBytes(Buffer.from(r.hex, "hex")));
    c.ok(
      small?.ok && large?.ok && viaWasm(small) === hex(expectSmall) && viaWasm(large) === hex(expectLarge),
      "L3: decodePublicBytes (wasm) returns the same exact 24 B and 4,115 B from the ship's pages",
    );
    out.read_value_bytes = { small: small?.hex?.length / 2, large: large?.hex?.length / 2 };
    out.read_value_is_plain_jam = { small: small?.hex === hex(publicValue(expectSmall)), large: large?.hex === hex(publicValue(expectLarge)) };

    // L4a restart: die after the enqueue commit is durable, before confirm.
    const shipMark2 = ship.lines.length;
    const relayMark2 = relay.lines.length;
    const g2 = startGuest("guest-2-crash", plan({ pleas: [{ host: "session", tag: "p500", hex: hex(p3) }], expect: { settlements: 99 } }), dir, {
      MESA_E2E_CRASH: "enqueue:after_persist",
    });
    const crash2 = await g2.waitLine((l) => l.event === "crash", 30000);
    await g2.exited;
    await relayDrained(relay);
    c.ok(crash2.record.type === "enqueued" && g2.exit.signal === "SIGKILL", "L4a: guest SIGKILLed itself after the enqueue commit, before confirm");
    const g3 = startGuest("guest-3-restart", plan({ pleas: [{ host: "session", tag: "p500", hex: hex(p3) }], expect: { settlements: 3 } }), dir);
    const skipped = await g3.waitLine((l) => l.event === "plea-skipped" || l.event === "plea-durable", 30000);
    const ready3 = await g3.waitLine((l) => l.event === "ready" || l.event === "timeout", 90000);
    await sleep(2000);
    const fin3 = await finishGuest(g3);
    await relayDrained(relay);
    c.ok(skipped.event === "plea-skipped", "L4a: the restarted guest found the durable enqueue and did not resend by hand");
    c.ok(ready3.event === "ready", "L4a: the restored checkpoint settled the plea (3 settlements in total)");
    c.ok(countDeliveries(who, p3, shipMark2) === 1, "L4a: the ship delivered the 500 B plea exactly once");
    c.ok(fin3.hosts.session.records.filter((r) => r.record.type === "settlement").length === 3, "L4a: exactly 3 settlement records after restart");
    c.ok(relay.events("open", relayMark2).length === 2, "L4a: two relay sessions (crash, restart)");

    // L4b restart: die after the accepted commit is durable, before confirm.
    const shipMark3 = ship.lines.length;
    const relayMark3 = relay.lines.length;
    const g4 = startGuest("guest-4-crash", plan({ expect: { accepted: 99 } }), dir, { MESA_E2E_CRASH: "accept:after_persist" });
    await relay.waitLine((l) => l.event === "open", 15000, relayMark3);
    await g4.waitLine((l) => l.event === "started", 15000);
    sendFromShip("send-300", who, back2);
    const crash4 = await g4.waitLine((l) => l.event === "crash", 60000);
    await g4.exited;
    await relayDrained(relay);
    c.ok(crash4.record.type === "accepted", "L4b: guest SIGKILLed itself after the accepted commit, before confirm");
    const g5 = startGuest("guest-5-restart", plan({ expect: { accepted: 2 } }), dir);
    const ready5 = await g5.waitLine((l) => l.event === "ready" || l.event === "timeout", 60000);
    await ship.waitLine((l) => ACK_OK.test(l.text ?? ""), 90000, shipMark3);
    await sleep(2000);
    const fin5 = await finishGuest(g5);
    await relayDrained(relay);
    const acc5 = fin5.hosts.session.records.filter((r) => r.record.type === "accepted");
    c.ok(ready5.event === "ready", "L4b: restored guest holds 2 accepted records");
    c.ok(acc5.length === 2 && acc5.filter((r) => r.payload === hex(back2)).length === 1, "L4b: the 300 B ship message is accepted exactly once across the crash");
    c.ok(probeLines(shipMark3).filter((t) => ACK_OK.test(t)).length === 1, "L4b: the ship saw one positive ack for it");
  } catch (e) {
    c.ok(false, `threw: ${e.stack ?? e}`);
  } finally {
    await relay.kill("SIGTERM");
    for (const p of [...live]) if (p !== ship && p.name.startsWith("guest")) await p.kill("SIGKILL");
  }
  // Evidence: ship lines for this run, relay close lines.
  fs.writeFileSync(path.join(dir, "ship-probe-lines.txt"), `${probeLines(shipMark0).join("\n")}\n`);
  fs.writeFileSync(path.join(dir, "ship-lines.txt"), `${ship.text(shipMark0).join("\n")}\n`);
  fs.writeFileSync(path.join(dir, "relay-close.jsonl"), relay.events("close").map((l) => JSON.stringify(l)).join("\n") + "\n");
  out.relay_close = relay.events("close");
  out.checks = c.list;
  fs.writeFileSync(path.join(dir, "summary.json"), `${JSON.stringify(out, null, 2)}\n`);
  say({ mode: "node", ok: c.failed.length === 0, failed: c.failed, dir });
  return c.failed.length === 0;
}

// ---- a guest of another domain, with a dat tail and evidence -------------------------

const TYPICAL_TAIL = { provider: "google", subject: "108204268033311374519" };
// The widest tail comet.cheap allows: a 16-byte provider and a 128-byte subject.
const WIDEST_TAIL = { provider: "abcdefghijklmnop", subject: "7".repeat(128) };

/** A tailed identity for `seed` whose pass is exactly `bytes` long. */
function tailedIdentityOfSize(seed, tail, bytes, salt) {
  const dat = tailDat(TAIL_DOMAIN, tail.provider, tail.subject);
  const id = tailedIdentity(seed, { ...tail, xtr: evidence(evidenceBytesFor(dat, bytes), salt) });
  if (id.pass.length / 2 !== bytes) throw new Error(`pass is ${id.pass.length / 2} B, wanted ${bytes}`);
  return id;
}
const publicId = (id) => ({ ship: id.ship, key: id.key, pass_bytes: id.pass.length / 2, pass: id.pass, dat: id.dat, xtr_bytes: id.xtr.length / 2 });
/** The datagram lengths of one relay session, in order: [dir, len]. */
const sessionDgrams = (relay, session) => relay.events("dgram").filter((l) => l.session === session).map((l) => [l.dir, l.len]);

async function runTail() {
  const c = new Checks("tail");
  await ensureShip();
  const run = `${Date.now()}`;
  const dir = path.join(EVID, "tail", run);
  fs.mkdirSync(dir, { recursive: true });
  const { FileStore } = await import("./fs-store.mjs");
  const shipMark0 = ship.lines.length;
  const out = { run, ship: SHIP.ship, host_domain: DOMAIN, guest_domain: TAIL_DOMAIN, one_fragment_bytes: ONE_FRAGMENT, cases: {} };
  let relay = null;
  try {
    await ensureTailProvider();
    c.ok(domainLive(DOMAIN) && domainLive(TAIL_DOMAIN), `jael serves both %${DOMAIN} (the ship's own domain) and %${TAIL_DOMAIN}`);
    relay = await startRelay(`relay-tail-${run}`, PORT.relayN, PORT.laneN);
    const shipAtom = shipAtomOf(SHIP.ship);
    const host = { name: "session", relayUrl: `ws://127.0.0.1:${PORT.relayN}/mesa`, to: SHIP_TO, config: guestConfig(TAIL_DOMAIN) };

    /**
     * One guest, one first contact. `full` adds a fragmented plea, the two
     * public reads and a message from the ship. Returns the case record.
     */
    const firstContact = async (name, id, { full, salt }) => {
      const store = path.join(dir, `${name}-store`);
      await (await FileStore.open(store)).saveIdentity(id.envelope);
      fs.writeFileSync(path.join(dir, `${name}-identity.json`), JSON.stringify(publicId(id), null, 2));
      const guestAtom = shipAtomOf(id.ship);
      const proof = proofBytes(id.pass, guestAtom, shipAtom);
      const rec = { ...publicId(id), pass: undefined, proof_bytes: proof };
      out.cases[name] = rec;
      c.ok(id.pass === id.layoutPass, `${name}: the wasm pass is 'c'|key|key|mat(dat)|xtr with dat = mat(%${TAIL_DOMAIN})|mat(1)|mat(provider)|mat(subject)`);
      c.ok(!jaelPoint(id, id.pass, TAIL_DOMAIN).known, `${name}: jael does not know ${id.ship} beforehand`);
      allow(id, TAIL_DOMAIN);
      const small = pattern(24, salt);
      const large = pattern(16000, salt + 1);
      const back = pattern(4100, salt + 2);
      const mark = ship.lines.length;
      const relayMark = relay.lines.length;
      const g = startGuest(`guest-${name}`, {
        pkg: PKG,
        store,
        hosts: [host],
        timeoutMs: 90000,
        pleas: [{ host: "session", tag: "small", hex: hex(small) }, ...(full ? [{ host: "session", tag: "large", hex: hex(large) }] : [])],
        reads: full ? [{ host: "session", path: PUBLIC_SMALL }, { host: "session", path: PUBLIC_LARGE }] : [],
        expect: full ? { settlements: 2, accepted: 1, reads: 2 } : { settlements: 1 },
      }, dir);
      const open = await relay.waitLine((l) => l.event === "open", 15000, relayMark);
      const t0 = Date.now();
      await ship.waitLine((l) => (l.text ?? "").includes(deliveryLine(id.ship, full ? large : small)), 120000, mark);
      rec.first_contact_ms = Date.now() - t0;
      if (full) sendFromShip(`send-4100-${name}`, id.ship, back);
      const ready = await g.waitLine((l) => l.event === "ready" || l.event === "timeout", 120000);
      if (full) await ship.waitLine((l) => ACK_OK.test(l.text ?? ""), 60000, mark);
      const fin = await finishGuest(g);
      await relayDrained(relay);
      const recs = fin.hosts.session.records;
      c.ok(ready.event === "ready", `${name}: the guest met its expectations (${ready.event})`);
      c.ok(countDeliveries(id.ship, small, mark) === 1, `${name}: the ship's Gall agent printed one delivery of the 24 B plea from ${id.ship}`);
      const settled = recs.filter((r) => r.record.type === "settlement");
      c.ok(settled.length === (full ? 2 : 1) && settled.every((r) => r.record.ok), `${name}: settlement ok records in the guest store`);
      if (full) {
        c.ok(countDeliveries(id.ship, large, mark) === 1, `${name}: one delivery of the 16,000 B plea`);
        const acc = recs.filter((r) => r.record.type === "accepted");
        c.ok(acc.length === 1 && acc[0].payload === hex(back), `${name}: the guest accepted the ship's exact 4,100 B message`);
        c.ok(probeLines(mark).filter((t) => ACK_OK.test(t)).length === 1, `${name}: the ship's poke-ack is positive, once`);
        const reads = fin.hosts.session.reads;
        const viaWasm = (r) => r?.ok && hex(wasm.decodePublicBytes(Buffer.from(r.hex, "hex")));
        c.ok(
          viaWasm(reads.find((r) => String(r.id) === "1")) === hex(pattern(24, 5)) && viaWasm(reads.find((r) => String(r.id) === "2")) === hex(pattern(4115, 6)),
          `${name}: both public reads decode (decodePublicBytes) to the exact bytes`,
        );
      }
      c.ok(amesChannelKey(id), `${name}: the ship's Ames holds the channel key for the guest`);
      const point = jaelPoint(id, id.pass, TAIL_DOMAIN);
      c.ok(point.known && point.life === 1 && point.passIs, `${name}: jael holds ${id.ship} at life 1 with exactly this ${id.pass.length / 2} B pass`);
      c.ok(point.domainIs, `${name}: jael files the guest under %${TAIL_DOMAIN}, not the ship's %${DOMAIN}`);
      // The proof page is the guest's answer to the ship's peek: its first
      // datagram that directly follows one from the ship and is a little
      // larger than the proof (a name, a signature and headers on top).
      const dgrams = sessionDgrams(relay, open.session);
      const page = dgrams.findIndex(([d, n], i) => d === "ws>udp" && n > proof && n <= proof + 300 && dgrams[i - 1]?.[0] === "udp>ws");
      rec.relay_session = open.session;
      rec.proof_peek_dgram = dgrams[page - 1]?.[1] ?? null;
      rec.proof_page_dgram = dgrams[page]?.[1] ?? null;
      rec.largest_guest_dgram = Math.max(...dgrams.filter(([d]) => d === "ws>udp").map(([, n]) => n));
      if (!full) rec.dgrams = dgrams;
      c.ok(
        page > 0 && rec.proof_page_dgram <= 1472,
        `${name}: the ship peeked for the proof (${rec.proof_peek_dgram} B) and the guest's page, ${rec.proof_page_dgram} B for a ${proof} B proof, is one datagram`,
      );
      return rec;
    };

    // 1. The everyday shape: a short tail and 86 bytes of evidence.
    const typical = tailedIdentity(tailedSeed(TYPICAL_TAIL), { ...TYPICAL_TAIL, xtr: evidence(86, 11) });
    await firstContact("typical", typical, { full: false, salt: 31 });

    // 2. The widest tail and a pass of exactly 704 bytes, with every flow.
    const big = tailedIdentityOfSize(tailedSeed(WIDEST_TAIL), WIDEST_TAIL, 704, 12);
    c.ok(big.pass.length / 2 === 704 && big.dat.length / 2 >= 150, `704: the pass is 704 B over a ${big.dat.length / 2} B dat`);
    const bigRec = await firstContact("704", big, { full: true, salt: 41 });
    c.ok(bigRec.proof_bytes <= ONE_FRAGMENT, `704: the proof is ${bigRec.proof_bytes} B, one fragment`);

    // 3. The ceiling. The kernel takes a proof of one fragment only
    //    (+al-take-proof: `?> =(1 (div (add tob.data 1.023) 1.024))`), and
    //    libmesa builds none larger (admission::MAX_PROOF). Find the largest
    //    pass whose proof to this ship is at most 1,024 B, meet the ship
    //    with it, and show that one more byte has no peer.
    const seed = tailedSeed(TYPICAL_TAIL);
    const guestAtom = shipAtomOf(tailedIdentity(seed, { ...TYPICAL_TAIL, xtr: evidence(86, 0) }).ship);
    let top = 704;
    while (proofBytes(tailedIdentityOfSize(seed, TYPICAL_TAIL, top + 1, 13).pass, guestAtom, shipAtom) <= ONE_FRAGMENT) top++;
    const ceiling = tailedIdentityOfSize(seed, TYPICAL_TAIL, top, 13);
    const over = tailedIdentityOfSize(seed, TYPICAL_TAIL, top + 1, 13);
    out.ceiling = {
      largest_pass_bytes: top,
      proof_bytes: proofBytes(ceiling.pass, guestAtom, shipAtom),
      next_pass_proof_bytes: proofBytes(over.pass, guestAtom, shipAtom),
      name_bits: { guest: Number(bitlen(guestAtom)), ship: Number(bitlen(shipAtom)) },
    };
    c.ok(out.ceiling.proof_bytes <= ONE_FRAGMENT && out.ceiling.next_pass_proof_bytes > ONE_FRAGMENT, `ceiling: a ${top} B pass makes a ${out.ceiling.proof_bytes} B proof; ${top + 1} B makes ${out.ceiling.next_pass_proof_bytes} B`);
    await firstContact("ceiling", ceiling, { full: false, salt: 51 });
    const peerFor = (id) => {
      try {
        new wasm.MesaPeer(JSON.stringify(guestConfig(TAIL_DOMAIN)), Buffer.from(id.ring, "hex"), undefined, crypto.randomBytes(16), 0).free();
        return "constructed";
      } catch (e) {
        return String(e.message ?? e);
      }
    };
    const closes = relay.events("close");
    c.ok(
      closes.length === 3 && closes.every((l) => l.reason === "client" && Object.values(l.drops).every((n) => n === 0)),
      "the relay dropped nothing in the three sessions (no datagram over 1,472 B)",
    );
    const overResult = peerFor(over);
    out.ceiling.over = overResult;
    c.ok(peerFor(ceiling) === "constructed" && /proof/.test(overResult), `ceiling: libmesa builds a peer for ${top} B and refuses ${top + 1} B (${overResult})`);

    // 4. Controls: the second domain's provider is what admits. A guest it
    //    was not told about is not admitted, even when the ship's own
    //    domain's provider was told to allow that exact pass.
    const stranger = tailedIdentity(tailedSeed(TYPICAL_TAIL), { ...TYPICAL_TAIL, xtr: evidence(86, 14) });
    {
      const store = path.join(dir, "stranger-store");
      await (await FileStore.open(store)).saveIdentity(stranger.envelope);
      allow(stranger, DOMAIN);
      const mark = ship.lines.length;
      const relayMark = relay.lines.length;
      const plea = pattern(24, 61);
      const g = startGuest("guest-stranger", { pkg: PKG, store, hosts: [host], timeoutMs: 15000, pleas: [{ host: "session", tag: "small", hex: hex(plea) }], expect: { settlements: 1 } }, dir);
      const open = await relay.waitLine((l) => l.event === "open", 15000, relayMark);
      const end = await g.waitLine((l) => l.event === "ready" || l.event === "timeout", 30000);
      const fin = await finishGuest(g);
      await relayDrained(relay);
      const dgrams = sessionDgrams(relay, open.session);
      out.cases.stranger = { ship: stranger.ship, pass_bytes: stranger.pass.length / 2, guest_dgrams: dgrams.filter(([d]) => d === "ws>udp").length, ship_dgrams: dgrams.filter(([d]) => d === "udp>ws").length };
      c.ok(dgrams.some(([d]) => d === "udp>ws"), "stranger: the ship answered the unknown guest (it asked for the proof)");
      c.ok(end.event === "timeout" && fin.hosts.session.records.every((r) => r.record.type !== "settlement"), "stranger: a guest the second domain's provider does not list gets no settlement in 15 s");
      c.ok(countDeliveries(stranger.ship, plea, mark) === 0, "stranger: the ship's Gall agent saw nothing from it");
      c.ok(!jaelPoint(stranger, stranger.pass, TAIL_DOMAIN).known, "stranger: jael does not know it");
    }
  } catch (e) {
    c.ok(false, `threw: ${e.stack ?? e}`);
  } finally {
    if (relay) await relay.kill("SIGTERM");
    for (const p of [...live]) if (p !== ship && p.name.startsWith("guest")) await p.kill("SIGKILL");
  }
  fs.writeFileSync(path.join(dir, "ship-probe-lines.txt"), `${probeLines(shipMark0).join("\n")}\n`);
  fs.writeFileSync(path.join(dir, "ship-lines.txt"), `${ship.text(shipMark0).join("\n")}\n`);
  if (relay) fs.writeFileSync(path.join(dir, "relay-close.jsonl"), relay.events("close").map((l) => JSON.stringify(l)).join("\n") + "\n");
  out.checks = c.list;
  fs.writeFileSync(path.join(dir, "summary.json"), `${JSON.stringify(out, null, 2)}\n`);
  say({ mode: "tail", ok: c.failed.length === 0, failed: c.failed, ceiling: out.ceiling, dir });
  return c.failed.length === 0;
}

// ---- restart with the same ring re-wrapped around new evidence -----------------------

async function runRewrap() {
  const c = new Checks("rewrap");
  await ensureShip();
  const run = `${Date.now()}`;
  const dir = path.join(EVID, "rewrap", run);
  fs.mkdirSync(dir, { recursive: true });
  const { FileStore } = await import("./fs-store.mjs");
  const shipMark0 = ship.lines.length;
  const out = { run, ship: SHIP.ship, host_domain: DOMAIN, guest_domain: TAIL_DOMAIN };
  let relay = null;
  try {
    await ensureTailProvider();
    relay = await startRelay(`relay-rewrap-${run}`, PORT.relayN, PORT.laneN);
    // One seed and one dat, two wrappings: 86 bytes of evidence, then 457
    // (comet.cheap's largest: a voucher plus a graduation block).
    const seed = tailedSeed(TYPICAL_TAIL);
    const first = tailedIdentity(seed, { ...TYPICAL_TAIL, xtr: evidence(86, 21) });
    const second = tailedIdentity(seed, { ...TYPICAL_TAIL, xtr: evidence(457, 22) });
    const who = first.ship;
    out.guest = who;
    out.first = { ...publicId(first), pass_sha256: sha256(Buffer.from(first.pass, "hex")) };
    out.second = { ...publicId(second), pass_sha256: sha256(Buffer.from(second.pass, "hex")) };
    c.ok(second.ship === who && second.key === first.key && second.dat === first.dat, `both rings name ${who}: same seed, same dat`);
    c.ok(second.pass !== first.pass && second.ring !== first.ring, `the passes differ: ${first.pass.length / 2} B and ${second.pass.length / 2} B`);
    const store = path.join(dir, "store");
    await (await FileStore.open(store)).saveIdentity(first.envelope);
    // The ship's provider is told about the first pass only.
    allow(first, TAIL_DOMAIN);
    const host = { name: "session", relayUrl: `ws://127.0.0.1:${PORT.relayN}/mesa`, to: SHIP_TO, config: guestConfig(TAIL_DOMAIN) };
    const plan = (extra) => ({ pkg: PKG, store, hosts: [host], timeoutMs: 90000, ...extra });
    const [p1, p2, p3] = [pattern(24, 71), pattern(500, 72), pattern(16000, 73)];
    const [m1, m2] = [pattern(300, 74), pattern(4100, 75)];

    // Before: first contact and one message each way under the first ring.
    const mark1 = ship.lines.length;
    const g1 = startGuest("guest-1-first-ring", plan({ pleas: [{ host: "session", tag: "p1", hex: hex(p1) }], expect: { settlements: 1, accepted: 1 } }), dir);
    await ship.waitLine((l) => (l.text ?? "").includes(deliveryLine(who, p1)), 120000, mark1);
    sendFromShip("send-m1", who, m1);
    const ready1 = await g1.waitLine((l) => l.event === "ready" || l.event === "timeout", 120000);
    await ship.waitLine((l) => ACK_OK.test(l.text ?? ""), 60000, mark1);
    const durable1 = g1.events("plea-durable").map((l) => l.id);
    const fin1 = await finishGuest(g1);
    await relayDrained(relay);
    c.ok(ready1.event === "ready" && countDeliveries(who, p1, mark1) === 1, "before: first contact under the first ring; the ship delivered the 24 B plea once");
    c.ok(durable1.join() === "4/f/1", `before: the plea is ${durable1.join()}`);
    c.ok(fin1.hosts.session.records.filter((r) => r.record.type === "accepted" && r.payload === hex(m1)).length === 1, "before: the guest accepted the ship's 300 B message");
    const before = jaelPoint(first, first.pass, TAIL_DOMAIN);
    c.ok(before.known && before.life === 1 && before.passIs, "before: jael holds the guest at life 1 with the first pass");
    out.revision_before = fin1.hosts.session.status.host.revision;

    // The page goes away. It comes back with the second ring over the same
    // store. The ship is told nothing: no allow, no poke, no restart.
    const mark2 = ship.lines.length;
    const relayMark2 = relay.lines.length;
    const g2 = startGuest("guest-2-second-ring", plan({
      rewrap: { ring: second.ring },
      pleas: [{ host: "session", tag: "p2", hex: hex(p2) }, { host: "session", tag: "p3", hex: hex(p3) }],
      reads: [{ host: "session", path: PUBLIC_SMALL }],
      expect: { settlements: 3, accepted: 2, reads: 1 },
    }), dir);
    const wrapped = await g2.waitLine((l) => l.event === "rewrapped" || l.event === "error" || l.event === "started", 15000);
    c.ok(wrapped.event === "rewrapped" && wrapped.pass_sha256 === out.second.pass_sha256, `after: the guest runs on the second ring (pass ${wrapped.pass_bytes} B)`);
    await ship.waitLine((l) => (l.text ?? "").includes(deliveryLine(who, p3)), 120000, mark2);
    sendFromShip("send-m2", who, m2);
    const ready2 = await g2.waitLine((l) => l.event === "ready" || l.event === "timeout", 120000);
    await ship.waitLine((l) => ACK_OK.test(l.text ?? ""), 60000, mark2);
    await sleep(2000);
    const durable2 = g2.events("plea-durable").map((l) => l.id);
    const fin2 = await finishGuest(g2);
    await relayDrained(relay);
    const recs = fin2.hosts.session.records;
    c.ok(ready2.event === "ready", `after: 3 settlements, 2 accepted and the read (${ready2.event})`);
    c.ok(durable2.join() === "4/f/2,4/f/3", `after: the pleas continue the stored flow as ${durable2.join()}, not 4/f/1`);
    c.ok(countDeliveries(who, p2, mark2) === 1 && countDeliveries(who, p3, mark2) === 1, "after: the ship delivered the 500 B and 16,000 B pleas once each, from the same @p");
    c.ok(countDeliveries(who, p1, mark2) === 0, "after: the first plea was not delivered again");
    const settled = recs.filter((r) => r.record.type === "settlement");
    c.ok(settled.length === 3 && settled.every((r) => r.record.ok), "after: three settlement ok records across the restart");
    const acc = recs.filter((r) => r.record.type === "accepted");
    c.ok(acc.length === 2 && acc[0].payload === hex(m1) && acc[1].payload === hex(m2), "after: the ship's 4,100 B message arrived on the backward flow, after the first one");
    c.ok(probeLines(mark2).filter((t) => ACK_OK.test(t)).length === 1, "after: the ship's poke-ack for it is positive, once");
    const read = fin2.hosts.session.reads[0];
    c.ok(read?.ok && hex(wasm.decodePublicBytes(Buffer.from(read.hex, "hex"))) === hex(pattern(24, 5)), "after: a public read through the session returns the exact bytes");
    c.ok(relay.events("open", relayMark2).length === 1, "after: one relay session");
    // What the ship did about the new evidence: nothing.
    const asked = pkiLines(mark2);
    c.ok(asked.length === 0, `after: the ship asked no provider anything (${asked.length} provider lines)`);
    const after = jaelPoint(first, first.pass, TAIL_DOMAIN);
    c.ok(after.known && after.life === 1 && after.passIs, "after: jael still holds the first pass");
    c.ok(!jaelPoint(second, second.pass, TAIL_DOMAIN).passIs, "after: the second pass has not reached jael");
    c.ok(amesChannelKey(second), "after: the Ames channel key is unchanged");
    out.revision_after = fin2.hosts.session.status.host.revision;
    c.ok(
      out.revision_before > 0 && fin2.hosts.session.status.host.restoredRevision === out.revision_before && out.revision_after > out.revision_before,
      `after: the second ring restored the checkpoint the first ring wrote (revision ${out.revision_before}, now ${out.revision_after})`,
    );
    out.dgrams_after = sessionDgrams(relay, relay.events("open", relayMark2)[0]?.session).slice(0, 16);

    // When the ship does ask again, it is given the second pass. The
    // provider withdraws its vouch (%snob-notice: jael keeps the point, Ames
    // soft-blocks the peer until a fresh attestation is verified). The guest
    // is offline for that. It comes back, still on the second ring.
    allow(second, TAIL_DOMAIN);
    pokeOur("snob", TAIL_DOMAIN, `[%snob ${who}]`);
    await sleep(1000);
    const mark3 = ship.lines.length;
    const relayMark3 = relay.lines.length;
    const p4 = pattern(700, 76);
    const g3 = startGuest("guest-3-asked-again", plan({ rewrap: { ring: second.ring }, pleas: [{ host: "session", tag: "p4", hex: hex(p4) }], expect: { settlements: 4 } }), dir);
    const ready3 = await g3.waitLine((l) => l.event === "ready" || l.event === "timeout", 120000);
    const durable3 = g3.events("plea-durable").map((l) => l.id);
    const fin3 = await finishGuest(g3);
    await relayDrained(relay);
    out.dgrams_asked_again = sessionDgrams(relay, relay.events("open", relayMark3)[0]?.session).slice(0, 16);
    out.provider_lines_asked_again = pkiLines(mark3).length;
    c.ok(ready3.event === "ready" && durable3.join() === "4/f/4", `asked again: the plea settles as ${durable3.join()} (${ready3.event})`);
    c.ok(countDeliveries(who, p4, mark3) === 1, "asked again: the ship delivered the 700 B plea once");
    c.ok(pkiLines(mark3).length > 0, "asked again: this time the ship asked the provider");
    const again = jaelPoint(second, second.pass, TAIL_DOMAIN);
    c.ok(again.known && again.life === 1 && again.passIs, "asked again: jael now holds the second pass, at the same life");
    c.ok(fin3.hosts.session.records.filter((r) => r.record.type === "settlement").length === 4, "asked again: four settlements in all, none repeated");
  } catch (e) {
    c.ok(false, `threw: ${e.stack ?? e}`);
  } finally {
    if (relay) await relay.kill("SIGTERM");
    for (const p of [...live]) if (p !== ship && p.name.startsWith("guest")) await p.kill("SIGKILL");
  }
  fs.writeFileSync(path.join(dir, "ship-probe-lines.txt"), `${probeLines(shipMark0).join("\n")}\n`);
  fs.writeFileSync(path.join(dir, "ship-lines.txt"), `${ship.text(shipMark0).join("\n")}\n`);
  if (relay) fs.writeFileSync(path.join(dir, "relay-close.jsonl"), relay.events("close").map((l) => JSON.stringify(l)).join("\n") + "\n");
  out.checks = c.list;
  fs.writeFileSync(path.join(dir, "summary.json"), `${JSON.stringify(out, null, 2)}\n`);
  say({ mode: "rewrap", ok: c.failed.length === 0, failed: c.failed, dir });
  return c.failed.length === 0;
}

// ---- headless Chromium ---------------------------------------------------------------

async function runBrowser() {
  const c = new Checks("browser");
  await ensureShip();
  const run = `${Date.now()}`;
  const dir = path.join(EVID, "browser", run);
  fs.mkdirSync(dir, { recursive: true });
  const modules = process.env.MESA_E2E_NODE_MODULES ?? path.join(LIVE, "node/node_modules");
  const require = createRequire(path.join(modules, "noop.js"));
  const { chromium } = require("playwright");
  const SHELL =
    process.env.MESA_E2E_CHROMIUM ??
    path.join(os.homedir(), "Library/Caches/ms-playwright/chromium_headless_shell-1223/chrome-headless-shell-mac-arm64/chrome-headless-shell");
  const origin = `http://127.0.0.1:${PORT.web}`;
  const web = new Child("serve", process.execPath, [path.join(HERE, "serve.mjs"), path.join(REPO, "web"), `127.0.0.1:${PORT.web}`, "--mount", `/pkg=${PKG}`], {
    logFile: path.join(dir, "serve.log"),
  });
  await web.waitLine((l) => l.event === "listen", 10000);
  const relay = await startRelay(`relay-browser-${run}`, PORT.relayB, PORT.laneB, ["--allow-origin", origin]);
  const browser = await chromium.launch({ executablePath: SHELL });
  const context = await browser.newContext();
  const page = await context.newPage();
  const consoleLines = [];
  const pageErrors = [];
  page.on("console", (m) => consoleLines.push(`${m.type()}: ${m.text()}`));
  page.on("pageerror", (e) => pageErrors.push(e.message));
  const shot = (n) => path.join(dir, `${n}.png`);
  const relayUrl = `ws://127.0.0.1:${PORT.relayB}/mesa`;
  const q = new URLSearchParams({
    relay: relayUrl, to: SHIP_TO, ship: SHIP.ship, key: SHIP.key, agent: AGENT,
    rrelay: relayUrl, rto: SHIP_TO, rship: SHIP.ship, rkey: SHIP.key,
  });
  const text = (sel) => page.locator(sel).textContent();
  const shipMark0 = ship.lines.length;
  const out = { run, ship: SHIP.ship };
  const c1 = pattern(16000);
  const c2 = pattern(500);
  const message = `hello from ${SHIP.ship} to the browser`;
  try {
    await page.goto(`${origin}/test.html?${q}`);
    await page.evaluate(() => window.mesaTest.ready());
    // A browser-minted identity: crypto.getRandomValues in the page.
    await page.click("#generate");
    await page.waitForFunction(() => document.getElementById("ship").textContent !== "none", null, { timeout: 15000 });
    const who = await text("#ship");
    const key = await text("#live-key");
    out.guest = who;
    fs.writeFileSync(path.join(dir, "guest-identity.json"), JSON.stringify({ ship: who, key, pass: passFromKey(key) }, null, 2));
    allow({ ship: who, pass: passFromKey(key) });
    c.ok(/^~[a-z-]+$/.test(who) && /^[0-9a-f]{64}$/.test(key), `page generated ${who}`);

    await page.click("#connect");
    const open = await relay.waitLine((l) => l.event === "open", 15000);
    c.ok(open.to === SHIP_TO, `relay session to the ship (${open.lane})`);
    await page.waitForFunction(() => document.getElementById("ws-state").textContent === "open", null, { timeout: 15000 });
    const st0 = await page.evaluate(() => window.mesaTest.status());
    c.ok(st0.reader === null && st0.readsViaSession === true, "publisher = session ship: reads go through the session");

    // Browser -> ship, first contact, 16,000 B.
    const r1 = await page.evaluate(() => window.mesaTest.sendBytes(16000, "c1"));
    c.ok(r1.id === "4/f/1", `plea durable as ${r1.id}`);
    await page.waitForFunction(() => document.getElementById("settled-count").textContent === "1", null, { timeout: 120000 });
    await ship.waitLine((l) => (l.text ?? "").includes(deliveryLine(who, c1)), 30000, shipMark0);
    c.ok(countDeliveries(who, c1, shipMark0) === 1, "the ship's Gall agent printed one delivery of the 16,000 B plea with its exact SHA-256");

    // Public read of the ship's %grow publication through the Read panel.
    const expectLarge = publicValue(pattern(4115, 6));
    await page.fill("#read-path", PUBLIC_LARGE);
    await page.click("#read");
    await page.waitForFunction(() => /^(ok|failed)/.test(document.getElementById("read-result").textContent), null, { timeout: 60000 });
    const readLen = Number(await text("#read-len"));
    const readPrev = await text("#read-preview");
    out.read = { result: await text("#read-result"), len: readLen, preview: readPrev };
    c.ok((await text("#read-result")) === "ok" && readLen === expectLarge.length, `read ok, ${readLen} B (the jammed [%noun %octs 4.115 ..] page is ${expectLarge.length} B)`);
    c.ok(readPrev === `hex ${hex(expectLarge.slice(0, 64))}…`, "read preview equals the page's first 64 bytes");

    // Ship -> browser.
    const shipMark1 = ship.lines.length;
    sendFromShip("send-text", who, new TextEncoder().encode(message));
    await page.waitForFunction((s) => [...document.querySelectorAll("#received li")].some((li) => li.textContent === s), message, { timeout: 90000 });
    await ship.waitLine((l) => ACK_OK.test(l.text ?? ""), 60000, shipMark1);
    c.ok(true, "the page's received list shows the ship's message; the ship printed a positive ack");
    const recs = await page.evaluate(() => window.mesaTest.records());
    c.ok(recs.filter((r) => r.record.type === "accepted").length === 1, "one accepted record in IndexedDB");
    await page.screenshot({ path: shot("1-connected"), fullPage: true });

    // Restart: reload, restore from IndexedDB, continue the same world.
    const before = await page.evaluate(() => window.mesaTest.status());
    await page.reload();
    await relayDrained(relay);
    await page.evaluate(() => window.mesaTest.ready());
    c.ok((await text("#ship")) === who, "same @p after reload");
    const stored = await page.evaluate(() => window.mesaTest.storedWorld());
    c.ok(stored && stored.revision > 0 && stored.revision === before.session.host.revision, `restored checkpoint revision ${stored?.revision}`);
    const relayMark = relay.lines.length;
    await page.click("#connect");
    await relay.waitLine((l) => l.event === "open", 15000, relayMark);
    const r2 = await page.evaluate(() => window.mesaTest.sendBytes(500, "c2"));
    c.ok(r2.id === "4/f/2", `second plea continues the restored flow as ${r2.id}`);
    await page.waitForFunction(() => document.getElementById("settled-count").textContent === "1", null, { timeout: 90000 });
    await ship.waitLine((l) => (l.text ?? "").includes(deliveryLine(who, c2)), 30000, shipMark0);
    const settlements = (await page.evaluate(() => window.mesaTest.records())).filter((r) => r.record.type === "settlement");
    c.ok(settlements.length === 2 && settlements.every((r) => r.record.ok), "two settlement ok records across the reload");
    c.ok(countDeliveries(who, c1, shipMark0) === 1 && countDeliveries(who, c2, shipMark0) === 1, "the ship delivered each plea exactly once");
    await page.screenshot({ path: shot("2-after-reload"), fullPage: true });
    const csp = consoleLines.filter((l) => /Content Security Policy|Refused to/i.test(l));
    c.ok(csp.length === 0, `no CSP violations (${csp.join(" | ")})`);
    c.ok(pageErrors.length === 0, `no page errors (${pageErrors.join(" | ")})`);
  } catch (e) {
    c.ok(false, `threw: ${e.stack ?? e}`);
    try {
      await page.screenshot({ path: shot("failure"), fullPage: true });
    } catch {
      /* gone */
    }
  } finally {
    fs.writeFileSync(path.join(dir, "console.log"), consoleLines.join("\n"));
    await browser.close();
    await relay.kill("SIGTERM");
    await web.kill("SIGTERM");
  }
  fs.writeFileSync(path.join(dir, "ship-probe-lines.txt"), `${probeLines(shipMark0).join("\n")}\n`);
  fs.writeFileSync(path.join(dir, "relay-close.jsonl"), relay.events("close").map((l) => JSON.stringify(l)).join("\n") + "\n");
  out.relay_close = relay.events("close");
  out.checks = c.list;
  fs.writeFileSync(path.join(dir, "summary.json"), `${JSON.stringify(out, null, 2)}\n`);
  say({ mode: "browser", ok: c.failed.length === 0, failed: c.failed, dir });
  return c.failed.length === 0;
}

// ---- main ----------------------------------------------------------------------------

let ok = true;
try {
  if (mode === "boot" || (mode === "all" && !fs.existsSync(PIER))) await boot();
  if (mode === "configure") {
    await ensureShip();
    await configure();
  }
  if (mode === "node" || mode === "all") ok = (await runNode()) && ok;
  if (mode === "browser" || mode === "all") ok = (await runBrowser()) && ok;
  if (mode === "tail" || mode === "all") ok = (await runTail()) && ok;
  if (mode === "rewrap" || mode === "all") ok = (await runRewrap()) && ok;
} catch (e) {
  say({ event: "error", text: String(e.stack ?? e) });
  ok = false;
} finally {
  await stopShip();
  killAll();
}
say({ event: "done", ok });
process.exit(ok ? 0 : 1);
