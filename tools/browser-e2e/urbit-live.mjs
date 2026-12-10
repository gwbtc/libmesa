// Gate D (doc/26 §9): the browser client against a REAL Urbit ship running
// the gw/final kernel, through mesa-ws-relay. Disposable test pier only:
// never point this at an operational ship.
//
//   node tools/browser-e2e/urbit-live.mjs boot      # create + configure the pier, then stop it
//   node tools/browser-e2e/urbit-live.mjs node      # node host loop (web/mesa-host.js) scenarios
//   node tools/browser-e2e/urbit-live.mjs browser   # headless Chromium driving web/test.html
//   node tools/browser-e2e/urbit-live.mjs all       # boot if the pier is missing, then node, browser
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
//
// Ports (all loopback): ship Ames UDP 39400, ship HTTP 39480, gateway 39429,
// node relay 39402 (lane 39410), browser relay 39403 (lane 39411), page 39430.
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
const PIER = path.join(LIVE, "pier");
const EVID = path.join(LIVE, "urbit-evidence");
const FIXTURES = path.join(HERE, "fixtures");

const PORT = { ames: 39400, http: 39480, gateway: 39429, relayN: 39402, laneN: 39410, relayB: 39403, laneB: 39411, web: 39430 };
const SHIP_TO = `127.0.0.1:${PORT.ames}`;
const DOMAIN = "mesa-test";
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
const allow = (id) => pokeOur(`allow-${shipName(id.ship).slice(0, 13)}`, "mesa-test", `[%allow ${id.ship} ${scotUx(atomOf(Buffer.from(id.pass, "hex")))}]`);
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
  control(
    "rein",
    strand(`;<  ~  bind:m  (poke-our %hood %kiln-rein !>([%base (my ~[[%mesa-test %.y] [%${AGENT} %.y]])]))\n(pure:m !>(%reined))\n`),
  );
  for (let i = 0; ; i++) {
    const r = control(
      "agents-running",
      strand(
        ";<  our=@p  bind:m  get-our\n;<  now=@da  bind:m  get-time\n" +
          `(pure:m !>([.^(? %gu /(scot %p our)/mesa-test/(scot %da now)/$) .^(? %gu /(scot %p our)/${AGENT}/(scot %da now)/$)]))\n`,
      ),
    );
    if (/%avow 0 %noun 0 0\]$/.test(r.trim())) break;
    if (i > 60) throw new Error(`agents not running: ${r}`);
    await sleep(2000);
  }
  control("select-mesa", strand(";<  ~  bind:m  (send-raw-card [%pass /mode %arvo %a %load %mesa])\n(pure:m !>(%dispatched))\n"));
  const k = kernelChecks();
  say({ event: "configured", kernel: k });
}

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

function guestConfig() {
  return {
    domain: DOMAIN,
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
  const guestId = identity(crypto.randomBytes(32));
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

const mode = process.argv[2] ?? "all";
let ok = true;
try {
  if (mode === "boot" || (mode === "all" && !fs.existsSync(PIER))) await boot();
  if (mode === "configure") {
    await ensureShip();
    await configure();
  }
  if (mode === "node" || mode === "all") ok = (await runNode()) && ok;
  if (mode === "browser" || mode === "all") ok = (await runBrowser()) && ok;
  if (!["boot", "configure", "node", "browser", "all"].includes(mode)) {
    console.error("usage: urbit-live.mjs boot|configure|node|browser|all");
    ok = false;
  }
} catch (e) {
  say({ event: "error", text: String(e.stack ?? e) });
  ok = false;
} finally {
  await stopShip();
  killAll();
}
say({ event: "done", ok });
process.exit(ok ? 0 : 1);
