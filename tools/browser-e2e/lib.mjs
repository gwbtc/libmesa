// Shared harness pieces for the browser end-to-end gates (doc/26 §9 B, C):
// paths, fixed-seed identities, mesa-peer configs, and child processes that
// are tracked by PID and killed on exit. Only processes started here are ever
// signalled.
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const HERE = path.dirname(fileURLToPath(import.meta.url));
export const REPO = path.resolve(HERE, "../..");
export const SCRATCH = process.env.MESA_E2E_SCRATCH ?? path.join(os.tmpdir(), "libmesa-browser-e2e");
export const BIN = process.env.MESA_E2E_BIN ?? path.join(SCRATCH, "target-web/release");
export const PKG = process.env.MESA_E2E_PKG ?? path.join(SCRATCH, "pkg");
export const NODE = process.execPath;

export const PORTS = {
  relayS: 39300,
  relayP: 39301,
  laneS: 39310,
  laneP: 39311,
  session: 39320,
  publisher: 39321,
  web: 39330,
};
export const RELAY_S = `ws://127.0.0.1:${PORTS.relayS}/mesa`;
export const RELAY_P = `ws://127.0.0.1:${PORTS.relayP}/mesa`;
export const TO_S = `127.0.0.1:${PORTS.session}`;
export const TO_P = `127.0.0.1:${PORTS.publisher}`;
export const PUBLIC_SMALL = "publ/1/g/x/1/mesa-bytes//1/small";
export const PUBLIC_LARGE = "publ/1/g/x/1/mesa-bytes//1/large";

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const hex = (b) => Buffer.from(b).toString("hex");

/** Deterministic test bytes; `salt` keeps different pleas distinct. */
export function pattern(n, salt = 0) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + 7 + salt * 13) & 255;
  return out;
}

export async function loadWasm(pkg = PKG) {
  const wasm = await import(pathToFileURL(path.join(pkg, "mesa_wasm.js")).href);
  wasm.initSync({ module: fs.readFileSync(path.join(pkg, "mesa_wasm_bg.wasm")) });
  return wasm;
}

function fixedSeed(label) {
  return crypto.createHash("sha256").update(`libmesa browser e2e ${label}`).digest();
}

/** The three fixed-seed identities: browser guest, session peer, publisher. */
export function identities(wasm) {
  const out = {};
  for (const name of ["browser", "session", "publisher"]) {
    const seed = fixedSeed(name);
    const id = wasm.generateIdentity(seed, "mesa-test");
    out[name] = {
      seed: hex(seed),
      ship: id.ship,
      key: id.liveKey,
      pass: hex(id.pass),
      ring: hex(id.ring),
      envelope: { format: "libmesa-current-ring/v1", framing: "mat", ring: hex(id.ring), domain: "mesa-test" },
    };
    id.free();
  }
  return out;
}

/** The §5.3 config the browser side uses toward `remote`. */
export function guestConfig(remote) {
  return {
    domain: "mesa-test",
    local_life: 1,
    remote: { ship: remote.ship, life: 1, rift: 0, key: remote.key, domain: "mesa-test" },
    agent: "mesa-bytes",
    bone: 4,
    max_attempts: 30,
    retry_ms: 100,
    retry_max_ms: 1000,
    timeout_ms: 6000,
    window_max: 16,
    reader_window: 4,
  };
}

/** A session-mode mesa-peer facing the browser through relay S's lane. */
export function sessionPeerConfig(ids, dir, extra = {}) {
  return {
    local: ids.session.ship,
    remote: ids.browser.ship,
    seed: ids.session.seed,
    remote_key: ids.browser.key,
    domain: "mesa-test",
    local_life: 1,
    remote_life: 1,
    bind: `127.0.0.1:${PORTS.session}`,
    address: `127.0.0.1:${PORTS.laneS}`,
    session: true,
    agent: "mesa-bytes",
    bone: 4,
    max_attempts: 30,
    retry_ms: 100,
    timeout_ms: 6000,
    world: path.join(dir, "peer-world.json"),
    report: path.join(dir, "peer-report.json"),
    duration_ms: 12000,
    ...extra,
  };
}

/** A non-session mesa-peer publishing objects, facing relay P's lane. */
export function publisherConfig(ids, dir, objects, extra = {}) {
  return {
    local: ids.publisher.ship,
    remote: ids.browser.ship,
    seed: ids.publisher.seed,
    remote_key: ids.browser.key,
    domain: "mesa-test",
    local_life: 1,
    remote_life: 1,
    bind: `127.0.0.1:${PORTS.publisher}`,
    address: `127.0.0.1:${PORTS.laneP}`,
    max_attempts: 30,
    retry_ms: 100,
    timeout_ms: 6000,
    publish: objects.map(([p, bytes]) => ({ path: p, hex: hex(bytes) })),
    report: path.join(dir, "publisher-report.json"),
    duration_ms: 12000,
    ...extra,
  };
}

// ---- processes ---------------------------------------------------------------

const live = new Set();

function cleanup() {
  for (const p of live) {
    try {
      process.kill(p.pid, "SIGKILL");
    } catch {
      /* already gone */
    }
  }
  live.clear();
}
process.on("exit", cleanup);
for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    cleanup();
    process.exit(130);
  });
}

export class Proc {
  constructor(name, cmd, args, { env, logFile, stdin = "ignore" } = {}) {
    this.name = name;
    this.lines = [];
    this.waiters = [];
    this.child = spawn(cmd, args, {
      env: { ...process.env, ...env },
      stdio: [stdin, "pipe", "pipe"],
    });
    this.pid = this.child.pid;
    live.add(this);
    this.log = logFile ? fs.createWriteStream(logFile, { flags: "a" }) : null;
    let buf = "";
    this.child.stdout.on("data", (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 1);
        this.onLine(line);
      }
    });
    this.child.stderr.on("data", (d) => this.log?.write(`[stderr] ${d}`));
    this.exited = new Promise((resolve) => {
      this.child.on("exit", (code, signal) => {
        live.delete(this);
        this.exit = { code, signal };
        if (buf) this.onLine(buf);
        this.log?.end();
        for (const w of this.waiters.splice(0)) w.check(true);
        resolve(this.exit);
      });
    });
  }

  onLine(line) {
    this.log?.write(`${line}\n`);
    let obj = null;
    try {
      obj = JSON.parse(line);
    } catch {
      obj = { text: line };
    }
    this.lines.push(obj);
    for (const w of [...this.waiters]) w.check(false);
  }

  /** Resolve with the first line (from index `from`) matching `pred`. */
  waitLine(pred, timeoutMs = 10000, from = 0) {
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
        reject(new Error(`${this.name}: timed out after ${timeoutMs} ms waiting for a line`));
      }, timeoutMs);
      this.waiters.push(w);
      w.check(this.exit !== undefined);
    });
  }

  events(name) {
    return this.lines.filter((l) => l.event === name);
  }

  send(text) {
    this.child.stdin?.write(text);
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

/**
 * SIGKILL every live child except `keep` and wait for them to exit. Run after
 * each scenario so a failed one cannot leave a guest or peer holding a port,
 * a relay session or a store for the next.
 */
export async function reapExcept(keep = []) {
  const doomed = [...live].filter((p) => !keep.includes(p));
  await Promise.all(doomed.map((p) => p.kill("SIGKILL")));
  return doomed.map((p) => p.name);
}

/** Start a relay and wait for its `listen` line. */
export async function startRelay(name, listen, allow, lane, extra = [], logDir = SCRATCH) {
  const args = [
    "--listen",
    `127.0.0.1:${listen}`,
    "--allow",
    `127.0.0.1:${allow}`,
    "--udp-bind",
    "127.0.0.1",
    "--udp-ports",
    `${lane}-${lane}`,
    "--port-quarantine-secs",
    "0",
    ...extra,
  ];
  const p = new Proc(name, path.join(BIN, "mesa-ws-relay"), args, { logFile: path.join(logDir, `${name}.log`) });
  await p.waitLine((l) => l.event === "listen", 10000);
  return p;
}

/** Wait until relay `r` has logged a close for every session it opened. */
export async function relayDrained(r, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const opens = r.events("open").map((l) => l.session);
    const closes = new Set(r.events("close").map((l) => l.session));
    if (opens.every((s) => closes.has(s))) return;
    if (Date.now() > deadline) throw new Error(`${r.name}: sessions ${opens.filter((s) => !closes.has(s))} not closed`);
    await sleep(25);
  }
}

/** Start mesa-peer with `config`; resolves to the parsed report on exit. */
export function startPeer(name, config, dir) {
  const file = path.join(dir, `${name}.json`);
  fs.writeFileSync(file, JSON.stringify(config, null, 2));
  const p = new Proc(name, path.join(BIN, "mesa-peer"), [file], { logFile: path.join(dir, `${name}.log`) });
  p.report = p.exited.then((exit) => {
    if (exit.code !== 0) throw new Error(`${name} exited ${JSON.stringify(exit)}`);
    return JSON.parse(fs.readFileSync(config.report, "utf8"));
  });
  // A scenario that fails early never awaits the report; reaping the peer
  // must not then crash the harness with an unhandled rejection.
  p.report.catch(() => {});
  return p;
}

/** Start a guest (node "browser") with a plan; stdin stays open for "exit". */
export function startGuest(name, plan, dir, env = {}) {
  const file = path.join(dir, `${name}-plan.json`);
  fs.writeFileSync(file, JSON.stringify(plan, null, 2));
  return new Proc(name, NODE, [path.join(HERE, "guest.mjs"), file], {
    env,
    stdin: "pipe",
    logFile: path.join(dir, `${name}.log`),
  });
}

export function freshDir(...parts) {
  const d = path.join(SCRATCH, "e2e", ...parts);
  fs.rmSync(d, { recursive: true, force: true });
  fs.mkdirSync(d, { recursive: true });
  return d;
}
