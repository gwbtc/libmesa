// Gate C: headless Chromium end to end (doc/26 §9). Drives web/test.html
// against native mesa-peer counterparts through two relays that enforce the
// page's Origin.
//
//   MESA_E2E_NODE_MODULES=$SCRATCH/node/node_modules node tools/browser-e2e/browser.mjs
//
// Prints one JSON summary line and exits non-zero if any check fails.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { createRequire } from "node:module";
import {
  HERE,
  NODE,
  PKG,
  PORTS,
  PUBLIC_LARGE,
  PUBLIC_SMALL,
  Proc,
  REPO,
  RELAY_P,
  RELAY_S,
  SCRATCH,
  TO_P,
  TO_S,
  freshDir,
  hex,
  identities,
  loadWasm,
  pattern,
  publisherConfig,
  relayDrained,
  sessionPeerConfig,
  startPeer,
  startRelay,
} from "./lib.mjs";

const modules = process.env.MESA_E2E_NODE_MODULES ?? path.join(SCRATCH, "node/node_modules");
const require = createRequire(path.join(modules, "noop.js"));
const { chromium } = require("playwright");
const SHELL =
  process.env.MESA_E2E_CHROMIUM ??
  path.join(
    os.homedir(),
    "Library/Caches/ms-playwright/chromium_headless_shell-1223/chrome-headless-shell-mac-arm64/chrome-headless-shell",
  );

const XSS = "<img src=x onerror=window.__pwned=1>";
const ORIGIN = `http://127.0.0.1:${PORTS.web}`;

const checks = [];
const ok = (cond, what) => {
  checks.push({ ok: !!cond, what });
  if (process.env.MESA_E2E_VERBOSE === "1") console.error(`${cond ? "ok  " : "FAIL"} ${what}`);
  return !!cond;
};

const wasm = await loadWasm();
const ids = identities(wasm);
const dir = freshDir("browser");
const shots = (name) => path.join(dir, `${name}.png`);

const web = new Proc(
  "serve",
  NODE,
  [path.join(HERE, "serve.mjs"), path.join(REPO, "web"), `127.0.0.1:${PORTS.web}`, "--mount", `/pkg=${PKG}`],
  { logFile: path.join(dir, "serve.log") },
);
await web.waitLine((l) => l.event === "listen");
const originArgs = ["--allow-origin", ORIGIN];
const relayS = await startRelay("relay-s", PORTS.relayS, PORTS.session, PORTS.laneS, originArgs, dir);
const relayP = await startRelay("relay-p", PORTS.relayP, PORTS.publisher, PORTS.laneP, originArgs, dir);

const browser = await chromium.launch({ executablePath: SHELL });
const context = await browser.newContext();
const page = await context.newPage();
const consoleLines = [];
const pageErrors = [];
page.on("console", (m) => consoleLines.push(`${m.type()}: ${m.text()}`));
page.on("pageerror", (e) => pageErrors.push(e.message));

const small = pattern(24, 5);
const large = pattern(4115, 6);
const c1 = pattern(16000);
const c2 = pattern(500);
let sessionPeer;
let publisher;
let info = {};

const q = new URLSearchParams({
  relay: RELAY_S,
  to: TO_S,
  ship: ids.session.ship,
  key: ids.session.key,
  rrelay: RELAY_P,
  rto: TO_P,
  rship: ids.publisher.ship,
  rkey: ids.publisher.key,
});
const url = `${ORIGIN}/test.html?${q}`;
const text = (sel) => page.locator(sel).textContent();
const logHas = (s, timeout = 30000) =>
  page.waitForFunction((s) => document.getElementById("log").textContent.includes(s), s, { timeout });

try {
  // 1-2. Open without autostart; import Gate B's fixed-seed identity.
  await page.goto(url);
  await page.evaluate(() => window.mesaTest.ready());
  ok((await text("#ship")) === "none", "fresh origin shows no identity");
  const bareRefused = await page.evaluate(async (ring) => {
    try {
      await window.mesaTest.importBundle(JSON.stringify(ring));
      return false;
    } catch (e) {
      return !String(e.message).includes(ring.slice(0, 16));
    }
  }, ids.browser.ring);
  ok(bareRefused, "page refuses a bare ring import");
  const bundle = { format: "libmesa-guest-bundle/v1", identity: ids.browser.envelope, worlds: {} };
  await page.evaluate((b) => window.mesaTest.importBundle(b), bundle);
  ok((await text("#ship")) === ids.browser.ship, `DOM shows the imported @p ${ids.browser.ship}`);

  // §5.4 item 7: a second tab of the origin is refused the identity.
  const tab2 = await context.newPage();
  await tab2.goto(url);
  await tab2.waitForFunction(() => document.getElementById("boot").textContent.startsWith("failed"), null, { timeout: 15000 });
  const tab2Boot = await tab2.locator("#boot").textContent();
  ok(/another tab/.test(tab2Boot), `a second tab is refused the identity (${tab2Boot})`);
  ok((await tab2.locator("#ship").textContent()) === "none", "the second tab shows no identity");
  await tab2.close();

  // 3. Connect; start the counterparts once the lanes exist.
  let markS = relayS.lines.length;
  let markP = relayP.lines.length;
  await page.click("#connect");
  const openS = await relayS.waitLine((l) => l.event === "open", 15000, markS);
  await relayP.waitLine((l) => l.event === "open", 15000, markP);
  ok(openS.lane === `127.0.0.1:${PORTS.laneS}`, `session lane ${openS.lane}`);
  sessionPeer = startPeer(
    "session-peer",
    sessionPeerConfig(ids, dir, { send: hex(new TextEncoder().encode(XSS)), duration_ms: 30000 }),
    dir,
  );
  publisher = startPeer(
    "publisher",
    publisherConfig(ids, dir, [
      [PUBLIC_SMALL, small],
      [PUBLIC_LARGE, large],
    ], { duration_ms: 20000 }),
    dir,
  );
  await page.waitForFunction(() => document.getElementById("ws-state").textContent === "open", null, { timeout: 15000 });

  // 4-5. 16,000 B plea; wait for "settled ok" in the DOM.
  const r1 = await page.evaluate(() => window.mesaTest.sendBytes(16000, "c1"));
  ok(r1.id === "4/f/1", `first plea durable as ${r1.id}`);
  await logHas("settled ok");
  ok(true, "DOM shows settled ok");

  // 6. Public read through the Read panel's publisher connection.
  await page.fill("#read-path", PUBLIC_LARGE);
  await page.click("#read");
  await page.waitForFunction(() => document.getElementById("read-len").textContent === "4115", null, { timeout: 30000 });
  const prev = await text("#read-preview");
  ok(prev === `hex ${hex(large.slice(0, 64))}…`, "read preview shows the object's first bytes");
  ok((await text("#read-result")) === "ok", "read result ok");

  // 7. DOM-sink check: the peer's plea is markup-shaped text.
  await page.waitForFunction(
    (s) => [...document.querySelectorAll("#received li")].some((li) => li.textContent === s),
    XSS,
    { timeout: 30000 },
  );
  ok((await page.evaluate(() => window.__pwned)) === undefined, "window.__pwned stays undefined");
  ok((await page.locator("#received img").count()) === 0, "no element was created from the message");
  const items = await page.locator("#received li").allTextContents();
  ok(items.length === 1 && items[0] === XSS, "received list item textContent equals the string");
  const recs = await page.evaluate(() => window.mesaTest.records());
  ok(recs.filter((r) => r.record.type === "accepted").length === 1, "one accepted record in IndexedDB");
  await page.screenshot({ path: shots("1-connected"), fullPage: true });

  // 8. Reload: wait for the relays to close the old sessions, then check
  // that the identity and the checkpoint come back from IndexedDB.
  const before = await page.evaluate(() => window.mesaTest.status());
  markS = relayS.lines.length;
  await page.reload();
  await relayDrained(relayS);
  await relayDrained(relayP);
  await page.evaluate(() => window.mesaTest.ready());
  ok((await text("#ship")) === ids.browser.ship, "same @p after reload");
  const stored = await page.evaluate(() => window.mesaTest.storedWorld());
  ok(stored && stored.revision > 0 && stored.revision === before.session.host.revision,
    `restored checkpoint revision ${stored?.revision} (> 0, equals pre-reload ${before.session.host.revision})`);
  ok(Number(await text("#stored-revision")) === stored?.revision, "DOM shows the stored revision");
  ok((await page.evaluate(() => window.mesaTest.status().session)) === null, "no autostart without the flag");
  const itemsAfter = await page.locator("#received li").allTextContents();
  ok(itemsAfter.length === 1 && itemsAfter[0] === XSS, "received list re-renders from stored records");

  // 9. Second plea in the same session world. Two overlapping connects (a
  // double click, or autostart racing the button) must start one session.
  markS = relayS.lines.length;
  markP = relayP.lines.length;
  const both = await page.evaluate(() =>
    Promise.allSettled([window.mesaTest.connect(), window.mesaTest.connect()]).then((r) => r.map((x) => x.status)),
  );
  ok(both.join() === "fulfilled,fulfilled", `overlapping connects both resolve (${both})`);
  await relayS.waitLine((l) => l.event === "open", 15000, markS);
  await new Promise((r) => setTimeout(r, 1500));
  const sinceS = relayS.lines.slice(markS);
  const sinceP = relayP.lines.slice(markP);
  ok(
    sinceS.filter((l) => l.event === "open").length === 1 && sinceS.filter((l) => l.event === "refuse").length === 0,
    `one session lane for two connects (${sinceS.map((l) => l.event).join(",")})`,
  );
  ok(sinceP.filter((l) => l.event === "open").length === 1, "one publisher lane for two connects");
  const st = await page.evaluate(() => window.mesaTest.status());
  ok(st.session.host.restoredRevision === stored?.revision, "host restored from the stored checkpoint");
  const r2 = await page.evaluate(() => window.mesaTest.sendBytes(500, "c2"));
  ok(r2.id === "4/f/2", `second plea continues the session as ${r2.id}`);
  await logHas("settled ok");
  await page.screenshot({ path: shots("2-after-reload"), fullPage: true });
  const settlements = (await page.evaluate(() => window.mesaTest.records())).filter((r) => r.record.type === "settlement");
  ok(settlements.length === 2 && settlements.every((r) => r.record.ok), "two settlement ok records");

  const report = await sessionPeer.report;
  const effects = report.effects.map((e) => e.hex);
  ok(effects.length === 2 && effects[0] === hex(c1) && effects[1] === hex(c2), `report holds both payloads exactly once (${effects.length})`);
  ok(report.settlements.length === 1, "the peer's markup-shaped plea settled once");
  await publisher.report;

  // autostart rule (§7): a link whose settings differ from the last session
  // must not connect the stored @p; the exact last settings may.
  markS = relayS.lines.length;
  const crafted = new URLSearchParams(q);
  crafted.set("relay", RELAY_P);
  crafted.set("to", TO_P);
  crafted.set("autostart", "1");
  await page.goto(`${ORIGIN}/test.html?${crafted}`);
  await page.evaluate(() => window.mesaTest.ready());
  await relayDrained(relayS);
  ok((await text("#connection-msg")).startsWith("autostart skipped"), "autostart refused for settings that differ from the last session");
  ok((await page.evaluate(() => window.mesaTest.status().session)) === null, "crafted autostart link started no session");
  const same = new URLSearchParams(q);
  same.set("autostart", "1");
  await page.goto(`${ORIGIN}/test.html?${same}`);
  await page.evaluate(() => window.mesaTest.ready());
  const reopened = await relayS.waitLine((l) => l.event === "open", 15000, markS);
  ok(!!reopened, "autostart connects with the exact last settings");

  // §7 Read: a publisher that is the session's own ship gets no second host
  // (two writers on one world); public reads go through the session.
  await page.click("#disconnect");
  await relayDrained(relayS);
  await relayDrained(relayP);
  for (const [f, v] of [["rrelay", RELAY_S], ["rto", TO_S], ["rship", ids.session.ship], ["rkey", ids.session.key]]) {
    await page.fill(`#f-${f}`, v);
  }
  markS = relayS.lines.length;
  markP = relayP.lines.length;
  await page.click("#connect");
  await relayS.waitLine((l) => l.event === "open", 15000, markS);
  await new Promise((r) => setTimeout(r, 1500));
  const sameSt = await page.evaluate(() => window.mesaTest.status());
  ok(sameSt.session && sameSt.reader === null && sameSt.readsViaSession === true, "publisher = session ship: one host, reads via the session");
  ok(
    relayS.lines.slice(markS).filter((l) => l.event === "open").length === 1 &&
      relayS.lines.slice(markS).every((l) => l.event !== "refuse") &&
      relayP.lines.slice(markP).every((l) => l.event !== "open"),
    "publisher = session ship opens exactly one lane",
  );
  ok((await text("#read-ws")).endsWith("(session)"), "the Read panel shows the session connection");

  // §5.4 item 10: export while connected stops the hosts first, so the bundle
  // is a snapshot; the delete refuses if a commit landed after the export.
  const key = `${ids.browser.ship}>${ids.session.ship}`;
  const b1 = await page.evaluate(() => window.mesaTest.exportBundle());
  const afterExport = await page.evaluate(() => window.mesaTest.status());
  ok(afterExport.session === null && afterExport.reader === null, "export stopped the hosts");
  const storedAtExport = await page.evaluate(() => window.mesaTest.storedWorld());
  ok(b1.worlds[key]?.revision === storedAtExport?.revision, `bundle revision ${b1.worlds[key]?.revision} equals the store's`);
  const nRecords = (await page.evaluate(() => window.mesaTest.records())).length;
  ok(b1.worlds[key]?.records.length === nRecords, "bundle holds every stored record");
  markS = relayS.lines.length;
  await page.click("#connect");
  await relayS.waitLine((l) => l.event === "open", 15000, markS);
  await page.evaluate(() => window.mesaTest.sendBytes(10, "after-export"));
  const staleDelete = await page.evaluate(() =>
    window.mesaTest.deleteAfterExport().then(
      () => "deleted",
      (e) => e.message,
    ),
  );
  ok(/changed after the export/.test(staleDelete), `delete refuses a stale export (${staleDelete})`);
  ok((await text("#ship")) === ids.browser.ship, "the identity is still stored");
  const b2 = await page.evaluate(() => window.mesaTest.exportBundle());
  ok(b2.worlds[key]?.revision > b1.worlds[key]?.revision, "a fresh export holds the new commit");
  await page.evaluate(() => window.mesaTest.deleteAfterExport());
  ok((await text("#ship")) === "none", "delete after a current export removes the identity");
  await relayDrained(relayS);

  // Re-import, then roll the store back behind the revision mirror (item 11).
  await page.evaluate((b) => window.mesaTest.importBundle(b), b2);
  ok((await text("#ship")) === ids.browser.ship, "the exported bundle imports back");
  const reimported = await page.evaluate(() => window.mesaTest.storedWorld());
  ok(reimported?.revision === b2.worlds[key].revision, "the imported world has the exported revision");
  await page.evaluate(([k, r]) => localStorage.setItem(`mesa-web:rev:${k}`, String(r)), [key, reimported.revision + 5]);
  markS = relayS.lines.length;
  await page.click("#connect");
  await page.waitForFunction(() => /rolled back/.test(document.getElementById("connection-msg").textContent), null, { timeout: 10000 });
  ok(true, "a store behind the revision mirror is refused");
  ok((await page.evaluate(() => window.mesaTest.status().session)) === null, "no session runs on a rolled-back world");
  ok(relayS.lines.slice(markS).every((l) => l.event !== "open"), "no lane opened for the rolled-back world");
  await page.screenshot({ path: shots("3-export-import"), fullPage: true });

  const csp = consoleLines.filter((l) => /Content Security Policy|Refused to/i.test(l));
  ok(csp.length === 0, `no CSP violations (${csp.join(" | ")})`);
  ok(pageErrors.length === 0, `no page errors (${pageErrors.join(" | ")})`);
  const wasmFile = path.join(PKG, "mesa_wasm_bg.wasm");
  const raw = fs.readFileSync(wasmFile);
  info = {
    wasm_raw: raw.length,
    wasm_gzip: zlib.gzipSync(raw, { level: 9 }).length,
    screenshots: [shots("1-connected"), shots("2-after-reload"), shots("3-export-import")],
    window: st.session.session,
  };
} catch (e) {
  ok(false, `threw: ${e.stack ?? e}`);
  try {
    await page.screenshot({ path: shots("failure"), fullPage: true });
  } catch {
    /* page gone */
  }
} finally {
  fs.writeFileSync(path.join(dir, "console.log"), consoleLines.join("\n"));
  await browser.close();
  await sessionPeer?.kill("SIGKILL");
  await publisher?.kill("SIGKILL");
  await relayS.kill("SIGTERM");
  await relayP.kill("SIGTERM");
  await web.kill("SIGTERM");
}

const failed = checks.filter((c) => !c.ok).map((c) => c.what);
console.log(JSON.stringify({ gate: "C", ok: failed.length === 0, checks: checks.length, failed, info }));
process.exit(failed.length ? 1 : 0);
