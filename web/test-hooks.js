// Test-only hooks (doc/26 §7). Loaded by test.html only; build.sh dist never
// copies this file, so window.mesaTest does not exist in production.
import { app } from "./app.js";

/** Same bytes as tools/browser-e2e/lib.mjs `pattern(n, 0)`. */
function pattern(n, salt = 0) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + 7 + salt * 13) & 255;
  return out;
}

window.mesaTest = {
  ready: () => app.ready.then(() => true),
  importBundle: (json) => app.importBundle(typeof json === "string" ? json : JSON.stringify(json)),
  sendBytes: (n, tag) => app.sendPlea(pattern(n), tag),
  sendText: (s, tag) => app.sendPlea(new TextEncoder().encode(s), tag),
  connect: () => app.connect(),
  exportBundle: () => app.exportBundle(),
  deleteAfterExport: () => app.deleteAfterExport(),
  status: () => app.status(),
  records: () => app.records(),
  storedWorld: () => app.storedWorld(),
};
