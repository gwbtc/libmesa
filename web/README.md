# libmesa browser guest (demo page)

Design: [doc/26](../doc/26-browser-client.md). The page runs `mesa-wasm` and
talks Mesa over a WebSocket to `mesa-ws-relay`, which forwards each binary
message as one UDP datagram.

| File | Role |
|---|---|
| `mesa-host.js` | The host loop (`MesaHost`), `IndexedDbStore`, `openIdentity`, bundle import and export. No dependencies; the node harness imports it unchanged |
| `app.js`, `app.css`, `index.html` | The demo UI. Values reach the DOM through `textContent` and attribute setters only |
| `test.html`, `test-hooks.js` | `index.html` plus `window.mesaTest`; tests only, never shipped |
| `build.sh` | `wasm-pack` build into `$MESA_WEB_PKG` (default `web/pkg`); `build.sh dist <relay-origin> <out-dir>` copies the production files and sets the CSP `connect-src` |

Try it locally:

```sh
web/build.sh
node tools/browser-e2e/serve.mjs web 127.0.0.1:39330
# then open http://127.0.0.1:39330/ with a relay and a counterpart running
```

End-to-end tests (Gates B and C; build, relays, `mesa-peer`, node and headless
Chromium, ports 39300–39330): `tools/test-browser.sh`.

The guest's ring is stored unencrypted in IndexedDB, and browser storage gives
no rollback protection (doc/26 §4.8, §5.4). Serve the page from an origin used
for nothing else.
