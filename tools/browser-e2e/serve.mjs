// Static server for the demo page (doc/26 §7), with the application/wasm MIME
// type that WebAssembly.instantiateStreaming needs.
//
//   node tools/browser-e2e/serve.mjs <root> <host:port> [--mount /prefix=DIR ...]
//
// `--mount /pkg=$SCRATCH/pkg` serves a package built outside the repo.
// Prints {"event":"listen","addr":...} once listening. GET/HEAD only; paths
// are confined to their root.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

const [root, listen, ...rest] = process.argv.slice(2);
if (!root || !listen) {
  console.error("usage: serve.mjs <root> <host:port> [--mount /prefix=DIR ...]");
  process.exit(2);
}
const mounts = [];
for (let i = 0; i < rest.length; i++) {
  if (rest[i] !== "--mount") throw new Error(`unknown argument ${rest[i]}`);
  const [prefix, dir] = rest[++i].split("=");
  mounts.push([prefix.replace(/\/$/, ""), path.resolve(dir)]);
}
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".wasm": "application/wasm",
  ".ts": "text/plain; charset=utf-8",
};

function resolve(urlPath) {
  let base = path.resolve(root);
  let rel = urlPath;
  for (const [prefix, dir] of mounts) {
    if (urlPath === prefix || urlPath.startsWith(`${prefix}/`)) {
      base = dir;
      rel = urlPath.slice(prefix.length);
      break;
    }
  }
  const file = path.resolve(base, `.${rel === "/" || rel === "" ? "/index.html" : rel}`);
  return file === base || file.startsWith(base + path.sep) ? file : null;
}

const server = http.createServer((req, res) => {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405).end();
    return;
  }
  let p;
  try {
    p = decodeURIComponent(new URL(req.url, "http://x").pathname);
  } catch {
    res.writeHead(400).end();
    return;
  }
  const file = resolve(p);
  if (!file) {
    res.writeHead(404).end();
    return;
  }
  fs.readFile(file, (err, data) => {
    if (err) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, {
      "content-type": TYPES[path.extname(file)] ?? "application/octet-stream",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    });
    res.end(req.method === "HEAD" ? undefined : data);
  });
});
const [host, port] = listen.split(":");
server.listen(Number(port), host, () => {
  console.log(JSON.stringify({ event: "listen", addr: listen }));
});
for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    server.closeAllConnections();
    server.close(() => process.exit(0));
  });
}
