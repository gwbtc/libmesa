#!/usr/bin/env bash
# Build the demo page's wasm package, or copy a production bundle.
#
#   web/build.sh                          wasm-pack build -> $MESA_WEB_PKG (default web/pkg)
#   web/build.sh dist <relay-origin> <out-dir>
#       copy production files only (no test.html, no test-hooks.js) and put
#       <relay-origin> (e.g. wss://relay.example.org) into the CSP connect-src
#       in place of the loopback entry.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
PKG=${MESA_WEB_PKG:-$HERE/pkg}
WASM_PACK=${WASM_PACK:-$(command -v wasm-pack || echo "$HOME/.cargo/bin/wasm-pack")}

if [ "${1:-}" = dist ]; then
  origin=${2:?usage: build.sh dist <relay-origin> <out-dir>}
  out=${3:?usage: build.sh dist <relay-origin> <out-dir>}
  if ! [[ $origin =~ ^wss?://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]]; then
    echo "relay origin must look like wss://host[:port]" >&2
    exit 2
  fi
  [ -f "$PKG/mesa_wasm_bg.wasm" ] || { echo "no package in $PKG; run build.sh first" >&2; exit 2; }
  mkdir -p "$out/pkg"
  sed "s|ws://127.0.0.1:\*|$origin|" "$HERE/index.html" > "$out/index.html"
  cp "$HERE/app.js" "$HERE/app.css" "$HERE/mesa-host.js" "$out/"
  cp "$PKG/mesa_wasm.js" "$PKG/mesa_wasm_bg.wasm" "$out/pkg/"
  grep -q "connect-src 'self' $origin;" "$out/index.html" || { echo "CSP substitution failed" >&2; exit 1; }
  echo "dist written to $out"
  exit 0
fi

"$WASM_PACK" build "$REPO/crates/mesa-wasm" --release --target web --out-dir "$PKG"
rm -f "$PKG/.gitignore"
ls -l "$PKG/mesa_wasm_bg.wasm"
