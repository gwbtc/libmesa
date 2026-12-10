#!/usr/bin/env bash
# One runner for the libmesa browser client end to end (doc/26 §9 Gates B, C).
#
#   tools/test-browser.sh [all|node|browser] [scenario ...]
#
# Builds mesa-peer, mesa-ws-relay and the wasm package (outside the repo),
# runs the host-loop unit test, the node smoke test (whose determinism digest
# must equal the native one, Gate A test 14), Gate B (node host loop + FileStore against
# mesa-peer through two relays) and Gate C (headless Chromium against the
# same). Every process is started by the node harnesses, tracked by PID and
# killed on exit; this script kills only its own children.
#
# Environment:
#   MESA_E2E_SCRATCH       scratch root (builds, stores, logs, screenshots;
#                          default $TMPDIR/libmesa-browser-e2e)
#   MESA_E2E_NODE_MODULES  node_modules holding playwright (default $SCRATCH/node/node_modules)
#   MESA_E2E_SKIP_BUILD=1  reuse existing binaries and package
#   MESA_E2E_TARGET        cargo target directory for the native builds
#                          (default $SCRATCH/target-web)
#   MESA_E2E_WASM_TARGET   cargo target directory for the wasm build
#                          (default $SCRATCH/target-wasm)
#   NODE                   node >= 22 (default: node on PATH)
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
MODE=${1:-all}
shift || true
export MESA_E2E_SCRATCH=${MESA_E2E_SCRATCH:-${TMPDIR:-/tmp}/libmesa-browser-e2e}
SCRATCH=$MESA_E2E_SCRATCH
TARGET=${MESA_E2E_TARGET:-$SCRATCH/target-web}
WASM_TARGET=${MESA_E2E_WASM_TARGET:-$SCRATCH/target-wasm}
export MESA_E2E_BIN=$TARGET/release
export MESA_E2E_PKG=$SCRATCH/pkg
export MESA_E2E_NODE_MODULES=${MESA_E2E_NODE_MODULES:-$SCRATCH/node/node_modules}
NODE=${NODE:-$(command -v node)}
mkdir -p "$SCRATCH/e2e"

# Steps run one at a time; `current` is the only live child, cleared once it
# has been reaped so a recycled PID is never signalled.
current=
cleanup() {
  if [ -n "$current" ]; then kill "$current" 2>/dev/null || true; fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM
run() {
  "$@" &
  current=$!
  local rc=0
  wait "$current" || rc=$?
  current=
  return $rc
}

case $MODE in all|node|browser) ;; *) echo "usage: $0 [all|node|browser] [scenario ...]" >&2; exit 2 ;; esac

# Refuse to start if anything already holds the harness ports.
busy=0
for p in 39300 39301 39330; do
  if lsof -nP -iTCP:$p -sTCP:LISTEN >/dev/null 2>&1; then echo "TCP port $p is in use" >&2; busy=1; fi
done
for p in 39310 39311 39320 39321; do
  if lsof -nP -iUDP:$p >/dev/null 2>&1; then echo "UDP port $p is in use" >&2; busy=1; fi
done
[ $busy = 0 ] || exit 3

if [ "${MESA_E2E_SKIP_BUILD:-0}" != 1 ]; then
  echo "== build: mesa-peer, mesa-ws-relay (release)"
  (cd "$REPO" && CARGO_TARGET_DIR=$TARGET run cargo build --release --quiet \
    -p mesa-urbit --bin mesa-peer -p mesa-ws-relay --bin mesa-ws-relay)
  echo "== build: wasm package"
  CARGO_TARGET_DIR=$WASM_TARGET MESA_WEB_PKG=$MESA_E2E_PKG run bash "$REPO/web/build.sh"
fi
for f in "$MESA_E2E_BIN/mesa-peer" "$MESA_E2E_BIN/mesa-ws-relay" "$MESA_E2E_PKG/mesa_wasm_bg.wasm"; do
  [ -e "$f" ] || { echo "missing $f" >&2; exit 2; }
done

status=0
if [ "$MODE" != browser ]; then
  echo "== host loop unit test"
  run "$NODE" "$REPO/tools/browser-e2e/host-unit.mjs" | grep -E "^FAIL|^host-unit" || status=1
  # Gate A test 14: the wasm build must emit exactly the native pacts.
  echo "== native determinism digest"
  native=$(cd "$REPO" && CARGO_TARGET_DIR=$TARGET cargo run --release --quiet \
    -p mesa-wasm --example script | tail -1)
  case $native in
    "digest "?*) native=${native#digest }; echo "native $native" ;;
    *) echo "could not compute the native digest: $native" >&2; native=; status=1 ;;
  esac
  echo "== smoke: wasm package in node"
  if [ -n "$native" ]; then
    run "$NODE" "$REPO/crates/mesa-wasm/tests-js/smoke.mjs" "$MESA_E2E_PKG" "$native" \
      | grep -E "^FAIL|digest matches|^smoke " || status=1
  fi
  echo "== Gate B: node end to end"
  run "$NODE" "$REPO/tools/browser-e2e/e2e-node.mjs" "$@" || status=1
fi
if [ "$MODE" != node ]; then
  if [ ! -d "$MESA_E2E_NODE_MODULES/playwright" ]; then
    echo "== installing playwright into $SCRATCH/node"
    mkdir -p "$SCRATCH/node"
    run npm install --prefix "$SCRATCH/node" --no-audit --no-fund playwright
  fi
  echo "== Gate C: headless Chromium"
  run "$NODE" "$REPO/tools/browser-e2e/browser.mjs" || status=1
fi
if [ $status = 0 ]; then echo "browser e2e: PASS"; else echo "browser e2e: FAIL"; fi
exit $status
