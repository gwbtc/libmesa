#!/usr/bin/env bash
# Gate B (doc/26 §9): node end to end. See tools/test-browser.sh.
exec "$(dirname "$0")/../test-browser.sh" node "$@"
