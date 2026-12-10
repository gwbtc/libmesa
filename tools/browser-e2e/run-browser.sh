#!/usr/bin/env bash
# Gate C (doc/26 §9): headless Chromium end to end. See tools/test-browser.sh.
exec "$(dirname "$0")/../test-browser.sh" browser "$@"
