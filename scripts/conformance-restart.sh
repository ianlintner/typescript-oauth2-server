#!/usr/bin/env bash
# Contract §7.4 `sut-restart` command for the TypeScript SUT. The runner calls
# this after the scenario has established state; the command MUST return only
# after the old process has exited and the port is free, otherwise the runner's
# readiness poll could hit the dying process.
#
# The base URL comes from OAUTH2_CONFORMANCE_BASE_URL (set by the persistent
# harness, not by the runner). The relaunch reuses the exact environment the
# parent process was started with: the harness exports the same variables
# around both this script's invocation and the original `pnpm start`.
set -euo pipefail

base_url="${OAUTH2_CONFORMANCE_BASE_URL:?OAUTH2_CONFORMANCE_BASE_URL is required}"
port="${base_url##*:}"
port="${port%%/*}"
case "$port" in
  ''|*[!0-9]*) echo "invalid port in OAUTH2_CONFORMANCE_BASE_URL: $base_url" >&2; exit 1 ;;
esac

cd "$(dirname "$0")/.."

old_pid="$(fuser -n tcp "$port" 2>/dev/null | tr -d ' ' || true)"
if [ -n "$old_pid" ]; then
  kill -TERM $old_pid 2>/dev/null || true
  for _ in $(seq 1 300); do
    now="$(fuser -n tcp "$port" 2>/dev/null | tr -d ' ' || true)"
    [ -z "$now" ] && break
    sleep 0.05
  done
  now="$(fuser -n tcp "$port" 2>/dev/null | tr -d ' ' || true)"
  [ -z "$now" ] || { echo "port $port did not release after TERM" >&2; exit 3; }
fi

# Same env, same store, same seed — only a fresh process. The parent harness
# exports OAUTH2_DATABASE_PATH (the shared store) and every secret; the only
# per-instance value is the port, which is re-derived from the base URL the
# runner supplied so the relaunched process binds the SAME loopback port the
# old one died on (otherwise it would default to 8080 and lose the store).
nohup env OAUTH2_PORT="$port" OAUTH2_DATABASE_PATH="${OAUTH2_DATABASE_PATH:-}" \
  pnpm start >>"$OAUTH2_CONFORMANCE_SERVER_LOG" 2>&1 </dev/null &
disown || true
