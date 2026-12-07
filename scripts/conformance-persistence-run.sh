#!/usr/bin/env bash
# Run the contract's nine operations/persistence DRAFT scenarios against two
# TypeScript SUT processes sharing ONE disposable SQLite file in the OS temp
# directory (§7.4 restart, §7.5 multi-instance). This is a conformance-only
# mode: the explicit opt-in flag, temp-dir path and loopback bind are guarded
# by src/sut/mode.ts and can never legalize a durable/shared production store.
#
# usage: scripts/conformance-persistence-run.sh [REPORT] [CONTRACT_DIR] [SEED]
# The report's runner verdict is ignored at this layer; the gate
# scripts/check-conformance-report.mjs --drafts-only reads the report.
set -euo pipefail

cd "$(dirname "$0")/.."
report_arg="${1:-build/conformance-report-persistence.json}"
mkdir -p "$(dirname "$report_arg")"
report="$(cd "$(dirname "$report_arg")" && pwd)/$(basename "$report_arg")"
contract_dir="$(cd "${2:-.contract}" && pwd)"
seed="${3:-$contract_dir/examples/seed.yaml}"
[ -f "$seed" ] || { echo "seed not found: $seed" >&2; exit 1; }

pin="$(sed -n 's/^contract:[[:space:]]*//p' conformance.yaml)"
printf '%s' "$pin" | grep -Eq '^[0-9a-f]{40}$' || { echo "conformance.yaml needs a full 40-hex commit pin" >&2; exit 1; }
actual="$(git -C "$contract_dir" rev-parse HEAD)"
[ "$actual" = "$pin" ] || { echo "contract at $actual, pinned $pin; run scripts/setup-conformance.sh" >&2; exit 1; }

work="$(mktemp -d)"
pids=""
cleanup() {
  for pid in $pids; do kill "$pid" 2>/dev/null || true; done
  for pid in $pids; do wait "$pid" 2>/dev/null || true; done
  if [ -n "${OAUTH2_CONFORMANCE_KEEP_WORK:-}" ]; then
    echo "kept conformance work dir: $work" >&2
    return
  fi
  find "$work" -mindepth 1 -delete 2>/dev/null || true
  rmdir "$work" 2>/dev/null || true
}
trap cleanup EXIT

openssl ecparam -name prime256v1 -genkey -noout -out "$work/key.pem"
openssl pkcs8 -topk8 -nocrypt -in "$work/key.pem" -out "$work/key.p8"
key_pem="$(cat "$work/key.p8")"
session_secret="$(openssl rand -hex 32)"

# The DPoP draft scenarios pin htu to 18083/18085 (§7.5). Both ports must be
# free before starting; fail loudly rather than silently sharing a port.
port_a=18083
port_b=18085
for port in "$port_a" "$port_b"; do
  if [ -n "$(fuser -n tcp "$port" 2>/dev/null | tr -d ' ')" ]; then
    echo "port $port is already in use" >&2; exit 1
  fi
done

shared_db="$work/shared.sqlite"
# Exported so scripts/conformance-restart.sh inherits the SAME shared store when
# it relaunches instance a; only the port stays per-instance.
export OAUTH2_DATABASE_PATH="$shared_db"
restart_script="$PWD/scripts/conformance-restart.sh"
sed \
  -e "s/__PORT_A__/$port_a/" \
  -e "s/__PORT_B__/$port_b/" \
  -e "s|__RESTART_SCRIPT__|$restart_script|" \
  conformance/sut-config.persistence.template.yaml > "$work/sut-config.yaml"
sut_config="$work/sut-config.yaml"

mock_origin="$(node scripts/mock-idp-origin.mjs "$sut_config")"
if [ -n "$mock_origin" ]; then
  case "$mock_origin" in
    http://127.0.0.1:*|http://localhost:*) : ;;
    *) echo "mock IdP origin must be a loopback http origin" >&2; exit 1 ;;
  esac
fi

export OAUTH2_ENV=test
export OAUTH2_ISSUER=http://localhost:8080
export OAUTH2_SESSION_SECRET="$session_secret"
export OAUTH2_SIGNING_KEY_PEM="$key_pem"
export OAUTH2_SIGNING_KEY_ID=k1
export OAUTH2_HOST=127.0.0.1
export OAUTH2_CONFORMANCE_MODE=1
export OAUTH2_CONFORMANCE_SHARED_STORE=1
export OAUTH2_CONFORMANCE_SEED="$seed"
export OAUTH2_CONFORMANCE_INSTANCES="http://127.0.0.1:$port_a,http://127.0.0.1:$port_b"
export OAUTH2_CONFORMANCE_WORKDIR="$work"
export OAUTH2_CONFORMANCE_SERVER_LOG="$work/server.log"
export OAUTH2_GOOGLE_CLIENT_ID=conformance-dummy-client
export OAUTH2_GOOGLE_CLIENT_SECRET=conformance-dummy-secret
if [ -n "$mock_origin" ]; then
  export OAUTH2_GOOGLE_AUTH_URL="$mock_origin/authorize"
  export OAUTH2_GOOGLE_TOKEN_URL="$mock_origin/token"
  export OAUTH2_GOOGLE_USERINFO_URL="$mock_origin/userinfo"
fi

start_instance() {
  local port="$1"
  OAUTH2_PORT="$port" env pnpm start >>"$work/server-$port.log" 2>&1 &
  pids="$pids $!"
}

start_instance "$port_a"
start_instance "$port_b"

for port in "$port_a" "$port_b"; do
  ready=no
  for _ in $(seq 1 200); do
    if curl -fsS "http://127.0.0.1:$port/health" >/dev/null 2>&1; then ready=yes; break; fi
    sleep 0.05
  done
  if [ "$ready" != yes ]; then
    echo "SUT on $port never became ready:" >&2
    cat "$work/server-$port.log" >&2
    exit 1
  fi
done

if [ ! -d "$contract_dir/runner/node_modules" ]; then
  (cd "$contract_dir/runner" && pnpm install --frozen-lockfile)
fi

set +e
pnpm --dir "$contract_dir/runner" exec tsx src/cli.ts run \
  --base-url "http://127.0.0.1:$port_a" \
  --scenarios "$contract_dir/scenarios/operations/persistence" \
  --profile operations --contract "$pin" \
  --implementation "$(sed -n 's/^implementation:[[:space:]]*//p' conformance.yaml)" \
  --report "$report" --sut-config "$sut_config"
set -e

# The runner's own verdict is all-or-nothing (fail on any deferred draft), so
# its exit code is deliberately ignored here, exactly as scripts/conformance-run.sh
# does: the gate scripts/check-conformance-report.mjs --drafts-only reads the
# report and treats draft scenarios as acceptable-deferred.
echo "conformance persistence report written to $report"
