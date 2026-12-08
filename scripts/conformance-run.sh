#!/usr/bin/env bash
# Start the TypeScript SUT in conformance mode and run the pinned shared
# conformance runner against it, writing a JSON report. The runner's own
# verdict is intentionally all-or-nothing and ignored at this layer: this
# repository claims the profiles listed in conformance.yaml with an explicit
# `deviations` list, and CI gates the report with
# scripts/check-conformance-report.mjs (an undeclared stable failure is a
# regression; a deviation that stops failing must go).
#
# usage: scripts/conformance-run.sh [REPORT] [CONTRACT_DIR] [SEED]
#   default report: build/conformance-report.json
#   default contract dir: .contract
#   default seed: $CONTRACT_DIR/examples/seed.yaml
#
# When CONFORMANCE_SUT_CONFIG is set it is forwarded to the runner as
# --sut-config; unset leaves the runner arguments unchanged.
#
# The seed pins issuer==http://localhost:8080, which OAUTH2_ISSUER must match.
# A throwaway ES256 key and session secret are generated; both are test-only and
# discarded at exit. Generating the secret avoids committing a high-entropy
# literal that secret scanners (gitleaks, Semgrep) flag even when fake.
set -euo pipefail

cd "$(dirname "$0")/.."
report_arg="${1:-build/conformance-report.json}"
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
srv_pid=""
cleanup() { [ -n "$srv_pid" ] && kill "$srv_pid" 2>/dev/null || true; find "$work" -mindepth 1 -delete 2>/dev/null || true; rmdir "$work" 2>/dev/null || true; }
trap cleanup EXIT

openssl ecparam -name prime256v1 -genkey -noout -out "$work/key.pem"
openssl pkcs8 -topk8 -nocrypt -in "$work/key.pem" -out "$work/key.p8"
key_pem="$(cat "$work/key.p8")"
session_secret="$(openssl rand -hex 32)"

# Allocate a free loopback port (parsePort forbids 0, so pick a real ephemeral one).
free_port="$(node scripts/free-port.mjs)"

# Runner's exit code is deliberately ignored; the gate reads the report.
sut_config_args=()
if [ -n "${CONFORMANCE_SUT_CONFIG:-}" ]; then
  # The runner runs with --dir .contract/runner, so resolve caller-relative
  # paths against the caller's cwd before handing them over.
  case "$CONFORMANCE_SUT_CONFIG" in
    /*) sut_config="$CONFORMANCE_SUT_CONFIG" ;;
    *) sut_config="$PWD/$CONFORMANCE_SUT_CONFIG" ;;
  esac
  sut_config_args=(--sut-config "$sut_config")
fi

# When the harness config declares the runner-owned mock IdP, point the SUT's
# google endpoints at that same loopback origin (§7.10). This is conformance
# configuration only: no live provider is contacted and no real credential is used.
mock_origin="$(node scripts/mock-idp-origin.mjs "${sut_config:-}")"
if [ -n "$mock_origin" ]; then
  case "$mock_origin" in
    http://127.0.0.1:*|http://localhost:*) : ;;
    *) echo "mock IdP origin must be a loopback http origin" >&2; exit 1 ;;
  esac
fi

: > "$work/port"
sut_env=(
  OAUTH2_ENV=test
  OAUTH2_ISSUER=http://localhost:8080
  "OAUTH2_SESSION_SECRET=$session_secret"
  "OAUTH2_SIGNING_KEY_PEM=$key_pem"
  OAUTH2_SIGNING_KEY_ID=k1
  OAUTH2_HOST=127.0.0.1
  "OAUTH2_PORT=$free_port"
  OAUTH2_DATABASE_PATH=:memory:
  OAUTH2_CONFORMANCE_MODE=1
  "OAUTH2_CONFORMANCE_SEED=$seed"
  OAUTH2_GOOGLE_CLIENT_ID=conformance-dummy-client
  OAUTH2_GOOGLE_CLIENT_SECRET=conformance-dummy-secret
  # The shared SUT serves every scenario. The contract's draft abuse scenario fires 100 failed
  # auths at a seeded client (and is deferred, not coverage); a production-sized limit would lock
  # that client out for the stable scenarios that follow, so the run raises the threshold.
  OAUTH2_CLIENT_AUTH_MAX_FAILURES=1000
)
if [ -n "$mock_origin" ]; then
  sut_env+=(
    "OAUTH2_GOOGLE_AUTH_URL=$mock_origin/authorize"
    "OAUTH2_GOOGLE_TOKEN_URL=$mock_origin/token"
    "OAUTH2_GOOGLE_USERINFO_URL=$mock_origin/userinfo"
  )
fi
env "${sut_env[@]}" pnpm start >"$work/server.log" 2>&1 &
srv_pid=$!

# Wait for readiness. The server prints "listening on http://127.0.0.1:PORT".
port=""
for _ in $(seq 1 100); do
  if grep -q 'listening on ' "$work/server.log"; then
    port="$(sed -n 's/.*listening on http:\/\/127\.0\.0\.1://p' "$work/server.log" | tail -1 | tr -d '/')"
    [ -n "$port" ] && break
  fi
  if ! kill -0 "$srv_pid" 2>/dev/null; then
    echo "SUT exited before listening:" >&2; cat "$work/server.log" >&2; exit 1
  fi
  sleep 0.1
done
[ -n "$port" ] || { echo "SUT never reported listening" >&2; cat "$work/server.log" >&2; exit 1; }
base_url="http://127.0.0.1:$port"

set +e
pnpm --dir "$contract_dir/runner" exec tsx src/cli.ts run \
  --base-url "$base_url" --scenarios "$contract_dir/scenarios" --profile "${CONFORMANCE_PROFILE:-core}" \
  --contract "$pin" \
  --implementation "$(sed -n 's/^implementation:[[:space:]]*//p' conformance.yaml)" \
  --report "$report" \
  "${sut_config_args[@]}"
set -e

mkdir -p "$(dirname "$report")"
echo "conformance report written to $report"
