#!/usr/bin/env bash
# Clean-clone demo: generate a local .env (only if none exists), build and start the stack,
# wait until it is ready, then seed the synthetic demo workspaces. Safe to re-run.
#
#   ./scripts/demo.sh
#
# Synthetic data only, fixture mode only: no AWS credentials are needed or used, and the API
# container has no internet egress. Local use only: plain HTTP on 127.0.0.1.
set -euo pipefail

cd "$(dirname "$0")/.."

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'demo: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null || die "Docker is required (with Compose v2)."
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required ('docker compose')."
command -v curl >/dev/null || die "curl is required."
# An interpreter that actually runs: on Windows `python3` may be a Store placeholder.
PY=""
for candidate in python3 python py; do
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c "import secrets" >/dev/null 2>&1; then
    PY=$candidate
    break
  fi
done
[ -n "$PY" ] || die "Python 3 is required to generate secrets."

# Each secret is generated into a variable and checked before .env is written: a failure
# inside $(...) used as a command argument would not stop the script under `set -e`.
secret() {
  local value
  value=$("$PY" -c "import secrets; print(secrets.token_urlsafe($1))" | tr -d '\r\n')
  [ "${#value}" -ge 20 ] || die "could not generate a secret with $PY."
  printf '%s' "$value"
}

if [ -f .env ]; then
  say "Using the existing .env (never overwritten)"
else
  say "Creating .env with freshly generated local secrets"
  umask 077
  pg=$(secret 24); key=$(secret 48); app=$(secret 24)
  # Fill only the secret keys; every other value keeps the .env.example default (AWS mode
  # stays off). Written to a temporary file and moved into place, so a failure never leaves
  # a half-written .env.
  awk -v pg="$pg" -v key="$key" -v app="$app" '
    /^POSTGRES_PASSWORD=/            { print "POSTGRES_PASSWORD=" pg; next }
    /^CLOUDSCOPE_SECRET_KEY=/        { print "CLOUDSCOPE_SECRET_KEY=" key; next }
    /^CLOUDSCOPE_APP_DB_PASSWORD=/   { print "CLOUDSCOPE_APP_DB_PASSWORD=" app; next }
    { print }
  ' .env.example > .env.tmp
  mv .env.tmp .env
fi

PORT=$(grep -E '^WEB_PORT=' .env | cut -d= -f2- || true)
PORT=${PORT:-8080}
BASE="http://127.0.0.1:${PORT}"
if [ "$PORT" != 8080 ] && ! grep -qE '^CLOUDSCOPE_ALLOWED_ORIGINS=' .env; then
  say "WEB_PORT is ${PORT}: add CLOUDSCOPE_ALLOWED_ORIGINS=${BASE} to .env, or sign-in is refused"
fi

say "Building and starting the stack (first build takes a few minutes)"
docker compose up -d --build

say "Waiting for readiness at ${BASE}/api/readyz"
for _ in $(seq 1 90); do
  if curl -fsS "${BASE}/api/readyz" >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
done
[ "${ready:-0}" = 1 ] || { docker compose ps; die "the stack did not become ready; see 'docker compose logs'."; }
curl -fsS "${BASE}/api/readyz"; echo
curl -fsS "${BASE}/api/capabilities"; echo

say "Seeding synthetic demo workspaces (passwords are printed once, on first seed only)"
docker compose run --rm -T api python -m app.cli seed-demo

cat <<EOF

CloudScope is running at ${BASE} (read-only, synthetic data, AWS mode off)

  1. Sign in with a demo account printed above (on a re-run, they already exist).
  2. Accounts: register a synthetic account from scenario s1 (PassRole escalation), run the
     preflight, type the account ID and start the analysis.
  3. Findings: open "dev-alice can escalate to ops-automation" to see observed evidence apart
     from inference. Attack Paths: the step list, then "Show graph view".
  4. Register s6 (remediated), analyse it, and compare it with s1 under Reports: the
     escalation and its path are resolved. Download report.md, report.json or the
     finding-exchange v1 document.

Case study: docs/case-study.md. Operator guide: docs/operator-guide.md.

Stop:            docker compose down
Reset all data:  docker compose down -v   (deletes the database volume)
EOF
