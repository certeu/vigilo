#!/usr/bin/env bash
# Launcher used by playwright.runchat.config.ts: the API on a throwaway SQLite DB with
# the in-memory "fake" execution engine (runs stay running; directions are recorded and
# logged as operator.received) and the fake chat model. Never calls a real model.
#   serve.sh api <port>
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
PY="${VIGILO_E2E_PYTHON:-$ROOT/.venv/bin/python}"
cd "$ROOT"

PID=""; TMP=""
cleanup() {
  [ -n "$PID" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null
  [ -n "$TMP" ] && rm -rf "$TMP"
}
trap 'cleanup; exit 0' TERM INT
trap cleanup EXIT

case "${1:-}" in
  api)
    TMP="$(mktemp -d "${TMPDIR:-/tmp}/vigilo-runchat-e2e.XXXXXX")"
    mkdir -p "$TMP/jobs" "$TMP/uploads"
    export VIGILO_JWT_SECRET="$("$PY" -c 'import secrets;print(secrets.token_urlsafe(48))')"
    export VIGILO_FERNET_KEY="$("$PY" -c 'import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"
    export VIGILO_DATABASE_URL="sqlite+aiosqlite:///$TMP/app.db"
    export VIGILO_FIRST_ADMIN_EMAIL="${E2E_ADMIN_EMAIL:-admin@example.com}"
    export VIGILO_FIRST_ADMIN_PASSWORD="${E2E_ADMIN_PASSWORD:-E2e-Passw0rd-xyz}"
    export VIGILO_EXECUTION_ENGINE=fake VIGILO_CHAT_BACKEND=fake
    export VIGILO_DEV_MODE=true VIGILO_IGNORE_DOTENV=true
    export VIGILO_JOBS_DATA_DIR="$TMP/jobs" VIGILO_UPLOADS_DIR="$TMP/uploads"
    "$PY" -m uvicorn src.webapi.app:create_app --factory --host 127.0.0.1 --port "$2" &
    PID=$!
    ;;
  *) echo "usage: serve.sh api <port>" >&2; exit 2 ;;
esac
wait "$PID"
