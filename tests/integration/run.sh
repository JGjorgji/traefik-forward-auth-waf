#!/bin/sh
# Functional integration lab: Traefik + WAF + backend + automated runner.
# Verifies allow/block decisions through HTTP responses AND backend
# receipts. Run from any directory. Exit 0=all cases pass, 2=lab failure.
set -eu
set -o pipefail
LAB=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$LAB/../.." && pwd)
export GEOIP_DB=${GEOIP_DB:-"$ROOT/GeoLite2-Country.mmdb"}
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-waf-integration-lab}
mkdir -p "$LAB/results"
if [ ! -r "$GEOIP_DB" ]; then
    echo "Missing readable GeoIP database: $GEOIP_DB" >&2
    exit 2
fi
compose() { docker compose -f "$LAB/compose.yml" "$@"; }
cleanup() {
    result=$?
    trap - EXIT INT TERM
    compose logs --no-color > "$LAB/results/containers.log" 2>&1 || true
    compose cp backend:/audit/requests.jsonl "$LAB/results/backend-receipts.jsonl" 2>/dev/null || true
    if [ "${KEEP_LAB:-0}" != 1 ]; then
        compose down --volumes --remove-orphans > "$LAB/results/cleanup.log" 2>&1 || true
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
existing=$(compose ps -aq)
if [ -n "$existing" ]; then
    trap - EXIT INT TERM
    echo "Lab project already exists. Choose a different COMPOSE_PROJECT_NAME or remove the old lab." >&2
    exit 2
fi
rm -f "$LAB/results/runner.log" "$LAB/results/summary.md" "$LAB/results/backend-receipts.jsonl"
compose config > "$LAB/results/compose.resolved.yml" || exit 2
git -C "$ROOT" rev-parse HEAD > "$LAB/results/revision.txt" 2>/dev/null || echo "unknown" > "$LAB/results/revision.txt"
compose build waf || exit 2
compose pull traefik backend runner || exit 2
compose up -d waf backend traefik || exit 2
compose images --format json > "$LAB/results/images.json" || exit 2

status=0
if compose run --rm --no-deps runner python -B /lab/runner.py | tee "$LAB/results/runner.log"; then
    :
else
    status=$?
fi

# Outage/recovery orchestration: the runner container has no Docker CLI,
# so the shell stops and restarts the WAF around two dedicated probe
# phases. During the outage every request must fail server-side at
# Traefik (forwardAuth target unavailable) and leave no backend receipt;
# after the restart requests must succeed and leave receipts again.
compose stop waf || exit 2
if compose run --rm --no-deps runner python -B /lab/runner.py --outage | tee -a "$LAB/results/runner.log"; then
    :
else
    status=1
fi
compose start waf || exit 2
if compose run --rm --no-deps runner python -B /lab/runner.py --recovery | tee -a "$LAB/results/runner.log"; then
    :
else
    status=1
fi

{
    echo "# Integration lab summary"
    echo
    echo "- revision: $(cat "$LAB/results/revision.txt")"
    echo "- geo database: $GEOIP_DB"
    echo "- runner exit status: $status"
    echo
    echo '```'
    cat "$LAB/results/runner.log"
    echo '```'
} > "$LAB/results/summary.md"

if [ "$status" -eq 0 ]; then
    echo "integration lab: PASS"
else
    echo "integration lab: FAIL (see $LAB/results/summary.md)" >&2
fi
exit "$status"