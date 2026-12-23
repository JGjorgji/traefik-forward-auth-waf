#!/bin/sh
# Run from any directory. Exit 0=all contracts pass, 1=findings, 2=lab failure.
set -eu
LAB=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$LAB/../.." && pwd)
export GEOIP_DB=${GEOIP_DB:-"$ROOT/GeoLite2-Country.mmdb"}
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-waf-security-lab}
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
    if [ "${KEEP_LAB:-0}" != 1 ]; then
        compose down --volumes --remove-orphans > "$LAB/results/cleanup.log" 2>&1 || true
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Refuse to interrupt an existing project (use a different project name).
existing=$(compose ps -aq)
if [ -n "$existing" ]; then
    trap - EXIT INT TERM
    echo "Lab project already exists. Choose a different COMPOSE_PROJECT_NAME or remove the old lab." >&2
    exit 2
fi
# Remove only the previous generated phase reports, to avoid stale success.
rm -f "$LAB/results/main.json" "$LAB/results/isolation.json" "$LAB/results/outage.json" "$LAB/results/recovery.json" "$LAB/results/unit.json" "$LAB/results/fuzz.log" "$LAB/results/summary.md" "$LAB/results/backend-receipts.jsonl"
compose config > "$LAB/results/compose.resolved.yml" || exit 2
git -C "$ROOT" rev-parse HEAD > "$LAB/results/revision.txt"
compose build waf unit || exit 2
compose pull traefik backend attacker || exit 2
compose up -d waf backend traefik || exit 2
compose images --format json > "$LAB/results/images.json" || exit 2
# Save actual private addresses without giving the attacker Docker access.
waf_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(compose ps -q waf)")
backend_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(compose ps -q backend)")
printf '{"waf":"%s","backend":"%s"}\n' "$waf_ip" "$backend_ip" > "$LAB/results/private-addresses.json"
status=0
run_phase() {
    result=0
    compose run --rm --no-deps attacker python -B /lab/attack.py --phase "$1" || result=$?
    if [ "$result" -gt "$status" ]; then status=$result; fi
    # Infrastructure errors must not be masked by later security failures.
    if [ "$result" -gt 1 ]; then exit 2; fi
}
run_phase main
run_phase isolation
compose stop waf || exit 2
run_phase outage
compose start waf || exit 2
run_phase recovery
unit_result=0
compose run --rm --no-deps unit > "$LAB/results/unit.console.log" 2>&1 || unit_result=$?
if [ "$unit_result" -gt 1 ]; then exit 2; fi
if [ "$unit_result" -gt "$status" ]; then status=$unit_result; fi
# Run bounded parser fuzzing even if security contracts found issues.
fuzz_result=0
compose run --rm --no-deps unit sh -c 'go test -tags=securitylab -mod=vendor -run="^$" -fuzz=FuzzSecurityParserNoPanic -fuzztime=10s -parallel=2 -timeout=45s ./cmd/traefik-forward-auth-waf > /results/fuzz.log 2>&1; result=$?; cat /results/fuzz.log; exit $result' || fuzz_result=$?
if [ "$fuzz_result" -gt 1 ]; then exit 2; fi
if [ "$fuzz_result" -gt "$status" ]; then status=$fuzz_result; fi
# Copy the origin-owned ledger out through a one-off attacker (read-only mount).
compose run --rm --no-deps attacker python -B -c 'from pathlib import Path; Path("/results/backend-receipts.jsonl").write_bytes(Path("/audit/requests.jsonl").read_bytes())' || exit 2
compose run --rm --no-deps attacker python -B /lab/summarize.py || exit 2
echo "Security lab exit: $status. Evidence: $LAB/results/"
exit "$status"
