# Functional integration lab

End-to-end verification of the WAF behind a real Traefik instance:

```
runner ──> traefik (set-caller → forwardAuth → drop-caller) ──> waf
                                   ├──allow/skip──> backend (receipts)
                                   └──block──────> 403, no receipt
runner ──direct (auth network)───> waf   (caller-credential 401 probes)
```

Every case is verified through **two independent channels**:

1. the HTTP response the client receives (200 from the backend or 403 with
   the WAF's request-UUID body), and
2. the backend receipt log (`/audit/requests.jsonl`): allowed requests leave
   a receipt keyed by `X-Harness-ID`; blocked requests must leave none.

On top of that, every allowed receipt is scanned for caller-credential
leakage: the synthetic ForwardAuth token must never appear in backend
receipts (the `drop-caller-token` middleware removes it after ForwardAuth).

## Isolation

- All networks are `internal: true`; **no ports are published**.
- Containers run read-only, non-root, `cap_drop: ALL`, `no-new-privileges`,
  with CPU/memory/pid limits.
- The runner reaches Traefik (edge network) and the WAF endpoint directly
  (auth network, for the credential 401 probes only); the WAF stays on the
  private `auth` network with no route to the backend; the backend only
  reaches Traefik. No container has Docker access — outage/recovery is
  orchestrated by `run.sh` around two dedicated runner phases.
- All credentials in the lab are synthetic values (`lab-synthetic-*`).
- The GeoLite2 Country database is bind-mounted read-only from the host
  (`GEOIP_DB`, default `../../GeoLite2-Country.mmdb`).

## Topology

| Entry point | Port | Traefik forwarded-header mode | Purpose |
|---|---|---|---|
| strict | 8080 | `trustForwardHeader: false` (default entry-point trust) | Production-like: client-supplied `X-Forwarded-*` is replaced. Used to prove XFF spoofing is ignored. |
| sanitized | 8081 | entry-point `forwardedHeaders.insecure: true` + middleware `trustForwardHeader: true` | Lab-only: the runner injects `X-Forwarded-For` so `ip.src` (and therefore GeoIP rules) are deterministic. The runner is the only client on the internal network; never enable `insecure` on an internet-facing entry point. |

Every router runs the caller-token chain from the main README:
`set-caller-token` (overwrite) → `forwardAuth` → `drop-caller-token`
(remove before the origin).

## Running

```sh
# Requires Docker and a readable GeoLite2-Country.mmdb (repo root by default).
./run.sh

# Optional overrides:
GEOIP_DB=/path/to/GeoLite2-Country.mmdb ./run.sh
KEEP_LAB=1 ./run.sh          # keep containers for inspection
COMPOSE_PROJECT_NAME=mylab ./run.sh
```

Exit codes: `0` all cases pass, `1` case failures, `2` lab infrastructure
failure. Artifacts land in `results/`:

- `runner.log` / `summary.md` — per-case PASS/FAIL with notes
- `backend-receipts.jsonl` — copied from the backend volume
- `containers.log`, `images.json`, `compose.resolved.yml`, `revision.txt`

`results/` is git- and Docker-ignore material: never commit it.

## What the 33 cases + probes cover

- skip rules (health path, named IP list with CIDR + exact members)
- GeoIP country rules against the real database (known country allowed,
  unknown-country XX fallback blocked)
- XFF spoofing ignored on the strict entry point
- named string lists, wildcard, regex (`matches`), `contains`, method,
  priority ordering (lower value wins) including a case where **both** a
  skip and a block rule match the same request, repeated header values
  with `any` where **only the second value matches**, query-arg arrays with
  interleaved duplicate keys, path extension, strict wildcard case
  sensitivity
- cookies as Cloudflare `Map<Array<String>>`: repeated Cookie header lines
  merge, percent-encoded cookie names merge with their decoded spelling
- **caller-credential probes** (direct to the WAF): missing, incorrect and
  duplicate `X-Waf-Caller-Token` each return 401; the correct one returns
  200; no probe reaches the backend
- **outage/recovery**: `run.sh` stops the WAF, verifies Traefik fails the
  request server-side with no backend receipt, restarts the WAF and
  verifies requests succeed and leave receipts again

## Notes

- Traefik v3 requires entry-point-level forwarding trust before the
  forwardAuth middleware can preserve client `X-Forwarded-*` headers; the
  sanitized entry point enables it explicitly for the lab.
- Dot-segment traversal is normalized by Traefik itself before the WAF ever
  sees it; the `contains ".."` case therefore uses a non-dot-segment path.
  Full normalization semantics are covered by the Go unit tests.
- The runner sends header lines as separate wire lines (list-of-tuples),
  which is what makes the repeated-header cases meaningful.