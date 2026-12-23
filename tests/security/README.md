# Container security harness

This lab attacks the current application and retains evidence of policy bypasses. Security regressions fail the run; the original findings are retained in FINDINGS.md, with the implemented behavior and policy migrations described separately. The added Go contracts use the `securitylab` build tag in `cmd/traefik-forward-auth-waf`. The regular application test suite can pass while this suite fails.

```text
attacker ── edge network ── Traefik ── auth network ── WAF
                               │
                          origin network
                               │
                       instrumented backend
                               │
                      backend-owned receipts
                    (read-only to the attacker)
```

Four services form the HTTP lab. A temporary, networkless Go test container additionally exercises the real handler and parser under the race detector and runs bounded parser fuzzing. There are no published ports, Docker socket mounts, host networking, or privileged containers. The three HTTP networks are internal. Pulling/building images needs network access; runtime attacks stay inside the lab.

## Run

Requirements: Docker with Compose v2 or newer, and a readable GeoLite2 Country database. A host Go or Python installation is unnecessary. To run only the direct contracts with a host Go installation, use `GEOIP_DB="$PWD/GeoLite2-Country.mmdb" go test -tags=securitylab -run=TestSecurity -race ./cmd/traefik-forward-auth-waf` from the repository root.

From the repository root:

```sh
./tests/security/run.sh
```

The default database is `GeoLite2-Country.mmdb` in the repository root. To use another copy:

```sh
GEOIP_DB=/absolute/path/GeoLite2-Country.mmdb ./tests/security/run.sh
```

The database is bind-mounted read-only into the WAF and unit-test containers. It is excluded from Git and from Docker build contexts. The harness build copies source and vendored dependencies explicitly; it does not bake the database into any image.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | All tested contracts passed; this is limited to the test scope below. |
| 1 | A security/policy contract or fuzz test failed. Inspect the evidence. |
| 2 | Lab setup, connectivity, oracle, or report generation failed. |

Containers, networks, and the receipt volume are removed on exit. Pulled/built images and local reports remain. Run only one harness at a time because the report directory is shared. The runner refuses to touch a project with existing containers. `COMPOSE_PROJECT_NAME` can select a different project when the default name conflicts with another lab.

To keep the containers for investigation:

```sh
KEEP_LAB=1 ./tests/security/run.sh
# After investigating:
docker compose -f tests/security/compose.yml down --volumes --remove-orphans
```

Use the same `COMPOSE_PROJECT_NAME` for cleanup if you changed it. Cleanup only removes this Compose project's resources. The attacker does not accept a target URL or hostname argument.

## Evidence

Generated files are in `tests/security/results/` and ignored by Git:

| File | Contents |
| --- | --- |
| `summary.md` | Counts and the names of failing HTTP/Go contracts. |
| `main.json` | Every normal and malicious request, status, and matching backend receipts. |
| `isolation.json` | Attempts to connect to actual private WAF/backend IPs. |
| `outage.json`, `recovery.json` | WAF unavailable and restarted behavior. |
| `unit.json` | Structured existing Go tests and added security contracts, with the race detector. |
| `fuzz.log` | Ten seconds of parser fuzzing, two workers, inputs capped at 4 KiB. |
| `backend-receipts.jsonl` | Origin-owned request ledger copied before lab cleanup. |
| `containers.log` | WAF decision logs and Traefik access logs. |
| `compose.resolved.yml`, `images.json`, `revision.txt` | Resolved configuration, image identifiers, and source revision (local edits can also be present). |

Each request gets a unique `X-Harness-ID`. The backend records method, raw target, a once-decoded normalized path, headers including duplicates, and body hash **before** it responds. The attacker only reads this ledger; it cannot write it. Successful allows require both HTTP 200 and a matching receipt. Denials require a reject status and no matching receipt. Ordinary connection failures fail the suite instead of counting as successful blocking. Deliberately malformed wire requests may be rejected by closing the connection, with no receipt.

Readiness validates an allowed request, a denied request, and the receipt mechanism before the attacks. The suite also checks that valid traffic still works after the corpus and after recovery. No real homelab credentials or services are used.

## Test configurations

A single WAF configuration uses synthetic Host names to select policies, while all requests go to the same instrumented backend. These are fixtures, not a recommended deployment policy. In particular, the catch-all Traefik router deliberately makes every Host spelling reach the same origin to expose weaknesses in hostname-conditional WAF rules.

| Traefik port (container-only) | Entry-point forwarding | ForwardAuth setting | Purpose |
| --- | --- | --- | --- |
| 8080 | Untrusted client headers sanitized | `trustForwardHeader: false` | Strict reconstruction of auth metadata. |
| 8081 | Untrusted client headers sanitized | `trustForwardHeader: true` | Entry-point sanitization with forwarding enabled. |
| 8082 | **Deliberately unsafe** `forwardedHeaders.insecure: true` | `trustForwardHeader: true` | Negative control: identity/URI spoofing must reach the backend. |

The unsafe control passing means the suite successfully demonstrated a bypass in that deliberately unsafe setup. It does not mean that setup is secure. Never copy port 8082's settings into production.

Pinned defaults are Traefik `v3.7.16`, Go `1.27.5-trixie`, and Python `3.13.9-alpine3.22`. `TRAEFIK_IMAGE`, `GO_IMAGE`, and `PYTHON_IMAGE` allow explicit replacements, including digest-pinned references. These are test-fixture versions, not a maintenance policy. The lab and production Dockerfile both default to Go 1.27.5; the lab additionally builds the security contract test image. Re-run with the Go and Traefik versions you actually deploy; standard-library and forwarding behavior can differ between releases.

Integration fixtures use `requireGeoIP: false` because their real clients are private Docker addresses. An explicit `geo.lab` rule rejects unknown countries. The direct handler contracts separately test strict GeoIP behavior with the same database and no synthetic GeoIP implementation. `8.8.8.8` is only a lookup/spoofed header value; the harness never connects to it.

## Coverage and interpretation

- Forwarded IP, host, URI and method spoofing; duplicate forwarded headers; alternate client-IP headers; IPv4 and IPv6 identity strings.
- Method restrictions and an exact synthetic auth secret, including a Connection header attempting to strip the required credential.
- Nested paths, query strings, percent encoding, dot segments, repeated slashes, hostname case/trailing-dot/port variants.
- Duplicate and comma-combined headers; wildcard matching on slash-containing user agents.
- Priority-based skip behavior and explicit default-deny rules.
- Raw HTTP duplicate Host, conflicting Content-Length, malformed header names, bounded chunked/length ambiguity, and a 70 KiB header.
- A reproducible 64-request header mutation corpus with at most eight concurrent requests.
- Actual cross-network connection attempts, WAF outage, recovery, handler errors, parser contracts, race detection, and bounded parser fuzzing.

`regression` checks protect the intended resource/substring policies. Separate `language-control` checks verify that URI equality retains the query, Host equality retains case, comma-combined header strings are not implicitly split, explicit `any()` can find a later header value, and strict wildcards preserve case. The protected exact-path policy now uses `.uri.path`, the hostname fixture uses `lower(http.host)` after the adapter removes the port and final DNS dot, and the conservative combined-header fixture uses `contains "yes"`. These policy changes are documented rather than disguised as changes to Cloudflare equality semantics.

The live user-agent fixture now uses `http.user_agent`; repeated-header policies use lowercase map keys with explicit `[*]` and `any()`. The Go contracts verify both the documented scalar field and the array semantics.

This suite does not certify the homelab. It does not inspect your deployed router/middleware coverage, upstream CDN/load-balancer chains, TLS/HTTP2/HTTP3/WebSocket behavior, application-specific URL decoding, response parsing differentials, SQL injection/XSS bodies, dependency CVEs, or sustained resource-exhaustion attacks. The synthetic backend decodes once; your real application may normalize requests differently. ForwardAuth currently evaluates metadata, not request bodies. Add real policy fixtures and matching backend semantics before treating a pass as evidence for a particular application.

See [confirmed findings](FINDINGS.md) for the baseline results and mitigation priorities.
