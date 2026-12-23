# traefik-forward-auth-waf

A self-hosted HTTP policy service for [Traefik ForwardAuth](https://doc.traefik.io/traefik/middlewares/http/forwardauth/) that evaluates requests with a **Cloudflare-Rules-compatible expression language**: typed fields, operators, functions, regex, wildcards, named lists and explicit IP/integer ranges.

It is a single static Go binary with no runtime dependencies. It does **not** replace Cloudflare's managed rulesets, bot management or challenges — see the [compatibility matrix](#compatibility-matrix) for exactly what is and is not emulated.

## Contents

- [Quick start](#quick-start)
- [Traefik integration](#traefik-integration)
- [Configuration reference](#configuration-reference)
- [Rule language](#rule-language)
- [URL normalization](#url-normalization)
- [Priority and action semantics](#priority-and-action-semantics)
- [GeoIP and ASN setup](#geoip-and-asn-setup)
- [Security model](#security-model)
- [Compatibility matrix](#compatibility-matrix)
- [Limitations](#limitations)
- [Migration guide](#migration-guide)
- [Building locally](#building-locally)
- [Testing](#testing)
- [Benchmarks](#benchmarks)
- [Troubleshooting](#troubleshooting)

## Quick start

```sh
# 1. Build (or pull an image you trust).
docker build -t traefik-forward-auth-waf .

# 2. Download a GeoLite2 Country database from MaxMind (free registration
#    required): https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
#    *.mmdb files are git-ignored; mount it read-only.

# 3. Run with the shipped example configuration.
docker run --rm \
  -v "$PWD/example-config.yml:/config.yml:ro" \
  -v "$PWD/GeoLite2-Country.mmdb:/GeoLite2-Country.mmdb:ro" \
  -p 127.0.0.1:1111:1111 \
  traefik-forward-auth-waf
```

Podman works identically (`docker` → `podman`, `:z` may be needed for SELinux):

```sh
podman run --rm \
  -v "$PWD/example-config.yml:/config.yml:ro:z" \
  -v "$PWD/GeoLite2-Country.mmdb:/GeoLite2-Country.mmdb:ro:z" \
  traefik-forward-auth-waf
```

The container runs as root by default; for hardened deployments run with
`--user 65532:65532` (the `scratch` image has no other account) or build your
own stage. The binary accepts exactly one argument: the path to the YAML
configuration. Everything is validated at startup — the server never opens a
socket with an invalid configuration.

## Traefik integration

The WAF is a ForwardAuth endpoint: Traefik calls it before forwarding, and a
non-2xx answer stops the request. **Never publish the WAF port** — the
endpoint trusts forwarded metadata (see [Security model](#security-model)).

```yaml
# traefik.yml (static)
entryPoints:
  web:
    address: ':80'
  websecure:
    address: ':443'
providers:
  file:
    filename: /etc/traefik/dynamic.yml
```

```yaml
# dynamic.yml
http:
  routers:
    app:
      rule: Host(`example.com`)
      entryPoints: [websecure]
      middlewares: [set-caller-token, waf, drop-caller-token]
      service: app
  middlewares:
    # 1. OVERWRITE any client-supplied caller credential with the trusted
    #    value (a non-empty customRequestHeaders value replaces the header,
    #    so client traffic can never present its own token).
    set-caller-token:
      headers:
        customRequestHeaders:
          X-Waf-Caller-Token: "<same-secret-as-server.callerToken>"
    # 2. Run ForwardAuth with the trusted credential present.
    waf:
      forwardAuth:
        address: http://waf:1111/
        # Keep this false unless you understand the trust boundary below.
        trustForwardHeader: false
    # 3. REMOVE the credential again before proxying to the origin (an
    #    empty customRequestHeaders value deletes the header), so the
    #    shared secret never reaches the backend.
    drop-caller-token:
      headers:
        customRequestHeaders:
          X-Waf-Caller-Token: ""
  services:
    app:
      loadBalancer:
        servers:
          - url: http://app:8000
```

Middleware order matters: set → forwardAuth → drop. A working instance of
this chain (plus outage/recovery and credential-leak regression cases) ships
in [tests/integration](tests/integration/) and is exercised end to end
against Traefik on every integration run.

```yaml
# compose.yml (excerpt)
services:
  waf:
    image: traefik-forward-auth-waf
    volumes:
      - ./config.yml:/config.yml:ro
      - ./GeoLite2-Country.mmdb:/GeoLite2-Country.mmdb:ro
    # No ports: the WAF is only reachable on the internal Docker network.
    networks: [auth]
  traefik:
    networks: [edge, auth]
```

### Trust boundary (read this)

Traefik's `forwardAuth` middleware sends `X-Forwarded-For/Method/Proto/Host/Uri`
to the auth endpoint. The WAF **cannot** cryptographically verify that those
headers were produced by your Traefik:

- If Traefik runs with `trustForwardHeader: false` (default) and its entry
  points do not trust client forwarding headers, Traefik replaces all
  `X-Forwarded-*` headers with its own values — client spoofing is defeated.
- If any layer in front of Traefik (or Traefik itself) is configured to trust
  client `X-Forwarded-For` (`insecure`/`trustedIPs`), clients can influence
  `ip.src`. Configure `server.trustedProxies` so the WAF walks the chain from
  the right and reports the rightmost untrusted address.
- The WAF endpoint must stay on a private network. Set
  `server.callerToken` + `server.callerTokenHeader` so only a request
  carrying the shared secret (constant-time compared, exactly one value) is
  evaluated; missing, duplicate or incorrect credentials get 401. Inject the
  header in Traefik with the **set → forwardAuth → drop** middleware chain
  above: the trusted value overwrites anything the client sent, and the
  header is removed again before the origin sees the request. Source the
  secret from an environment variable, never from client traffic. The
  integration lab verifies that allowed requests leave no caller header in
  backend receipts.

## Configuration reference

One YAML document, strict decoding: **unknown keys are rejected**. Every rule
expression is parsed, type-checked and compiled before the server starts.
Rule errors include the rule name and reason. Token positions are zero-based
byte offsets in the expression.

```yaml
lists:            # optional named lists, referenced as `field in $name`
  <name>:         # lowercase letters, digits, underscores; ≤100 lists
    type: string  # string | ip | integer
    values: [...] # ≥1, ≤10000 entries

rules:            # evaluated in ascending priority order
  - name: <string>      # unique when set; used in errors and logs
    priority: <int ≥ 0> # lower runs first; ties keep YAML order
    action: block|skip  # the only two actions
    rule: '<expression>'

server:
  port: 1111              # required, 1–65535
  host: 0.0.0.0           # optional, bind address
  dbPath: /GeoLite2-Country.mmdb   # required
  asnDbPath: ""           # optional MaxMind GeoLite2-ASN database
  requireGeoIP: false     # deny when country/continent lookup fails or is unknown
  logLevel: info          # debug | info | warn | error
  normalizationMode: rfc3986  # raw | rfc3986 | cloudflare (default rfc3986)
  defaultAction: allow    # allow | block, applied when no rule matches
  callerToken: ""         # optional ForwardAuth caller secret (≥16 chars)
  callerTokenHeader: ""   # required when callerToken is set
  trustedProxies: []      # CIDRs skipped while resolving ip.src
```

A complete, load-tested configuration ships as
[`example-config.yml`](example-config.yml); `TestExampleConfig` executes every
expression in it against benign and hostile contexts on every test run, so the
example cannot drift from the engine.

## Rule language

Expressions are boolean expressions over typed fields, with Cloudflare's
documented operator set, function set, precedence and missing-value semantics.
Regexes, wildcards, sets and lists are compiled once at startup (Go RE2 for
regex; linear wildcard matcher) — evaluation never compiles anything.

### Literals

| Literal | Example | Notes |
| --- | --- | --- |
| String | `"admin"`, `"ok"` | `\"` and `\\` escapes; other `\X` rejected in normal mode |
| Raw string | `r"..."`, `r#"..."#` | verbatim; up to 255 `#` delimiters |
| Integer | `42`, `-7` | int64; out-of-range values rejected at startup |
| IP | `ip.src eq 192.0.2.1`, `ip.src eq 2001:db8::1` | Use unquoted addresses |
| CIDR | `ip.src in {192.0.2.0/24}` | Networks belong in IP sets or named IP lists |
| IP range | `198.51.100.3..198.51.100.7` | start must not exceed end |
| Integer range | `1..5`, `-10..-1` | only inside `in {...}` sets |
| Boolean | `true`, `false` | a bare `true` is a valid catch-all rule |
| Inline set | `{"US" "MK"}`, `{1..5 9}` | One element type per set, up to 1024 elements |
| Named list | `$office_networks` | only on the right of `in` |

[Cloudflare inline lists](https://developers.cloudflare.com/ruleset-engine/rules-language/values/#inline-lists)
use unquoted addresses, networks and IP ranges. This WAF also accepts
`ip.src eq "192.0.2.1"` and `ip.src in {"192.0.2.0/24"}` for compatibility
with local policies. Quoting a network cannot turn it into a single IP.

### Operators

| Operator | Aliases | Semantics |
| --- | --- | --- |
| `eq` | `==` | Case-sensitive string equality; typed equality for IP/integer/boolean |
| `ne` | `!=` | Inequality (Cloudflare nil table applies) |
| `lt` `le` `gt` `ge` | `<` `<=` `>` `>=` | Ordering for integers and strings |
| `contains` | — | Case-sensitive substring; literal RHS only |
| `wildcard` | — | Case-insensitive glob; `*` crosses `/`; whole-value match; ≤8 stars; no `**`; escape literal stars with `\*`; ASCII case folding only |
| `strict wildcard` | — | Same, case-sensitive |
| `matches` | `~` | RE2 regex, unanchored; literal RHS only; ≤64 regexes per rule |
| `in` | — | Membership in inline set or named list; IP/CIDR/range semantics for IP fields |

`contains`, `wildcard`, `matches` and `in` require a **literal** right-hand
side. Only `eq/ne/lt/le/gt/ge` accept dynamic (field) operands, and
field-to-field comparisons are allowed.

### Logical operators and precedence

`not` binds tightest, then `and`, then `xor`, then `or` — Cloudflare's
documented precedence. Aliases: `!` `&&` `^^` `||`. Parentheses override.
Evaluation short-circuits.

### Missing values (nil semantics)

Fields that a request does not carry (missing `Referer`, unknown country
without GeoIP, ASN without a record in the ASN database, …) evaluate as
**missing**. Comparisons follow Cloudflare's documented nil table:

| LHS \ RHS | present | missing |
| --- | --- | --- |
| present | normal comparison | `eq` false, `ne` true, others false |
| missing | `eq` false, `ne` true, others false | `eq`/`le`/`ge` true, `ne`/`lt`/`gt` false |

Logical operators use three-valued (Kleene) logic with the missing state
computed explicitly: `and` is false when either side is present-false and
missing otherwise; `or` is true when either side is present-true and
missing otherwise; `xor` with any missing operand stays missing; `not` of
missing stays missing. A missing result evaluates as a non-match — the same
decision in both operand orders. Short-circuiting applies only when the left
operand alone decides (`false and …`, `true or …`); a missing left operand
never short-circuits, and a genuine right-operand error still fails closed.
`len(missing)` is missing; `any` over a missing array is false, `all` is
true; `concat` skips missing arguments (all missing → missing); a missing
`has_key` key argument stays missing; `coalesce` falls through missing
arguments. With no Referer, `starts_with(http.referer, "news")` and
`ends_with(http.referer, ".html")` each return a missing boolean. The WAF
continues to the next rule or the configured default. Top-level rules must
produce scalar booleans. Runtime evaluation errors **fail closed** (403).

### Fields

Request line and authority:

| Field | Type | Source |
| --- | --- | --- |
| `http.request.method` | string | `X-Forwarded-Method`, **evaluated uppercase** (Cloudflare contract; the origin request is never modified) |
| `http.request.uri` | string | normalized URI (path+query) |
| `http.request.uri.path` | string | normalized path |
| `http.request.uri.path.extension` | string | lowercased final-segment extension |
| `http.request.uri.query` | string | raw query string |
| [`raw.http.request.uri`](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/raw.http.request.uri/) | string | `X-Forwarded-Uri` as supplied by Traefik before local normalization |
| `raw.http.request.uri.path` | string | path from that forwarded URI before local normalization |
| `raw.http.request.uri.query` | string | query from that forwarded URI without the leading `?` |
| `http.request.full_uri` | string | Scheme, original `X-Forwarded-Host` (including any port and trailing dot), and normalized URI |
| `http.host` | string | Case-preserving hostname without the port or final DNS dot. IPv6 literals omit brackets. |
| `http.referer` | string (optional) | `Referer` header |
| `http.user_agent` | string (optional) | first `User-Agent` value |
| [`http.cookie`](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/http.cookie/) | string (optional) | The adapter joins all forwarded `Cookie` header values with `"; "` |
| `http.request.scheme` | string | `X-Forwarded-Proto` |
| `ssl` | boolean | true when scheme is https |
| `proto` | string | **local extension**: same as scheme |
| `authheader` | string (optional) | **local extension**: `X-Custom-Auth` |

Access maps with `field["name"]`. Only [header map](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/http.request.headers/)
keys are lowercased. [Query keys](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/http.request.uri.args/)
retain their raw spelling, case and encoding.

| Field | Values | Notes |
| --- | --- | --- |
| `http.request.headers` | array of strings | `["x-role"]` → all values; `["x-role"][0]` → first |
| `http.request.uri.args` | array of strings | raw values; every occurrence of a duplicated key in wire order |
| `http.request.cookies` | array of strings | Cloudflare `Map<Array<String>>`: all values per **URL-decoded** name; encoded and plain spellings of the same name merge in request order; values are never decoded |

For a request from `192.0.2.1` with forwarded URI
`/a%7Eb?Role=admin&role=user`, header `X-Role: reader` and two Cookie
headers containing `session=abc` and `theme=dark`, each rule below matches
in the default `rfc3986` mode.

```text
ip.src eq 192.0.2.1
ip.src in {192.0.2.0/24}
raw.http.request.uri eq "/a%7Eb?Role=admin&role=user"
raw.http.request.uri.path eq "/a%7Eb"
raw.http.request.uri.query eq "Role=admin&role=user"
http.request.uri.path eq "/a~b"
http.request.uri.args["Role"][0] eq "admin"
http.request.uri.args["role"][0] eq "user"
http.request.headers["x-role"][0] eq "reader"
http.cookie eq "session=abc; theme=dark"
```

Cookie syntax note: cookie values are arrays, so scalar comparisons like
`http.request.cookies["session"] eq "abc"` are startup errors. Use
`http.request.cookies["session"][0] eq "abc"` (first value) or
`any(http.request.cookies["session"][*] eq "abc")` (any value).

Name/value arrays: `http.request.headers.names/.values` and
`http.request.uri.args.names/.values`.

- Args `.names`/`.values` hold **every occurrence** in wire order,
  duplicates included: `?a=one&b=two&a=three` yields names
  `["a","b","a"]` and values `["one","two","three"]`, with `a` mapped to
  `["one","three"]`. Encoding stays raw.
- Headers emit **one name per value**, index-aligned with `.values`
  (`x-role: reader` + `x-role: admin` contributes two `X-Role` entries);
  values containing commas are never split.

Go limitation (documented deviation): `net/http` does not expose the
original header-name order or wire casing. Names keep Go's canonical
casing (`X-Role`) in deterministic sorted-name order, not the order the
client sent them. Values within one header keep their wire order.

`len()` works on arrays and strings only.

Client identity:

| Field | Type | Notes |
| --- | --- | --- |
| `ip.src` | IP | resolved client IP (see trust boundary) |
| `ip.src.country` / `ip.geoip.country` | string (optional) | ISO 3166-1 alpha-2; aliases of each other |
| `ip.src.continent` / `ip.geoip.continent` | string (optional) | aliases of each other |
| `ip.src.asnum` / `ip.geoip.asnum` | integer (optional) | **requires `asnDbPath`**; never fabricated |

Bare map fields are only valid as the first argument of `has_key`; comparing
a bare map is a startup error.

### Functions

| Function | Arity | Notes |
| --- | --- | --- |
| `lower(x)` / `upper(x)` | 1 | ASCII only; works element-wise on expanded arrays |
| `starts_with(x, prefix)` / `ends_with(x, suffix)` | 2 | prefix/suffix must be scalar strings |
| `any(expr)` / `all(expr)` | 1 | consume an expanded boolean array (`[*]` comparison) |
| `len(x)` | 1 | strings and arrays only (Cloudflare contract); missing → missing |
| `url_decode(x[, opts])` | 1–2 | `+`→space; opts `r` (repeat, ≤10 rounds), `u` (`%uXXXX`); element-wise on expanded arrays; source must not be a literal |
| `has_key(map, key)` | 2 | map field + scalar key; a missing key argument stays missing |
| `coalesce(a, b, ...)` | ≥2 | first non-missing scalar; all missing → missing |
| `concat(a, b, ...)` | ≥1 | strings and/or string arrays; missing arguments are skipped; all missing → missing |
| `trim(x[, set])` / `trim_start` / `trim_end` | 1–2 | default cutset is whitespace; custom sets reject duplicate bytes; source must not be a literal |
| `substring(x, start[, end])` | 2–3 | negative indexes count from the end; clamped to bounds |

### Resource limits (enforced at startup)

| Limit | Value |
| --- | --- |
| Expression length | 4096 bytes |
| Expression/nesting depth | 64 |
| Regexes per rule | 64 |
| Wildcard stars per pattern | 8 |
| Inline set elements | 1024 |
| Named lists / entries each | 100 / 10000 |
| Forwarded URI/header values | 64 KiB |
| `url_decode` repeat rounds | 10 |
| HTTP header bytes | 64 KiB |

Server timeouts are bounded: read-header 5 s, read/write 15 s, idle 30 s.

## URL normalization

`server.normalizationMode` controls how `X-Forwarded-Uri` is normalized
**for rule evaluation only** — the backend request is never rewritten.

| Mode | Behavior |
| --- | --- |
| `raw` (alias `disabled`) | received path bytes untouched |
| `rfc3986` (default) | percent-decode unreserved characters, uppercase preserved escapes, percent-encode other literal bytes, remove dot segments (linear `removeDotSegments`) |
| `cloudflare` | backslash→slash and merge duplicate slashes on the path, then RFC 3986 |

Every mode preserves the query string. The three `raw.http.request.uri`
fields reflect what Traefik sent in `X-Forwarded-Uri`. Traefik or another
upstream proxy may already have changed the original client URI.

Use `http.request.uri.path` to match the locally normalized path. In the
default `rfc3986` mode, `http.request.uri.path contains ".."` matches
`/x%2e%2ey` because each `%2e` decodes to `.`. Use
`raw.http.request.uri.path` to inspect the forwarded spelling before that
step. `TestREADMEFieldExamples` and `TestExampleConfigAdapter` exercise
these fields through the request adapter.

## Priority and action semantics

- Rules run in **ascending `priority`**; equal priorities keep YAML order
  (stable sort), so behavior is deterministic across reloads.
- First matching rule wins: `block` → 403 with a UUID request id body;
  `skip` → 200 and **all remaining rules are bypassed**.
- No match → `server.defaultAction` (`allow` default, `block` opt-in).
- Evaluation errors and `requireGeoIP` failures fail closed (403).
- Every decision (and every non-matching rule at debug level) is logged with
  a UUID, method, proto, host, **path only**, client IP and rule name. The
  query string is never logged — it can carry credentials — and neither are
  header values, cookies or caller credentials. Rules still evaluate
  against the complete URI. There is no opt-in query logging.

## GeoIP and ASN setup

1. Register at MaxMind and download **GeoLite2-Country** (`.mmdb`) — required
   (`server.dbPath`). Optionally **GeoLite2-ASN** (`server.asnDbPath`).
2. Mount both read-only; keep `*.mmdb` out of git (already ignored) and out
   of image layers.
3. **Database roles are type-checked at startup**: a Country/City database
   must serve the country slot and an ASN/ISP database the ASN slot; a
   mismatched pair (for example a Country database in `asnDbPath`) is a
   clear startup error naming the file and its database type.
4. One Country record is read per request; country and continent share it.
   The ASN database read is skipped entirely when no compiled rule
   references an ASN field.
5. An IP **without an ASN record** leaves `ip.src.asnum` / `ip.geoip.asnum`
   **missing** — the lookup distinguishes an absent record from a
   successful read, so ASN 0 is never fabricated for unrecorded IPs.
6. Unknown IPs: without `requireGeoIP`, country/continent fall back to `XX`;
   with `requireGeoIP: true`, lookup errors and unknown country/continent
   records deny the request (fail-safe).
7. Follow [MaxMind's GeoLite EULA](https://www.maxmind.com/en/geolite/eula)
   for attribution and database updates. Restart the WAF after each update
   because it loads the database only at startup.

## Security model

- **Startup-only validation.** Strict YAML, full expression type-checking,
  regex/wildcard/set/list compilation, bounded literals. Invalid input never
  reaches the request path.
- **Fail closed.** Evaluation errors, malformed forwarded metadata (missing,
  duplicated or oversized headers), ambiguous credentials and GeoIP failures
  all deny.
- **Bounded everything.** Expression size, nesting depth, regex count,
  wildcard stars, set sizes, list sizes, URI lengths, header bytes, HTTP
  timeouts, url_decode rounds.
- **No secrets in logs.** Structured JSON logs carry decision metadata and
  UUIDs only.
- **Constant-time caller auth** (optional) for the ForwardAuth endpoint.
- **Graceful shutdown** on SIGINT/SIGTERM with a 10 s drain.
- The WAF never modifies the request sent to the backend; normalization is
  evaluation-only.

## Compatibility matrix

Cloudflare official docs are the source of truth for the language subset.
"Local" marks features that exist only in this project.

### Language features — emulated

| Feature | Status vs Cloudflare |
| --- | --- |
| Operators `eq/ne/lt/le/gt/ge/contains/wildcard/strict wildcard/matches/in` | Implemented as documented; `==`/`!=`/`<`/`<=`/`>`/`>=`/`~` aliases accepted. CIDR literals outside `in` sets are startup errors (with position and reason), never silent non-matches |
| Logical precedence `not > and > xor > or` + aliases | As documented |
| Missing-value (nil) semantics | Comparison table as documented; logical operators use explicit three-valued (Kleene) logic, and both operand orders decide identically |
| Functions `lower/upper/starts_with/ends_with/any/all/len/url_decode/has_key/coalesce/concat/trim/trim_start/trim_end/substring` | Implemented as documented (trim cutset rules, substring negative indexes, url_decode `r`/`u` options and element-wise arrays, `len` restricted to String/Array, `concat` skipping missing arguments) |
| Inline sets, integer/IP ranges, named lists | Unquoted addresses and CIDRs use standard syntax. Networks are valid only in IP sets and IP lists |
| Wildcard semantics | `*` crosses `/`, whole-value match, literal escaping, ≤8 stars, no `**`, case-insensitive — **ASCII case folding only** (documented difference) |
| Regex | **Go RE2, not Cloudflare's Rust `regex` engine.** Both are linear-time with no backtracking, but they are different implementations: Cloudflare documents Rust-regex-specific behaviors (for example Unicode class handling) that Go RE2 may not reproduce exactly. Unanchored, case-sensitive here |
| `raw.http.request.uri`, `.path`, `.query` | Cloudflare fields sourced here from Traefik before local normalization |
| `http.cookie` | Cloudflare scalar field. The adapter joins Cookie header values with `"; "` |
| `http.request.cookies` | URL-decoded, case-preserving names with an array of original values per name |
| `http.request.headers`, `http.request.uri.args` | Header keys are lowercase. Query keys preserve case and encoding |
| `http.request.uri.args.names/.values` | Every occurrence in wire order, raw encoding, as documented |
| `http.request.headers.names/.values` | One name per value, index-aligned; **canonical-cased, sorted name order** — Go's `net/http` exposes neither wire order nor wire casing (documented limitation) |
| `http.request.method` | Evaluated uppercase as documented; the forwarded request is never modified |
| Fields `http.host/user_agent/referer/request.*`, `ssl`, `ip.src`, `ip.geoip.*` | Names and types as documented; `ip.src.*` aliases supported; ASN fields missing (never 0) without an ASN record |
| Decision logs | Path-only (query strings never logged); Cloudflare's logging model is platform-side and has no direct equivalent here |

### Local extensions (not Cloudflare)

| Feature | Notes |
| --- | --- |
| `proto`, `authheader` fields | Retained from the pre-rewrite engine for existing policies. `authheader` keeps the local missing-value behavior (absent `X-Custom-Auth` evaluates missing, never empty string) |
| Quoted IP literals | Local policies may quote a single address on the right of a comparison or quote IP, CIDR and range members in IP sets. Use unquoted forms for portability |
| `server.normalizationMode` | Cloudflare normalizes on its infrastructure; here it is explicit and per-deployment |
| `server.defaultAction`, `callerToken`, `trustedProxies`, `requireGeoIP` | Deployment controls with no Cloudflare Rules-language equivalent |
| `skip` action | Skips remaining local rules only — not Cloudflare's full Skip options (phase skips, etc.) |
| Priority ordering | Lower value first, ties keep YAML order (Cloudflare uses phase-based execution) |

### Cloudflare features not implemented

- Phases (managed rules, rate limiting, bot score, overrides), all managed
  rulesets, learning mode.
- Actions other than block/skip: `manage`, `challenge`, `js_challenge`,
  `log`, interactive checks.
- `cf.*` fields (bot score, client AS, Verified Bot, JA3/JA4),
  `ip.geoip.region/city/lat/lon/postal_code`, `ip.src.asnum` without an ASN
  database, TLS fields, request/response body fields, `http.response.*`.
- Functions: `cf.*`, `date`, `hash`, `hmac`, `json`, `matches_any`-style
  helpers, `num`, `randomitem`, `uuid`, numeric/date math.
- Cloudflare's own infrastructure behaviors: anycast normalization,
  request body inspection, IP reputation lists.

## Limitations

- **ForwardAuth only.** Decisions are made per-request from forwarded
  metadata; no body inspection, no response rules.
- **ASCII case folding** in wildcards; non-ASCII bytes compare literally.
- **No ASN data without `asnDbPath`** — ASN rules observe missing values;
  an IP without an ASN record is missing, never ASN 0.
- **Header name order/casing** is not the wire order: Go's `net/http` does
  not expose it. `headers.names` uses canonical casing in deterministic
  sorted order; values within one header keep wire order.
- **Query strings never reach the logs** (credentials protection); there is
  no opt-in query logging. Rule evaluation still sees the full URI.
- `http.request.method` is evaluated **uppercase** (Cloudflare contract);
  rules comparing against a lowercase method literal need updating.
- GeoLite databases are loaded once at startup; updates require a restart.
- The WAF trusts Traefik's forwarded headers by necessity; protect the
  network path (see [trust boundary](#traefik-integration)).
- Single process, no clustering/consensus; scale by running replicas behind
  Traefik (rules are static per replica).
- Regex is Go RE2, not Cloudflare's Rust regex engine: no backreferences or
  lookaround (as in Cloudflare), but exotic Unicode-class patterns may
  differ.

## Migration guide

From the previous single-file engine (pre-rewrite):

1. **Configuration is now strict.** Unknown YAML keys, unknown fields,
   functions or actions fail startup instead of being ignored. Remove or fix
   them; the startup error names the exact position.
2. **Field names**: `http.request.referer` is now `http.referer` (Cloudflare
   name). `proto` and `authheader` still work. Cookie map access moved to
   `http.request.cookies["name"]`. Use `http.cookie` for the full scalar,
   joined with `"; "` when multiple Cookie headers arrive. Use
   `raw.http.request.uri.path` for the path before local normalization.
3. **Cookie values are arrays** (Cloudflare `Map<Array<String>>`):
   `http.request.cookies["session"] eq "abc"` is now a startup error.
   Migrate scalar comparisons to `http.request.cookies["session"][0] eq
   "abc"` (first value) or `any(http.request.cookies["session"][*] eq
   "abc")` (any value). Duplicate cookie names now merge their values in
   request order instead of keeping the last, and percent-encoded names
   (`s%65ssion=...`) merge with their decoded spelling.
4. **Array semantics**: bare map/array comparisons are rejected; use
   `field["key"][0]`, `field["key"][*]` with `any`/`all`, or `.names`/`.values`.
   Query `.names`/`.values` include duplicates in wire order. Lowercase
   header keys only. For `?Role=admin&role=user`, `["Role"][0]` selects
   `admin` and `["role"][0]` selects `user`.
5. **Right-hand operands.** Use literal patterns for `contains`, `wildcard`
   and `matches`. Use an inline set or named list for `in`.
6. **Use single addresses in scalar IP positions.** Replace
   `ip.src eq 192.0.2.0/24` with `ip.src in {192.0.2.0/24}` or a named IP
   list. A CIDR also fails startup inside `coalesce()` or on the left of
   `in`. For a single address, prefer `ip.src eq 192.0.2.1`. Quoted IPs
   and quoted IP set members are local compatibility syntax.
7. **`len()` accepts strings and arrays only** (Cloudflare contract);
   `len(ip.src)` / `len(integer)` are startup errors now.
8. **`http.request.method` evaluates uppercase.** A policy written as
   `http.request.method eq "get"` never matched anything and now still does
   not — use `"GET"`. The origin request is untouched.
9. **Missing variables**: previously some comparisons errored; now
   Cloudflare's nil table applies and logical operators use explicit
   three-valued logic — `missing or false` and `false or missing` decide
   identically. Rules that relied on error-fail-closed for missing fields
   should be reviewed.
10. **Priority**: unchanged (ascending), but equal priorities now deterministically
    keep YAML order.
11. **Default action**: unmatched requests are allowed by default (as before);
    set `server.defaultAction: block` or add a final `rule: 'true'` block rule
    for default-deny.
12. **GeoIP**: country lookups no longer fabricate values; unknown countries
    yield `XX`. ASN fields require `asnDbPath`, database roles are
    type-checked at startup, and IPs without an ASN record stay missing
    instead of reporting ASN 0.
13. **Decision logs carry the path only** — the query string (and any
    credential inside it) is never logged. Troubleshooting dashboards that
    parsed the old `uri` log field must switch to `path`.
14. **Caller token**: when `server.callerToken` is set, wire the
    **set → forwardAuth → drop** header chain (see
    [Traefik integration](#traefik-integration)) so the WAF receives exactly
    one trusted credential and the origin never sees it.
15. **Hostname matching** uses a local normalization rule in every URL mode.
    For `X-Forwarded-Host: Shop.Example.com.:8443`, `http.host` is
    `Shop.Example.com`. Use `lower(http.host) in $allowed_hosts` with
    lowercase hostnames. If a rule depends on an explicit port or trailing
    dot, compare `http.request.headers["x-forwarded-host"][0]` instead.
    Empty hostnames and multiple trailing dots are rejected.

Accepted migration note: the local `authheader` field keeps its current
missing-value behavior — an absent `X-Custom-Auth` evaluates as missing,
never as an empty string.

## Building locally

From the repository root, run `make build` to produce the native binary
at `./traefik-forward-auth-waf` with CGO disabled.

Run `make build:dockerfile` to build the Docker image with the same name
and tag format as the deployment in `docker-services`. The tag comes from
`git rev-parse --short HEAD`. Uncommitted changes are included in the build
without changing the tag. This command leaves `latest` untouched.

```sh
make build:dockerfile
docker image inspect "localhost/traefik-forward-auth-waf:$(git rev-parse --short HEAD)"
```

## Testing

Run `make check` for the full pre-push suite. It requires Go, Make, Docker
Compose v2, and readable copies of `GeoLite2-Country.mmdb` and
`GeoLite2-ASN-Test.mmdb` in the repository root. To use other locations,
set `GEOIP_DB` and `TEST_ASN_DB` to absolute paths. The full suite requires
both files so fixture tests cannot silently skip.

| Command | Checks |
| --- | --- |
| `make lint` | Go formatting and `go vet` with and without the security lab tag |
| `make test` | Unit and acceptance tests, then the security-tagged suite with race detection |
| `make integration` | Docker integration tests, including outage and recovery |
| `make security` | Isolated Docker security regression suite and bounded parser fuzzing |

Run `make hooks` once per clone to run `make check` before pushing.
This sets the local Git `core.hooksPath` to `.githooks`. If you already
use a hook manager, call `make check` from its pre-push hook instead.
The hook checks the current working tree. Use a clean checkout in CI
to verify the exact commit.

### Running individual checks

Run these commands from the repository root. Use absolute database paths
because Go runs tests in the package directory.

```sh
go test ./...
go test -race ./...
go vet ./... && go vet -tags securitylab ./...

# GeoIP fixtures and security contracts
export GEOIP_DB="$PWD/GeoLite2-Country.mmdb"
TEST_ASN_DB="$PWD/GeoLite2-ASN-Test.mmdb" go test ./...
go test -tags securitylab ./...

go test -run '^$' -bench . -benchmem ./cmd/traefik-forward-auth-waf
go test -fuzz FuzzCompileRule -fuzztime 30s ./cmd/traefik-forward-auth-waf
./tests/integration/run.sh                             # Docker integration lab
./tests/security/run.sh                                # adversarial security lab
```

The ASN fixture tests download the public
[GeoLite2-ASN-Test](https://github.com/maxmind/MaxMind-DB/blob/main/test-data/GeoLite2-ASN-Test.mmdb)
database on demand (never committed) and skip when it is unavailable; set
`TEST_ASN_DB` to a local copy for offline runs. They pin the known/absent
ASN distinction (`1.0.0.1` → AS15169; unrecorded IPs stay missing).

- **Acceptance suite** (`acceptance_test.go`, `acceptance_http_test.go`):
  operator/function/field/type matrices derived from Cloudflare docs,
  precedence, nil semantics, normalization modes (incl. linear-scaling
  timing), handler contracts (allow/block/skip/default, caller auth,
  fail-closed, concurrency), config strictness, ordering, and
  `TestExampleConfig` + `TestExampleConfigAdapter` which execute every
  shipped example expression directly and through the real request adapter.
- **Kleene logic suite** (`missing_values_test.go`): three-valued and/or/xor
  cross products in both operand orders, negation, nested functions,
  short-circuiting, missing arrays and HTTP-level decisions.
- **Logging suite** (`logging_test.go`): every decision path logs path-only
  fields; synthetic query/cookie/header/token secrets must never appear.
- **Edge suites** (`engine_edges_test.go`, `coverage_edges_test.go`,
  `geoip_test.go`): escapes, ranges, unicode, wildcard limits, geo/ASN
  branches, validator rejections.
- **Fuzz targets** (`fuzz_test.go`): normalizer, rule compiler, query/cookie
  parsers — bounded seeds plus on-demand campaigns.
- **Integration lab** (`tests/integration/`): Traefik + WAF + backend +
  automated runner over internal-only networks; 33 routing cases plus 4
  direct WAF caller-credential probes and outage/recovery phases, verified
  through HTTP responses **and** backend receipts (including caller-token
  leak checks).
- **Security lab** (`tests/security/`): adversarial probing (spoofing,
  smuggling, resource exhaustion) against the same topology; see
  `tests/security/FINDINGS.md`.

Coverage: `GEOIP_DB=... go test -cover ./...` reports **90.0%** of statements
(the untestable `main()` entry point is the main residual).

## Benchmarks

Apple M-series, `go test -bench . -benchmem ./...` (clean representative run):

| Benchmark | ns/op | B/op | allocs/op |
| --- | --- | --- | --- |
| Normalize raw | 69 | 64 | 1 |
| Normalize rfc3986 | 232 | 352 | 11 |
| Normalize cloudflare | 259 | 352 | 11 |
| removeDotSegments 10k segments | 160348 (686 MB/s) | — | — |
| Wildcard match | 100 | 128 | 2 |
| Compile rule | 1773 | 7032 | 40 |
| Evaluate compiled rule | 189 | 192 | 2 |
| Request context build | 2754 | 10316 | 74 |
| Full handler decision | 2905 | 10156 | 75 |
| Full handler decision (GeoIP enabled) | 3540 | 11661 | 82 |
| Set membership, exact string/number/IP (≤10k entries) | 3–7 | 0 | 0 |
| Set membership, 10k mixed CIDR/range list, miss | 10341 | 0 | 0 |

`removeDotSegments` scales linearly (throughput stays ~600–750 MB/s from 10
to 10 000 segments); a timing test fails the suite if scaling goes
superlinear. Exact string/number/IP membership is O(1) regardless of list
size; CIDR and range entries keep a linear scan (bounded by the documented
list size) with zero allocations per lookup. Compared with the pre-fix
engine, exact membership lookups at 10 000 entries dropped from ~1.2–16.5 µs
to single-digit ns, and a mixed-list miss from ~61 µs (5 000 allocs) to
~10 µs (0 allocs); request-path benchmarks stayed within ~6% (the evaluate
benchmark is ~20% slower because logical operators now compute explicit
three-valued logic).

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| Startup: `configuration: field foo not found in type ...` | Unknown YAML key — strict decoding. Check spelling/indentation. |
| Startup error with `rule "x"` and `at byte N` | Check the token starting at zero-based byte offset N in the rule expression. |
| Startup: `rule "x": action must be block or skip` | Only these two actions exist. |
| 400 `Invalid forwarded request metadata` | Traefik is not sending the required `X-Forwarded-*` headers, or they are duplicated/oversized. Check the forwardAuth middleware and any header-rewriting middlewares. |
| 401 on the auth endpoint | `callerToken` is set; inject `callerTokenHeader` in Traefik with the **set → forwardAuth → drop** chain and the same secret. Missing, duplicate or incorrect credentials all return 401 — a client-supplied token is overwritten by the trusted middleware value. |
| 403 with UUID body | A rule matched `block`, `requireGeoIP` failed, or evaluation errored (fail closed). At `logLevel: debug` the WAF logs which rule and why. |
| `ip.src.country` always `XX` | The client IP has no GeoLite record (common for private/RFC1918 addresses), or the wrong database is mounted. |
| ASN rules never match | `asnDbPath` unset, the database type is wrong (startup error if mismatched), or the client IP has no ASN record — the field is missing, never 0. Check the ASN database mount. |
| Startup: `ASN database ... has database type ...` | The file in `asnDbPath` is not an ASN/ISP database (or the country slot holds a non-Country/City database). Mount the matching MaxMind edition. |
| Startup error with `expected a single IP address` | Move the network into a set such as `ip.src in {192.0.2.0/24}` or a named IP list. |
| Rules behave differently than Cloudflare | Check the [compatibility matrix](#compatibility-matrix): case folding is ASCII-only, regex is Go RE2 (not Cloudflare's Rust engine), some Cloudflare fields/functions do not exist here. |
| Traefik returns 500 instead of 403 | The WAF is unreachable (DNS/network) — Traefik fails open-ish on auth errors; fix connectivity, do not bypass the middleware. |
| Slow startup with huge configs | Compilation is linear; the limits above bound worst cases. Check list sizes if startup feels slow. |

## License

This project is licensed under the [Apache License, Version 2.0](LICENSE).

Vendored dependencies retain their original licenses. GeoLite2 databases
are distributed separately under [MaxMind's GeoLite EULA](https://www.maxmind.com/en/geolite/eula).
