"""Functional integration runner for the WAF + Traefik lab.

Every case is verified through BOTH channels required by the task:
  1. the HTTP response the client sees (200 via backend, 403 from the WAF),
  2. the backend receipt log (a request reached the origin only if allowed
     or skipped; blocked requests must leave no receipt).

On top of that:
  - allowed receipts are inspected for caller-credential leakage: the
    ForwardAuth caller token must never appear in backend receipts;
  - the WAF endpoint is probed directly (runner shares the internal auth
    network) for missing / duplicate / incorrect caller credentials,
    which must each return 401;
  - `--outage` / `--recovery` phases let run.sh stop and restart the WAF
    between probes and verify the failure and recovery behaviour.

All credentials are synthetic lab values. The runner talks to Traefik over
the internal Docker network only; no published ports are involved.
Exit code 0 = all cases pass.
"""
import http.client
import json
import re
import sys
import time

STRICT = ("traefik", 8080)      # trustForwardHeader: false
SANITIZED = ("traefik", 8081)   # trustForwardHeader: true (lab-only)
WAF = ("waf", 1111)             # direct probe on the internal auth network
RECEIPTS = "/audit/requests.jsonl"
# Synthetic values only; mirrored in waf.yml and dynamic.yml.
CALLER_TOKEN = "lab-synthetic-caller-token-9f3a"
CALLER_HEADER = "X-Waf-Caller-Token"
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\s*$", re.I)


def receipt_records():
    """Return {harness-id: full receipt record} from the backend log."""
    out = {}
    try:
        with open(RECEIPTS, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                rec = json.loads(line)
                out[rec.get("id", "")] = rec
    except FileNotFoundError:
        pass
    return out


def receipt_ids():
    return set(receipt_records())


def send(endpoint, host, path, method="GET", headers=None, xff=None, rid=""):
    """Send one request through Traefik and return (status, body, headers).

    Uses http.client's low-level API so the request target is transmitted
    verbatim (no client-side path normalization) and `headers` — a list of
    (name, value) tuples — goes out as separate header lines, including
    repeated names.
    """
    conn = http.client.HTTPConnection(endpoint[0], endpoint[1], timeout=10)
    try:
        conn.putrequest(method, path, skip_host=True)
        conn.putheader("Host", host)
        conn.putheader("Connection", "close")
        if rid:
            conn.putheader("X-Harness-ID", rid)
        for name, value in headers or []:
            conn.putheader(name, value)
        if xff:
            conn.putheader("X-Forwarded-For", xff)
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, resp.read().decode(), dict(resp.getheaders())
    finally:
        conn.close()


CASES = []
_seq = 0


def case(name, endpoint, host, path, *, method="GET", headers=None, xff=None,
         allow, note=""):
    """Register one verification case.

    allow=True  -> expect 200 from the backend, a backend receipt, and no
                   caller-credential header in that receipt.
    allow=False -> expect 403 with a WAF UUID body and NO backend receipt.
    """
    global _seq
    _seq += 1
    rid = f"case-{_seq:03d}"
    CASES.append(dict(name=name, rid=rid, endpoint=endpoint, host=host,
                      path=path, method=method, headers=headers, xff=xff,
                      allow=allow, note=note))


# --- skip rules -----------------------------------------------------------
case("health skip", STRICT, "www.lab", "/healthz", allow=True,
     note="skip rule bypasses every later rule")
case("office network skip", SANITIZED, "geo.lab", "/", xff="198.51.100.5",
     allow=True, note="CIDR list member skips the geo block")
case("office listed IP skip", SANITIZED, "geo.lab", "/", xff="203.0.113.10",
     allow=True, note="exact IP list member")

# --- geo rules ------------------------------------------------------------
case("geo known country", SANITIZED, "geo.lab", "/", xff="8.8.8.8", allow=True,
     note="8.8.8.8 resolves to US in the local GeoLite2 DB")
case("geo unknown country", STRICT, "geo.lab", "/", allow=False,
     note="Traefik peer IP has no GeoIP record -> XX fallback -> block")
case("spoofed XFF ignored on strict", STRICT, "geo.lab", "/",
     xff="8.8.8.8", allow=False,
     note="trustForwardHeader=false replaces the client XFF; still XX -> block")

# --- named string list ----------------------------------------------------
case("listed agent blocked", STRICT, "www.lab", "/",
     headers=[("User-Agent", "EvilBot/2.1")], allow=False)
case("normal agent allowed", STRICT, "www.lab", "/",
     headers=[("User-Agent", "Mozilla/5.0")], allow=True)

# --- wildcard -------------------------------------------------------------
case("wildcard agent blocked", SANITIZED, "agent.lab", "/",
     headers=[("User-Agent", "xBadCrawlerBot")], allow=False,
     note="*BadCrawler* matches mid-string, case-insensitively")

# --- regex (matches) ------------------------------------------------------
case("regex admin blocked", STRICT, "admin.lab", "/admin/users", allow=False)
case("regex admin allowed", STRICT, "admin.lab", "/public/page", allow=True)
case("regex admin case sensitive", STRICT, "admin.lab", "/ADMIN/users",
     allow=True, note="RE2 ^/admin is case-sensitive; documents the behaviour")

# --- contains -------------------------------------------------------------
case("double dot substring blocked", SANITIZED, "traversal.lab", "/files/a..b",
     allow=False,
     note="contains '..' fires on any literal dot pair; real traversal "
          "normalization is covered by unit tests because Traefik itself "
          "normalizes dot segments before forwarding")

# --- method ---------------------------------------------------------------
case("POST blocked", STRICT, "method.lab", "/", method="POST", allow=False)
case("GET allowed", STRICT, "method.lab", "/", allow=True)

# --- cookies (Map<Array<String>>: values are arrays) -----------------------
case("stolen cookie blocked", STRICT, "cookie.lab", "/",
     headers=[("Cookie", "session=stolen; theme=dark")], allow=False)
case("clean cookie allowed", STRICT, "cookie.lab", "/",
     headers=[("Cookie", "session=fine")], allow=True)
case("repeated cookie headers merged", STRICT, "cookie.lab", "/",
     headers=[("Cookie", "theme=dark"), ("Cookie", "session=stolen")],
     allow=False,
     note="two Cookie header lines; the session value array must contain "
          "stolen from the second line")
case("encoded cookie name merged", STRICT, "cookie.lab", "/",
     headers=[("Cookie", "s%65ssion=stolen")], allow=False,
     note="URL-decoded cookie names merge: s%65ssion -> session")

# --- priority ordering ----------------------------------------------------
case("skip beats block (public)", SANITIZED, "skip.lab", "/public", allow=True)
case("block glob beats allow (admin)", SANITIZED, "skip.lab", "/admin/x",
     allow=False, note="wildcard /admin* on skip.lab")
case("both rules match, skip wins", SANITIZED, "skip.lab", "/public",
     headers=[("X-Force-Block", "yes")], allow=True,
     note="matches skip rule (priority 10) AND block rule (priority 16); "
          "the lower priority number must decide")

# --- header arrays --------------------------------------------------------
case("flagged header blocked", SANITIZED, "headers.lab", "/",
     headers=[("X-Blocked", "yes")], allow=False)
case("clean header allowed", SANITIZED, "headers.lab", "/",
     headers=[("X-Blocked", "no")], allow=True)
case("second header value matches", SANITIZED, "headers.lab", "/",
     headers=[("X-Blocked", "no"), ("X-Blocked", "yes")], allow=False,
     note="only the second repeated value matches; any() must see it")

# --- query args ------------------------------------------------------------
case("debug arg blocked", SANITIZED, "query.lab", "/?mode=debug", allow=False)
case("prod arg allowed", SANITIZED, "query.lab", "/?mode=prod", allow=True)
case("interleaved duplicate args blocked", SANITIZED, "query.lab",
     "/?x=1&mode=prod&y=2&mode=debug", allow=False,
     note="duplicate keys interleaved with other keys; the debug value "
          "must still be found")
case("interleaved duplicate args allowed", SANITIZED, "query.lab",
     "/?x=1&mode=prod&y=2&mode=staging", allow=True)

# --- path extension --------------------------------------------------------
case("php extension blocked", SANITIZED, "ext.lab", "/upload/shell.PHP",
     allow=False, note="extension is lowercased before comparison")
case("html extension allowed", SANITIZED, "ext.lab", "/index.html", allow=True)

# --- strict wildcard -------------------------------------------------------
case("strict wildcard blocked", SANITIZED, "strictw.lab", "/AdminPanel",
     allow=False)
case("strict wildcard case sensitive", SANITIZED, "strictw.lab", "/admin",
     allow=True, note="strict wildcard does not case-fold")


def wait_for_waf():
    deadline = time.time() + 30
    while True:
        try:
            status, _, _ = send(STRICT, "probe.lab", "/healthz")
            if status == 200:
                return True
        except OSError:
            pass
        if time.time() > deadline:
            return False
        time.sleep(0.5)


def run_cases():
    """Run the routing cases; returns the failure list."""
    failures = []
    for c in CASES:
        status, body, headers = send(c["endpoint"], c["host"], c["path"],
                                     method=c["method"], headers=c["headers"],
                                     xff=c["xff"], rid=c["rid"])
        rec = receipt_records().get(c["rid"])
        problems = []
        if c["allow"]:
            if status != 200:
                problems.append(f"status {status}, want 200 (body {body[:80]!r})")
            if headers.get("X-Harness-Origin") != "reached":
                problems.append("response did not come from the backend")
            if rec is None:
                problems.append("no backend receipt for an allowed request")
            else:
                # The caller credential must never reach the origin.
                blob = json.dumps(rec)
                if CALLER_TOKEN in blob:
                    problems.append("caller token leaked into the backend receipt")
                names = [str(name).lower() for name, _ in rec["headers"]]
                if CALLER_HEADER.lower() in names:
                    problems.append(f"{CALLER_HEADER} reached the backend")
        else:
            if status != 403:
                problems.append(f"status {status}, want 403")
            elif not UUID_RE.match(body):
                problems.append(f"403 body is not a WAF request UUID: {body[:80]!r}")
            if rec is not None:
                problems.append("blocked request reached the backend")
        mark = "PASS" if not problems else "FAIL"
        line = f"{mark}  {c['name']}: {c['host']}{c['path']}"
        if c["note"]:
            line += f"  ({c['note']})"
        print(line)
        for p in problems:
            print(f"      -> {p}")
            failures.append(f"{c['name']}: {p}")
    return failures


def run_caller_probes():
    """Probe the WAF endpoint directly for caller-credential handling.

    The WAF requires exactly one correct X-Waf-Caller-Token. Missing,
    duplicate and incorrect credentials must each return 401; the correct
    credential returns 200. Direct probes never traverse Traefik, so no
    backend receipt may exist for any probe ID.
    """
    probes = [
        ("missing credential", [], 401),
        ("incorrect credential", [(CALLER_HEADER, "wrong-synthetic-value")], 401),
        ("duplicate credential", [(CALLER_HEADER, CALLER_TOKEN)] * 2, 401),
        ("correct credential", [(CALLER_HEADER, CALLER_TOKEN)], 200),
    ]
    # The WAF validates forwarded metadata like any other endpoint; a real
    # ForwardAuth caller (Traefik) always injects these headers. Direct
    # probes simulate a trusted private-network caller.
    forwarded = [
        ("X-Forwarded-For", "192.0.2.20"),
        ("X-Forwarded-Method", "GET"),
        ("X-Forwarded-Proto", "http"),
        ("X-Forwarded-Host", "waf.lab"),
        ("X-Forwarded-Uri", "/"),
    ]
    failures = []
    seen = receipt_ids()
    for i, (name, hdrs, want) in enumerate(probes):
        rid = f"caller-probe-{i:03d}"
        try:
            status, _, _ = send(WAF, "waf.lab", "/", headers=forwarded + hdrs,
                                rid=rid)
        except OSError as exc:
            failures.append(f"{name}: WAF unreachable: {exc}")
            continue
        problems = []
        if status != want:
            problems.append(f"status {status}, want {want}")
        new_receipts = receipt_ids() - seen
        if new_receipts:
            problems.append(f"probe reached the backend: {sorted(new_receipts)}")
        mark = "PASS" if not problems else "FAIL"
        print(f"{mark}  WAF caller: {name}")
        for p in problems:
            print(f"      -> {p}")
            failures.append(f"WAF caller {name}: {p}")
    return failures


def run_outage():
    """The WAF is down: Traefik must fail the request server-side and the
    backend must see nothing."""
    rid = "outage-probe"
    try:
        status, body, _ = send(STRICT, "www.lab", "/", rid=rid)
    except OSError as exc:
        print(f"FAIL  outage: request failed at transport level: {exc}")
        return [f"outage: {exc}"]
    problems = []
    if status < 500:
        problems.append(f"status {status}, want a 5xx from Traefik "
                        "(forwardAuth target unavailable)")
    if rid in receipt_ids():
        problems.append("request during the outage reached the backend")
    mark = "PASS" if not problems else "FAIL"
    print(f"{mark}  outage: WAF stopped, request through Traefik")
    for p in problems:
        print(f"      -> {p}")
    return [f"outage: {p}" for p in problems]


def run_recovery():
    """The WAF is back: requests must succeed again and leave receipts."""
    rid = "recovery-probe"
    deadline = time.time() + 30
    problems = []
    while True:
        try:
            status, _, headers = send(STRICT, "www.lab", "/", rid=rid)
        except OSError:
            status = 0
        if status == 200 and headers.get("X-Harness-Origin") == "reached":
            break
        if time.time() > deadline:
            problems.append(f"WAF never recovered (last status {status})")
            break
        time.sleep(0.5)
    if not problems and rid not in receipt_ids():
        problems.append("recovered request left no backend receipt")
    mark = "PASS" if not problems else "FAIL"
    print(f"{mark}  recovery: WAF restarted, requests succeed again")
    for p in problems:
        print(f"      -> {p}")
    return [f"recovery: {p}" for p in problems]


def main():
    phase = sys.argv[1] if len(sys.argv) > 1 else ""
    if phase == "--outage":
        failures = run_outage()
    elif phase == "--recovery":
        failures = run_recovery()
    elif phase:
        print(f"unknown phase {phase!r}", file=sys.stderr)
        return 2
    else:
        if not wait_for_waf():
            print("WAF never became reachable", file=sys.stderr)
            return 2
        failures = run_cases() + run_caller_probes()

    print()
    if failures:
        print(f"{len(failures)} failure(s):")
        for f in failures:
            print(f"  - {f}")
        return 1
    if phase == "--outage":
        print("outage case passed")
    elif phase == "--recovery":
        print("recovery case passed")
    else:
        print(f"all {len(CASES)} integration cases and {4} caller probes passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())