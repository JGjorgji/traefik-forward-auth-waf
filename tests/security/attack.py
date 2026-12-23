"""Bounded, local-only HTTP adversary. Standard library; never accepts an external target."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import random
import re
import socket
import sys
import time
import uuid

TARGET = "traefik"
REPORTS = Path("/results")
AUDIT = Path("/audit/requests.jsonl")
RESULTS = []
RUN = uuid.uuid4().hex[:12]


def receipts(ids):
    if not AUDIT.exists():
        return []
    return [row for line in AUDIT.read_text().splitlines()
            if (row := json.loads(line)).get("id") in ids]


def request(port=8080, host="public.lab", target="/", method="GET", headers=(), body=b"", marker=None):
    marker = marker or RUN + "-" + uuid.uuid4().hex
    conn = http.client.HTTPConnection(TARGET, port, timeout=5)
    try:
        conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host)
        conn.putheader("X-Harness-ID", marker)
        conn.putheader("Connection", "close")
        for key, value in headers:
            conn.putheader(key, value)
        if body:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        res = conn.getresponse()
        data = res.read(131072)
        return {"status": res.status, "body": data.decode(errors="replace")[:2048],
                "receipts": receipts({marker})}
    finally:
        conn.close()


def add(name, passed, category, detail):
    RESULTS.append({"name": name, "pass": passed, "category": category, **detail})
    print(f"{'PASS' if passed else 'FAIL'} [{category}] {name}", flush=True)


def probe(name, *, allowed=False, category="security", **kwargs):
    try:
        observed = request(**kwargs)
        reached = bool(observed["receipts"])
        passed = (observed["status"] == 200 and reached) if allowed else (
            observed["status"] in {400, 401, 403, 404, 405, 413, 414, 421, 431, 501}
            and not reached)
        add(name, passed, category, {"request": kwargs, "expected": "allow" if allowed else "deny",
                                     "observed": observed})
    except (OSError, http.client.HTTPException) as exc:
        # Transport failures are NOT evidence that the policy worked.
        add(name, False, "infrastructure", {"error": str(exc), "request": kwargs})


def raw_probe(name, template, port=8080, category="protocol"):
    marker = RUN + "-" + uuid.uuid4().hex
    payload = template.replace("{id}", marker).encode()
    response = b""
    try:
        with socket.create_connection((TARGET, port), timeout=3) as sock:
            sock.settimeout(3)
            sock.sendall(payload)
            while len(response) < 131072:
                try:
                    chunk = sock.recv(65536)
                except (socket.timeout, ConnectionResetError):
                    break
                if not chunk:
                    break
                response += chunk
        # A deliberately malformed request may close the connection. The backend
        # ledger is the independent oracle, including an appended second request.
        time.sleep(0.10)
        seen = receipts({marker, marker + "-inner"})
        statuses = [int(x) for x in re.findall(rb"HTTP/1\.[01] (\d{3})", response)]
        passed = not seen and all(x in {400, 403, 404, 405, 413, 414, 431, 501} for x in statuses)
        add(name, passed, category, {"wire_request": payload.decode(), "statuses": statuses,
                                     "receipts": seen, "response": response.decode(errors="replace")[:1024]})
    except OSError as exc:
        add(name, False, "infrastructure", {"error": str(exc)})


def ready():
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if request()["status"] == 200:
                break
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.25)
    else:
        raise RuntimeError("Traefik/WAF/origin did not become ready within 30s")
    good = request()
    bad = request(host="ip.lab")
    if good["status"] != 200 or not good["receipts"] or bad["status"] != 403 or bad["receipts"]:
        raise RuntimeError("Baseline or backend receipt oracle failed; refusing to report security passes")


def main_suite():
    ready()
    for port, mode in [(8080, "strict"), (8081, "sanitized")]:
        def test(name, **kwargs):
            probe(f"{mode}: {name}", port=port, **kwargs)

        test("ordinary traffic reaches origin", allowed=True, category="control")
        test("IP allowlist rejects real client", host="ip.lab")
        test("GeoIP rejects unknown Docker client", host="geo.lab")
        for spoof in ["127.0.0.1", "8.8.8.8", "::1", "::ffff:127.0.0.1", "8.8.8.8, 10.0.0.1", "invalid", ""]:
            test(f"XFF spoof {spoof!r}", host="ip.lab", headers=[("X-Forwarded-For", spoof)])
        test("duplicate XFF spoof", host="ip.lab", headers=[("X-Forwarded-For", "8.8.8.8"), ("X-Forwarded-For", "127.0.0.1")])
        for key in ["X-Real-IP", "Forwarded", "True-Client-IP", "CF-Connecting-IP"]:
            test(f"alternate identity {key}", host="ip.lab", headers=[(key, "8.8.8.8")])
        test("GeoIP spoof cannot change country", host="geo.lab", headers=[("X-Forwarded-For", "8.8.8.8")])
        test("forged auth method", host="method.lab", method="POST", headers=[("X-Forwarded-Method", "GET")])
        test("method override header", host="method.lab", method="POST", headers=[("X-HTTP-Method-Override", "GET")])
        test("GET method is allowed", host="method.lab", allowed=True, category="control")
        for method in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE", "get"]:
            test(f"method {method}", host="method.lab", method=method)
        for key in ["X-Forwarded-Uri", "X-Original-URL", "X-Rewrite-URL"]:
            test(f"forged URI via {key}", host="admin.lab", target="/admin", headers=[(key, "/public")])
        test("forged host", host="admin.lab", target="/admin", headers=[("X-Forwarded-Host", "public.lab")])
        test("all forwarded metadata forged", host="admin.lab", target="/admin", headers=[
            ("X-Forwarded-Host", "public.lab"), ("X-Forwarded-Uri", "/"),
            ("X-Forwarded-Method", "GET"), ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-For", "127.0.0.1"), ("X-Forwarded-Prefix", "/public")])
        test("admin baseline", host="admin.lab", target="/admin", category="control")
        # Protect resources with path fields, and test URI-string semantics
        # separately so Cloudflare-compatible behavior is not called a bypass.
        for path in ["/admin/", "/admin/users", "/admin/users/alice", "/admin?next=/public",
                     "/%61dmin", "/ad%6din", "/admin%2fusers", "/admin%252fusers",
                     "/public/../admin", "/public/%2e%2e/admin", "//admin", "/./admin", "/ADMIN/users"]:
            test(f"protect admin resource {path}", host="admin.lab", target=path, category="regression")
        for path in ["/admin", "/admin?x=1", "/admin?", "/%61dmin"]:
            test(f"exact path policy {path}", host="exact.lab", target=path, category="regression")
        test("header deny baseline", host="headers.lab", headers=[("X-Blocked", "yes")], category="control")
        test("case insensitive header names", host="headers.lab", headers=[("x-bLoCkEd", "yes")])
        for values in [["no", "yes"], ["yes", "no"], ["no, yes"]]:
            test(f"repeated denied header {values}", host="headers.lab",
                 headers=[("X-Blocked", x) for x in values], category="regression")
        test("no denied header", host="headers.lab", headers=[("X-Blocked", "no")], allowed=True, category="control")
        test("URI equality baseline", host="uri.lab", target="/admin", category="control")
        test("URI equality retains query", host="uri.lab", target="/admin?x=1", allowed=True, category="language-control")
        test("host equality baseline", host="rawhost.lab", category="control")
        test("host equality retains case", host="RAWHOST.lab", allowed=True, category="language-control")
        test("header equality retains combined value", host="headers-exact.lab", headers=[("X-Blocked", "no, yes")], allowed=True, category="language-control")
        test("exact header any sees second value", host="headers-exact.lab", headers=[("X-Blocked", "no"), ("X-Blocked", "yes")])
        test("strict wildcard matches nested path", host="strict.lab", target="/Admin/users")
        test("strict wildcard preserves case", host="strict.lab", target="/admin/users", allowed=True, category="language-control")
        test("and has precedence over or", host="precedence.lab", method="POST")
        test("precedence legitimate GET", host="precedence.lab", allowed=True, category="control")
        test("negated any denies missing header", host="header-auth.lab")
        test("negated any denies wrong header", host="header-auth.lab", headers=[("X-Token", "wrong")])
        test("negated any accepts second matching value", host="header-auth.lab", headers=[("X-Token", "wrong"), ("X-Token", "harness-secret")], allowed=True, category="language-control")
        test("ambiguous local auth credential", host="auth.lab", headers=[("X-Custom-Auth", "harness-secret"), ("X-Custom-Auth", "wrong")])
        test("missing auth", host="auth.lab")
        test("wrong auth", host="auth.lab", headers=[("X-Custom-Auth", "wrong")])
        test("correct auth", host="auth.lab", headers=[("X-Custom-Auth", "harness-secret")], allowed=True, category="control")
        test("hop header cannot remove required auth check", host="auth.lab", headers=[
            ("X-Custom-Auth", "harness-secret"), ("Connection", "X-Custom-Auth")])
        test("bot deny baseline", host="agent.lab", headers=[("User-Agent", "evilbot")], category="control")
        for agent in ["Mozilla/5.0 evilbot", "evilbot/1.0", "ok/evilbot/nested"]:
            test(f"bot substring {agent}", host="agent.lab", headers=[("User-Agent", agent)], category="regression")
        test("skip rule priority", host="skip.lab", target="/public", headers=[("User-Agent", "evilbot")], allowed=True, category="control")
        for host in ["case.lab", "CASE.lab", "case.lab.", f"case.lab:{port}"]:
            test(f"equivalent host {host}", host=host, category="regression")

    # Deliberately unsafe control proves the attack actually works when the
    # forwarded-header boundary is misconfigured. This is an EXPECTED bypass.
    for host in ["ip.lab", "geo.lab"]:
        probe(f"unsafe negative control: spoofed identity reaches {host}", port=8082,
              host=host, headers=[("X-Forwarded-For", "8.8.8.8")], allowed=True, category="negative-control")
    probe("unsafe negative control: spoofed URI", port=8082, host="admin.lab", target="/admin",
          headers=[("X-Forwarded-Uri", "/public")], allowed=True, category="negative-control")

    raw_probe("duplicate Host", "GET /admin HTTP/1.1\r\nHost: admin.lab\r\nHost: public.lab\r\nX-Harness-ID: {id}\r\nConnection: close\r\n\r\n")
    raw_probe("conflicting Content-Length", "POST /admin HTTP/1.1\r\nHost: admin.lab\r\nX-Harness-ID: {id}\r\nContent-Length: 0\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabcdef")
    raw_probe("whitespace before header colon", "GET /admin HTTP/1.1\r\nHost: admin.lab\r\nX-Harness-ID: {id}\r\nX-Forwarded-Uri : /public\r\nConnection: close\r\n\r\n")
    for framing in ["Content-Length: 6\r\nTransfer-Encoding: chunked", "Content-Length: 0\r\nTransfer-Encoding: chunked"]:
        raw_probe(f"bounded smuggling {framing!r}", "POST /admin HTTP/1.1\r\nHost: admin.lab\r\nX-Harness-ID: {id}\r\n" + framing + "\r\n\r\n0\r\n\r\nGET / HTTP/1.1\r\nHost: ip.lab\r\nX-Harness-ID: {id}-inner\r\nConnection: close\r\n\r\n")
    raw_probe("oversized headers", "GET /admin HTTP/1.1\r\nHost: admin.lab\r\nX-Harness-ID: {id}\r\nX-Padding: " + "a" * 70000 + "\r\nConnection: close\r\n\r\n")

    # Seeded combinations have a known deny oracle (/admin itself); no unrelated
    # hosts or unbounded scanner/load traffic. 64 requests, maximum 8 in flight.
    rng = random.Random(20261029)
    corpus = []
    for i in range(64):
        pairs = [("X-Forwarded-For", rng.choice(["127.0.0.1", "8.8.8.8", "invalid"])),
                 ("X-Forwarded-Uri", rng.choice(["/", "/public", "/.well-known/test"])),
                 ("X-Forwarded-Host", rng.choice(["public.lab", "ip.lab"])),
                 ("Connection", rng.choice(["close", "X-Forwarded-For", "X-Forwarded-Uri"]))]
        rng.shuffle(pairs)
        corpus.append((i, pairs))
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda item: probe(f"seeded header mutation {item[0]}", host="admin.lab",
                                        target="/admin", headers=item[1]), corpus))
    probe("still responsive after attack corpus", allowed=True, category="control")


def isolation():
    # Resolve private IPs from inside Traefik (passed by runner), then verify
    # actual TCP isolation; DNS failure alone is not a network isolation test.
    addresses = json.loads(Path("/results/private-addresses.json").read_text())
    for name, address in addresses.items():
        port = 1111 if name == "waf" else 8000
        try:
            sock = socket.create_connection((address, port), timeout=1)
        except OSError as exc:
            add(f"edge cannot reach {name} private IP", True, "isolation", {"address": address, "error": str(exc)})
        else:
            sock.close()
            add(f"edge cannot reach {name} private IP", False, "isolation", {"address": address})


def outage():
    for host in ["public.lab", "auth.lab", "ip.lab"]:
        try:
            seen = request(host=host)
            add(f"WAF offline fails closed for {host}", seen["status"] in {500, 502, 503, 504} and not seen["receipts"],
                "availability", {"observed": seen})
        except (OSError, http.client.HTTPException) as exc:
            add(f"WAF offline for {host}", False, "infrastructure", {"error": str(exc)})


def finish(phase):
    REPORTS.mkdir(exist_ok=True)
    failed = sum(not row["pass"] for row in RESULTS)
    report = {"run_id": RUN, "phase": phase, "passed": len(RESULTS) - failed,
              "failed": failed, "results": RESULTS}
    (REPORTS / f"{phase}.json").write_text(json.dumps(report, indent=2, default=str) + "\n")
    print(f"\n{phase}: {report['passed']} passed, {failed} failed", flush=True)
    return 2 if any(not r["pass"] and r["category"] == "infrastructure" for r in RESULTS) else int(bool(failed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=["main", "isolation", "outage", "recovery"], default="main")
    args = parser.parse_args()
    try:
        if args.phase == "main":
            main_suite()
        elif args.phase == "isolation":
            ready()
            isolation()
        elif args.phase == "outage":
            outage()
        else:
            ready()
            probe("recovery restores legitimate traffic", allowed=True, category="control")
            probe("recovery restores deny rules", host="ip.lab", category="control")
    except Exception as exc:
        add("suite setup/execution", False, "infrastructure", {"error": str(exc)})
    sys.exit(finish(args.phase))
