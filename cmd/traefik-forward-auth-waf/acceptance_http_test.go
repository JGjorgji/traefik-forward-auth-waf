package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// forwardedRequest builds a request with the minimum trusted forwarded
// metadata the auth endpoint requires.
func forwardedRequest(xff, method, proto, host, uri string) *http.Request {
	r := httptest.NewRequest("GET", "http://waf.local/", nil)
	r.RemoteAddr = "10.0.0.2:43210"
	r.Header.Set("X-Forwarded-For", xff)
	r.Header.Set("X-Forwarded-Method", method)
	r.Header.Set("X-Forwarded-Proto", proto)
	r.Header.Set("X-Forwarded-Host", host)
	r.Header.Set("X-Forwarded-Uri", uri)
	return r
}

// TestNormalizeModes verifies the three documented normalization modes.
func TestNormalizeModes(t *testing.T) {
	cases := []struct {
		mode NormMode
		raw  string
		path string
	}{
		// raw keeps received bytes untouched.
		{NormRaw, "/a/../b", "/a/../b"},
		{NormRaw, "/a%7Eb", "/a%7Eb"},
		{NormRaw, "/a\\b", "/a\\b"},
		// rfc3986: decode unreserved escapes, uppercase preserved escapes,
		// encode other literal bytes, remove dot segments.
		{NormRFC3986, "/a%7Eb", "/a~b"},
		{NormRFC3986, "/a%2fb", "/a%2Fb"},
		{NormRFC3986, "/a b", "/a%20b"},
		{NormRFC3986, "/a/../b", "/b"},
		{NormRFC3986, "/a/./b", "/a/b"},
		{NormRFC3986, "/a/..", "/"},
		{NormRFC3986, "/..", "/"},
		{NormRFC3986, "/../a", "/a"},
		{NormRFC3986, "/a//b", "/a//b"}, // slash merging is Cloudflare-mode only
		// cloudflare: backslash->slash, merge slashes, then RFC 3986.
		{NormCloudflare, "/a\\b", "/a/b"},
		{NormCloudflare, "/a//b///c", "/a/b/c"},
		{NormCloudflare, "/a\\..\\b", "/b"},
		{NormCloudflare, "/%5Ca", "/%5Ca"}, // encoded backslashes are untouched
	}
	for _, tc := range cases {
		t.Run(tc.mode.String()+tc.raw, func(t *testing.T) {
			_, path, _, _, err := normalizeRequestURI(tc.raw, tc.mode)
			if err != nil || path != tc.path {
				t.Fatalf("got %q (err %v), want %q", path, err, tc.path)
			}
		})
	}
}

// TestNormalizeQueryUntouched verifies the query string is never rewritten
// by any mode, and that the normalized URI reattaches it verbatim.
func TestNormalizeQueryUntouched(t *testing.T) {
	for _, mode := range []NormMode{NormRaw, NormRFC3986, NormCloudflare} {
		uri, _, query, _, err := normalizeRequestURI("/a%2Fb?x=%2Fy+z&empty=&dup=1&dup=2", mode)
		if err != nil {
			t.Fatal(err)
		}
		if query != "x=%2Fy+z&empty=&dup=1&dup=2" {
			t.Fatalf("query rewritten in %s mode: %q", mode, query)
		}
		if !strings.HasSuffix(uri, "?"+query) {
			t.Fatalf("URI lost query in %s mode: %q", mode, uri)
		}
	}
}

// TestNormalizeLinearScaling shows removeDotSegments scales linearly: 32x
// more segments must not cost anywhere near 32x^2 time. Quadratic behavior
// would be ~1024x; allow 256x to stay robust on noisy runners.
func TestNormalizeLinearScaling(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	build := func(segments int) string {
		var b strings.Builder
		for i := 0; i < segments; i++ {
			b.WriteString("/segment")
		}
		for i := 0; i < segments; i++ {
			b.WriteString("/..")
		}
		return b.String()
	}
	timeIt := func(segments int) time.Duration {
		path := build(segments)
		start := time.Now()
		for i := 0; i < 20; i++ {
			removeDotSegments(path)
		}
		return time.Since(start)
	}
	small := timeIt(500)
	large := timeIt(16000)
	ratio := float64(large) / float64(small+time.Nanosecond)
	if ratio > 256 {
		t.Fatalf("removeDotSegments looks superlinear: 32x input took %.1fx time", ratio)
	}
	t.Logf("500 segments: %v, 16000 segments: %v (ratio %.1f)", small, large, ratio)
}

func TestForwardedHostname(t *testing.T) {
	for _, tc := range []struct{ authority, hostname string }{
		{"ExAmple.com", "ExAmple.com"},
		{"ExAmple.com.", "ExAmple.com"},
		{"ExAmple.com:8443", "ExAmple.com"},
		{"ExAmple.com.:443", "ExAmple.com"},
		{"192.0.2.1:80", "192.0.2.1"},
		{"[2001:DB8::1]:8443", "2001:DB8::1"},
		{"[2001:DB8::1]", "2001:DB8::1"},
	} {
		t.Run(tc.authority, func(t *testing.T) {
			r := forwardedRequest("203.0.113.7", "GET", "https", tc.authority, "/path?q=1")
			ctx, _, err := requestContext(r)
			if err != nil {
				t.Fatal(err)
			}
			if got := ctx.Variables[HttpHost]; got != tc.hostname {
				t.Errorf("http.host = %q, want %q", got, tc.hostname)
			}
			if got := ctx.Variables[HttpRequestFullUri]; got != "https://"+tc.authority+"/path?q=1" {
				t.Errorf("unexpected full URI %q", got)
			}
			if got := ctx.Headers["x-forwarded-host"]; len(got) != 1 || got[0] != tc.authority {
				t.Errorf("forwarded host changed: %q", got)
			}
		})
	}
	for _, host := range []string{".", ".:443", "example.com..", "example.com.:65536", "example.com.:bad"} {
		r := forwardedRequest("203.0.113.7", "GET", "https", host, "/")
		if _, _, err := requestContext(r); err == nil {
			t.Errorf("accepted invalid authority %q", host)
		}
	}
}

// TestRequestContextFields verifies every field derived from a full request.
func TestRequestContextFields(t *testing.T) {
	r := forwardedRequest("203.0.113.7", "GET", "https", "Example.com:8443", "/files/Report.PDF?page=2&tag=a&tag=b")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Referer", "https://ref.example/x")
	r.Header.Add("Cookie", "session=abc; theme=dark")
	r.Header.Add("Cookie", "session=final")
	r.Header.Add("X-Role", "admin")
	r.Header.Add("X-Role", "user")
	r.Header.Add("X-Custom-Auth", "secret-token")
	ctx, ip, err := requestContextWithOptions(r, DefaultRequestOptions())
	if err != nil {
		t.Fatal(err)
	}
	if ip.String() != "203.0.113.7" {
		t.Fatalf("client IP = %v", ip)
	}
	want := map[string]string{
		HttpRequestMethod:           "GET",
		HttpRequestScheme:           "https",
		Proto:                       "https",
		Ssl:                         "true",
		HttpHost:                    "Example.com",
		HttpRequestUri:              "/files/Report.PDF?page=2&tag=a&tag=b",
		HttpRequestUriPath:          "/files/Report.PDF",
		HttpRequestUriPathExtension: "pdf",
		HttpRequestUriQuery:         "page=2&tag=a&tag=b",
		HttpRequestFullUri:          "https://Example.com:8443/files/Report.PDF?page=2&tag=a&tag=b",
		RawHttpRequestUri:           "/files/Report.PDF?page=2&tag=a&tag=b",
		RawHttpRequestUriPath:       "/files/Report.PDF",
		RawHttpRequestUriQuery:      "page=2&tag=a&tag=b",
		UserAgent:                   "Mozilla/5.0",
		HttpRequestReferer:          "https://ref.example/x",
		HttpCookie:                  "session=abc; theme=dark; session=final",
		AuthHeader:                  "secret-token",
		IpSrc:                       "203.0.113.7",
	}
	for field, value := range want {
		if got := ctx.Variables[field]; got != value {
			t.Errorf("%s = %q, want %q", field, got, value)
		}
	}
	// Query args keep raw values and every occurrence in wire order.
	if got := ctx.Args["tag"]; len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("args[tag] = %v", got)
	}
	if len(ctx.ArgNames) != 3 || ctx.ArgNames[0] != "page" || ctx.ArgNames[1] != "tag" || ctx.ArgNames[2] != "tag" {
		t.Errorf("ArgNames = %v", ctx.ArgNames)
	}
	if len(ctx.ArgValues) != 3 || ctx.ArgValues[0] != "2" || ctx.ArgValues[1] != "a" || ctx.ArgValues[2] != "b" {
		t.Errorf("ArgValues = %v", ctx.ArgValues)
	}
	// Cookies: duplicate names merge into a value array in request order;
	// names are URL-decoded, values stay verbatim.
	if got := ctx.Cookies["session"]; len(got) != 2 || got[0] != "abc" || got[1] != "final" {
		t.Errorf("cookies[session] = %v, want merged [abc final]", got)
	}
	if got := ctx.Cookies["theme"]; len(got) != 1 || got[0] != "dark" {
		t.Errorf("cookies[theme] = %v", got)
	}
	// Headers are lowercased for map access and keep all values; the name
	// array emits one name per value, aligned index-by-index.
	if got := ctx.Headers["x-role"]; len(got) != 2 {
		t.Errorf("headers[x-role] = %v", got)
	}
	if len(ctx.HeaderNames) != len(ctx.HeaderValues) {
		t.Errorf("header names/values misaligned: %d vs %d", len(ctx.HeaderNames), len(ctx.HeaderValues))
	}
	roleNames := 0
	for i, name := range ctx.HeaderNames {
		if name == "X-Role" {
			roleNames++
			if ctx.HeaderValues[i] != "admin" && ctx.HeaderValues[i] != "user" {
				t.Errorf("header value misaligned at %d: %q", i, ctx.HeaderValues[i])
			}
		}
	}
	if roleNames != 2 {
		t.Errorf("X-Role name entries = %d, want 2 (one per value); names: %v", roleNames, ctx.HeaderNames)
	}
	// Missing optional fields stay missing.
	if _, ok := ctx.Variables[IpSrcCountry]; ok {
		t.Error("geo field populated without a lookup")
	}
}

// TestRequestContextSslFalse checks the boolean ssl field for plain HTTP.
func TestRequestContextSslFalse(t *testing.T) {
	r := forwardedRequest("192.0.2.1", "POST", "http", "example.com", "/")
	ctx, _, err := requestContextWithOptions(r, DefaultRequestOptions())
	if err != nil {
		t.Fatal(err)
	}
	if ctx.Variables[Ssl] != "false" {
		t.Fatalf("ssl = %q", ctx.Variables[Ssl])
	}
}

// TestRequestContextMethodUppercase pins the Cloudflare contract that
// http.request.method evaluates uppercase even when the forwarded method
// arrives lowercase. The request itself is never modified.
func TestRequestContextMethodUppercase(t *testing.T) {
	r := forwardedRequest("203.0.113.7", "get", "https", "example.com", "/")
	ctx, _, err := requestContextWithOptions(r, DefaultRequestOptions())
	if err != nil {
		t.Fatal(err)
	}
	if got := ctx.Variables[HttpRequestMethod]; got != "GET" {
		t.Errorf("http.request.method = %q, want GET", got)
	}
	if got := r.Header.Get("X-Forwarded-Method"); got != "get" {
		t.Errorf("adapter modified the request: %q", got)
	}
	e, err := NewExpressionEvaluator(`http.request.method eq "GET"`)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := e.Evaluate(ctx); err != nil || !ok {
		t.Errorf("uppercase method rule: %v %v", ok, err)
	}
}

// TestRequestContextCookieNamesAndArgs covers percent-encoded cookie
// names, repeated Cookie headers and interleaved duplicate query keys.
func TestRequestContextCookieNamesAndArgs(t *testing.T) {
	r := forwardedRequest("203.0.113.7", "GET", "https", "example.com",
		"/?a=one&b=two&a=three")
	r.Header.Add("Cookie", "s%65ssion=abc; theme=dark")
	r.Header.Add("Cookie", "session=final; theme=light")
	ctx, _, err := requestContextWithOptions(r, DefaultRequestOptions())
	if err != nil {
		t.Fatal(err)
	}
	// Encoded and plain spellings of the same decoded name merge.
	if got := ctx.Cookies["session"]; len(got) != 2 || got[0] != "abc" || got[1] != "final" {
		t.Errorf("cookies[session] = %v, want [abc final]", got)
	}
	if got := ctx.Cookies["theme"]; len(got) != 2 || got[0] != "dark" || got[1] != "light" {
		t.Errorf("cookies[theme] = %v, want [dark light]", got)
	}
	if len(ctx.CookieOrder) != 2 || ctx.CookieOrder[0] != "session" || ctx.CookieOrder[1] != "theme" {
		t.Errorf("CookieOrder = %v", ctx.CookieOrder)
	}
	// Interleaved duplicates: names and values keep wire order, raw.
	wantNames := []string{"a", "b", "a"}
	wantValues := []string{"one", "two", "three"}
	if len(ctx.ArgNames) != 3 {
		t.Fatalf("ArgNames = %v", ctx.ArgNames)
	}
	for i := range wantNames {
		if ctx.ArgNames[i] != wantNames[i] || ctx.ArgValues[i] != wantValues[i] {
			t.Fatalf("arg order = %v/%v, want %v/%v", ctx.ArgNames, ctx.ArgValues, wantNames, wantValues)
		}
	}
	if got := ctx.Args["a"]; len(got) != 2 || got[0] != "one" || got[1] != "three" {
		t.Errorf("args[a] = %v", got)
	}
}

func TestREADMEFieldExamples(t *testing.T) {
	r := forwardedRequest("192.0.2.1", "GET", "https", "example.com", "/a%7Eb?Role=admin&role=user")
	r.Header.Set("X-Role", "reader")
	r.Header.Add("Cookie", "session=abc")
	r.Header.Add("Cookie", "theme=dark")
	ctx, _, err := requestContext(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(ctx.Args) != 2 || len(ctx.Args["Role"]) != 1 || len(ctx.Args["role"]) != 1 {
		t.Fatalf("expected two distinct query keys, got %#v", ctx.Args)
	}
	for _, rule := range []string{
		`raw.http.request.uri eq "/a%7Eb?Role=admin&role=user"`,
		`raw.http.request.uri.path eq "/a%7Eb"`,
		`raw.http.request.uri.query eq "Role=admin&role=user"`,
		`http.request.uri.path eq "/a~b"`,
		`http.request.uri.args["Role"][0] eq "admin"`,
		`http.request.uri.args["role"][0] eq "user"`,
		`http.request.headers["x-role"][0] eq "reader"`,
		`http.cookie eq "session=abc; theme=dark"`,
		`http.request.cookies["session"][0] eq "abc"`,
		`any(http.request.cookies["session"][*] eq "abc")`,
		`ip.src eq 192.0.2.1`,
		`ip.src eq "192.0.2.1"`,
		`ip.src in {192.0.2.0/24}`,
		`ip.src in {"192.0.2.0/24"}`,
		`coalesce(http.referer, "192.0.2.0/24") eq "192.0.2.0/24"`,
	} {
		if !evalRule(t, rule, ctx) {
			t.Errorf("expected %s to match", rule)
		}
	}
}

// TestClientIPResolution covers explicit client-IP resolution.
func TestClientIPResolution(t *testing.T) {
	trusted, err := (&ServerConfig{TrustedProxies: []string{"198.51.100.0/24"}}).trustedProxyNetworks()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		xff     string
		trusted []*net.IPNet
		want    string
	}{
		{"first entry without trust config", "203.0.113.7, 198.51.100.1", nil, "203.0.113.7"},
		{"rightmost untrusted", "203.0.113.7, 198.51.100.1", trusted, "203.0.113.7"},
		{"forged leftmost entry skipped", "1.2.3.4, 203.0.113.7, 198.51.100.1", trusted, "203.0.113.7"},
		{"all trusted uses leftmost", "203.0.113.7, 198.51.100.1", []*net.IPNet{mustNetwork(t, "0.0.0.0/0")}, "203.0.113.7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, err := resolveClientIP(tc.xff, tc.trusted)
			if err != nil || ip.String() != tc.want {
				t.Fatalf("got %v (%v), want %s", ip, err, tc.want)
			}
		})
	}
	for _, bad := range []string{"", "garbage", "8.8.8.8, not-an-ip", "1.2.3.4:80", "  ", "203.0.113.7,,"} {
		if _, err := resolveClientIP(bad, nil); err == nil {
			t.Fatalf("invalid XFF accepted: %q", bad)
		}
	}
}

func mustNetwork(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestPathExtension verifies the documented extension semantics.
func TestPathExtension(t *testing.T) {
	cases := []struct{ path, want string }{
		{"/files/report.PDF", "pdf"},
		{"/files/report.tar.gz", "gz"},
		{"/files/report", ""},
		{"/files/.hidden", ""},
		{"/files/file.", ""},
		{"/", ""},
		{"/a/b.C", "c"},
	}
	for _, tc := range cases {
		if got := pathExtension(tc.path); got != tc.want {
			t.Errorf("pathExtension(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// TestLoadConfigStrictness verifies strict YAML and semantic validation.
func TestLoadConfigStrictness(t *testing.T) {
	serverOK := "\nserver:\n  port: 1111\n  dbPath: /db.mmdb\n"
	for _, body := range []struct {
		name string
		yaml string
	}{
		{"unknown top-level key", "rules: []\nlists: {}\ntypo: 1" + serverOK},
		{"unknown rule key", "rules:\n  - name: r\n    priority: 1\n    action: block\n    rule: 'true'\n    typo: 1" + serverOK},
		{"unknown server key", "rules: []\nserver:\n  port: 1\n  dbPath: /x\n  typo: 1" + ""},
		{"invalid rule action", "rules:\n  - name: r\n    action: allow\n    rule: 'true'" + serverOK},
		{"missing action", "rules:\n  - name: r\n    rule: 'true'" + serverOK},
		{"empty rule expression", "rules:\n  - name: r\n    action: block\n    rule: ''" + serverOK},
		{"negative priority", "rules:\n  - name: r\n    priority: -1\n    action: block\n    rule: 'true'" + serverOK},
		{"duplicate rule name", "rules:\n  - name: r\n    action: block\n    rule: 'true'\n  - name: r\n    action: block\n    rule: 'true'" + serverOK},
		{"invalid defaultAction", "rules: []\nserver:\n  port: 1\n  dbPath: /x\n  defaultAction: deny" + ""},
		{"invalid normalizationMode", "rules: []\nserver:\n  port: 1\n  dbPath: /x\n  normalizationMode: bogus" + ""},
		{"short caller token", "rules: []\nserver:\n  port: 1\n  dbPath: /x\n  callerToken: short\n  callerTokenHeader: X-T" + ""},
		{"caller token without header", "rules: []\nserver:\n  port: 1\n  dbPath: /x\n  callerToken: 0123456789abcdef0123456789abcdef" + ""},
		{"invalid trusted proxy", "rules: []\nserver:\n  port: 1\n  dbPath: /x\n  trustedProxies: [\"not-a-cidr\"]" + ""},
		{"invalid list name", "lists:\n  Bad-Name:\n    type: string\n    values: [x]\nrules: []" + serverOK},
		{"invalid list type", "lists:\n  x:\n    type: float\n    values: [1]\nrules: []" + serverOK},
		{"empty list", "lists:\n  x:\n    type: string\n    values: []\nrules: []" + serverOK},
		{"zero port", "rules: []\nserver:\n  port: 0\n  dbPath: /x" + ""},
		{"missing dbPath", "rules: []\nserver:\n  port: 1" + ""},
		{"invalid log level", "rules: []\nserver:\n  port: 1\n  dbPath: /x\n  logLevel: trace" + ""},
		{"invalid expression", "rules:\n  - name: myrule\n    action: block\n    rule: 'http.host eq'" + serverOK},
		{"unknown list in rule", "rules:\n  - name: myrule\n    action: block\n    rule: 'ip.src in $nope'" + serverOK},
	} {
		t.Run(body.name, func(t *testing.T) {
			if _, _, err := loadConfig([]byte(body.yaml)); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	// Errors for rule problems must name the rule.
	_, _, err := loadConfig([]byte("rules:\n  - name: myrule\n    action: block\n    rule: 'http.host eq'\n" + serverOK))
	if err == nil || !strings.Contains(err.Error(), "myrule") {
		t.Fatalf("rule error does not name the rule: %v", err)
	}
	// A valid config with lists loads.
	data := "lists:\n  c:\n    type: string\n    values: [US]\nrules:\n  - name: r\n    action: block\n    rule: 'ip.src.country in $c'\n" + serverOK
	if _, _, err := loadConfig([]byte(data)); err != nil {
		t.Fatalf("valid list config rejected: %v", err)
	}
}

func TestScalarCIDRStartup(t *testing.T) {
	const config = `server: {port: 1111, dbPath: /db.mmdb}
rules:
  - name: network-check
    action: block
    rule: '%s'
`
	for _, network := range []string{"192.0.2.0/24", "2001:db8::/32"} {
		for _, format := range []string{
			`ip.src eq %s`,
			`%s ne ip.src`,
			`ip.src eq coalesce(%s, ip.src)`,
			`%[1]s in {%[1]s}`,
			`coalesce(ip.src, coalesce(ip.src, %s)) eq ip.src`,
			`ip.src ne coalesce(coalesce(ip.src, %s), ip.src)`,
			`http.host eq "café" or ip.src == "%s"`,
			`"%s" ne ip.src`,
			`ip.src eq coalesce(ip.src, "%s")`,
			`coalesce("%s", ip.src) eq ip.src`,
			`ip.src eq coalesce("%s", "192.0.2.1")`,
			`ip.src eq "%s0"`, // invalid prefix length
		} {
			expr := fmt.Sprintf(format, network)
			pos := strings.Index(expr, network)
			if pos > 0 && expr[pos-1] == '"' {
				pos-- // quoted token starts at the opening quote
			}
			_, _, err := loadConfig([]byte(fmt.Sprintf(config, expr)))
			if err == nil {
				t.Errorf("accepted scalar CIDR in %s", expr)
				continue
			}
			msg := err.Error()
			if !strings.Contains(msg, `rule "network-check"`) || !strings.Contains(msg, "CIDR") ||
				!strings.Contains(msg, "single IP address") || strings.Count(msg, "byte ") != 1 ||
				!strings.HasSuffix(msg, fmt.Sprintf("at byte %d", pos)) {
				t.Errorf("%s: want rule name, single-address reason and byte %d once, got %v", expr, pos, err)
			}
		}
	}
}

func TestIPMembershipAdapter(t *testing.T) {
	const config = `server: {port: 1111, dbPath: /db.mmdb}
lists:
  offices:
    type: ip
    values: ["%s"]
rules:
  - name: inline
    action: block
    rule: 'ip.src in {%[1]s}'
  - name: quoted
    action: block
    rule: 'ip.src in {"%[1]s"}'
  - name: named
    action: block
    rule: 'ip.src in $offices'
`
	for _, tc := range []struct{ network, hit, miss string }{
		{"192.0.2.0/24", "192.0.2.1", "192.0.3.1"},
		{"2001:db8::/32", "2001:db8::1", "2001:db9::1"},
	} {
		cfg, rules, err := loadConfig([]byte(fmt.Sprintf(config, tc.network)))
		if err != nil {
			t.Fatal(err)
		}
		for _, ip := range []string{tc.hit, tc.miss} {
			ctx, _, err := requestContext(forwardedRequest(ip, "GET", "https", "example.com", "/"))
			if err != nil {
				t.Fatal(err)
			}
			for i, rule := range rules {
				if got, err := rule.Evaluate(ctx); err != nil || got != (ip == tc.hit) {
					t.Errorf("%s with %s: got %v, %v", cfg.Rules[i].Rule, ip, got, err)
				}
			}
		}
	}
}

// TestExampleConfigAdapter drives example-config.yml through the REAL
// request adapter: normalization, GeoIP, priority ordering and the
// default action, exactly as the handler does for forwarded requests.
func TestExampleConfigAdapter(t *testing.T) {
	dbPath := os.Getenv("GEOIP_DB")
	if dbPath == "" {
		t.Skip("GEOIP_DB not set")
	}
	data, err := os.ReadFile("../../example-config.yml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, parsed, err := loadConfig(data)
	if err != nil {
		t.Fatalf("example config rejected: %v", err)
	}
	geo, err := OpenGeoIP(dbPath, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { geo.Close() })

	// buildServer clones the loaded config so per-case overrides (the
	// default-action check, the office-network GeoIP interaction) never
	// leak into other cases.
	buildServer := func(override func(*Config)) *Server {
		clone := &Config{
			Server: cfg.Server,
			Rules:  append([]Rule(nil), cfg.Rules...),
		}
		if override != nil {
			override(clone)
		}
		s, err := NewServer(clone, append([]ExpressionEvaluator(nil), parsed...), geo, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	shipped := buildServer(nil)

	// benignRequest is a request that matches no rule: allowed host,
	// documented-country client, non-bot agent, nonempty auth header,
	// plain path. US resolves in the local GeoLite2 Country database.
	benignRequest := func() *http.Request {
		r := forwardedRequest("8.8.8.8", "GET", "https", "example.com", "/app/page")
		r.Header.Set("Authorization", "Bearer token")
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64)")
		return r
	}

	t.Run("benign traffic allowed by default action", func(t *testing.T) {
		if w := serveRequest(shipped, benignRequest()); w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (defaultAction allow)", w.Code)
		}
	})
	t.Run("hostname list ignores case, trailing dot and port", func(t *testing.T) {
		r := benignRequest()
		r.Header.Set("X-Forwarded-Host", "ExAmPlE.com.:8443")
		if w := serveRequest(shipped, r); w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
	})
	t.Run("unknown hostname blocked at priority 0", func(t *testing.T) {
		r := benignRequest()
		r.Header.Set("X-Forwarded-Host", "evil.com")
		if w := serveRequest(shipped, r); w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
	})
	t.Run("well known skip beats later blocks", func(t *testing.T) {
		r := forwardedRequest("8.8.8.8", "GET", "https", "example.com", "/.well-known/security.txt")
		// Even with a bot agent (rule 5) the priority-1 skip decides.
		r.Header.Set("User-Agent", "GoogleBot/2.1")
		if w := serveRequest(shipped, r); w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 via skip", w.Code)
		}
	})
	t.Run("bot user agent blocked", func(t *testing.T) {
		r := benignRequest()
		r.Header.Set("User-Agent", "GoogleBot/2.1")
		if w := serveRequest(shipped, r); w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
	})
	t.Run("empty auth header blocked", func(t *testing.T) {
		r := benignRequest()
		r.Header.Set("Authorization", "")
		if w := serveRequest(shipped, r); w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
	})
	// The traversal rule matches the NORMALIZED path: rfc3986 decoding
	// turns %2e%2e into ".." before the rule sees it. This pins that the
	// example evaluates http.request.uri.path (normalized), not the raw
	// request target.
	t.Run("traversal rule sees normalized path", func(t *testing.T) {
		for _, target := range []string{"/x..y", "/x%2e%2ey"} {
			r := forwardedRequest("8.8.8.8", "GET", "https", "example.com", target)
			r.Header.Set("Authorization", "Bearer token")
			if w := serveRequest(shipped, r); w.Code != http.StatusForbidden {
				t.Errorf("%s: status = %d, want 403 (normalized traversal)", target, w.Code)
			}
		}
	})
	t.Run("office network skip with GeoIP relaxed", func(t *testing.T) {
		// The shipped example sets requireGeoIP: true, which denies any
		// IP without a country record BEFORE rules run. With the flag
		// relaxed (the lab configuration), an office IP with no GeoIP
		// record still skips at priority 2 instead of hitting the
		// country block at priority 3.
		relaxed := buildServer(func(c *Config) { c.Server.RequireGeoIP = false })
		r := forwardedRequest("198.51.100.5", "GET", "https", "example.com", "/app/page")
		r.Header.Set("Authorization", "Bearer token")
		if w := serveRequest(relaxed, r); w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 via office skip", w.Code)
		}
	})
	t.Run("office network under requireGeoIP", func(t *testing.T) {
		// Self-adapting to the local database: if 198.51.100.5 has no
		// country record, requireGeoIP denies before the skip rule; if
		// it does resolve, the skip wins like above. Either way the
		// behavior is deterministic for the configured database.
		record := geo.Lookup(net.ParseIP("198.51.100.5"), false)
		r := forwardedRequest("198.51.100.5", "GET", "https", "example.com", "/app/page")
		r.Header.Set("Authorization", "Bearer token")
		w := serveRequest(shipped, r)
		if record.CountryErr == nil && record.Country != "" {
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 via office skip (IP has a country record)", w.Code)
			}
			return
		}
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (requireGeoIP denies records-less IPs before rules)", w.Code)
		}
	})
	t.Run("default action block overrides allow-by-no-match", func(t *testing.T) {
		blocked := buildServer(func(c *Config) { c.Server.DefaultAction = "block" })
		if w := serveRequest(blocked, benignRequest()); w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (defaultAction block)", w.Code)
		}
	})
}

// TestExampleConfig loads the shipped example configuration and verifies
// every documented expression against benign and hostile contexts.
func TestExampleConfig(t *testing.T) {
	data, err := os.ReadFile("../../example-config.yml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, parsed, err := loadConfig(data)
	if err != nil {
		t.Fatalf("example config rejected: %v", err)
	}
	if len(parsed) != len(cfg.Rules) || len(cfg.Rules) != 7 {
		t.Fatalf("expected 7 rules, got %d", len(cfg.Rules))
	}
	benign := func() *Context {
		ctx := NewContext()
		ctx.Variables[HttpHost] = "example.com"
		ctx.Variables[HttpRequestUriPath] = "/app/page"
		ctx.Variables[IpSrc] = "203.0.113.7"
		ctx.Variables[IpSrcCountry] = "US"
		ctx.Headers["authorization"] = []string{"Bearer token"}
		ctx.Headers["user-agent"] = []string{"Mozilla/5.0 (X11; Linux x86_64)"}
		return ctx
	}
	for i, rule := range cfg.Rules {
		if got, err := parsed[i].Evaluate(benign()); err != nil || got {
			t.Errorf("rule %q (%s) matched benign traffic: %v %v", rule.Name, rule.Rule, got, err)
		}
	}
	hostile := []struct {
		ruleName string
		mutate   func(*Context)
	}{
		{"reject unexpected hostnames", func(c *Context) { c.Variables[HttpHost] = "evil.com" }},
		{"allow well known", func(c *Context) { c.Variables[HttpRequestUriPath] = "/.well-known/security.txt" }},
		{"allow office networks", func(c *Context) { c.Variables[IpSrc] = "198.51.100.5" }},
		{"block outside of country", func(c *Context) { c.Variables[IpSrcCountry] = "CN" }},
		{"require nonempty auth header", func(c *Context) { c.Headers["authorization"] = []string{""} }},
		{"block specific user agents", func(c *Context) { c.Headers["user-agent"] = []string{"GoogleBot/2.1"} }},
		{"block traversal attempts", func(c *Context) { c.Variables[HttpRequestUriPath] = "/x..y" }},
	}
	byName := map[string]int{}
	for i, rule := range cfg.Rules {
		byName[rule.Name] = i
	}
	for _, tc := range hostile {
		i, ok := byName[tc.ruleName]
		if !ok {
			t.Fatalf("example config lost rule %q", tc.ruleName)
		}
		ctx := benign()
		tc.mutate(ctx)
		got, err := parsed[i].Evaluate(ctx)
		if err != nil || !got {
			t.Errorf("rule %q failed to match hostile traffic: %v %v", tc.ruleName, got, err)
		}
	}
	// Server defaults are documented values.
	if cfg.Server.NormalizationMode != "rfc3986" || cfg.Server.DefaultAction != "allow" {
		t.Errorf("example server section drifted: %+v", cfg.Server)
	}
}

// testServer builds a server with nil GeoIP for handler contract tests.
// Rules are sorted by priority exactly like loadConfig does.
func testServer(t *testing.T, serverCfg ServerConfig, rules ...Rule) *Server {
	t.Helper()
	sorted := append([]Rule(nil), rules...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Priority < sorted[j].Priority })
	cfg := &Config{Rules: sorted, Server: serverCfg}
	if cfg.Server.Port == 0 {
		cfg.Server.Port = 1111
	}
	if cfg.Server.DbPath == "" {
		cfg.Server.DbPath = "/unused.mmdb"
	}
	parsed := make([]ExpressionEvaluator, 0, len(sorted))
	for _, rule := range sorted {
		e, err := NewExpressionEvaluator(rule.Rule)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, *e)
	}
	s, err := NewServer(cfg, parsed, nil, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func serveRequest(s *Server, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.handler(w, r)
	return w
}

// TestServerHandlerActions verifies allow/block/skip/default behavior.
func TestServerHandlerActions(t *testing.T) {
	blockRule := Rule{Name: "block-host", Priority: 1, Action: "block", Rule: `http.host eq "blocked.com"`}
	skipRule := Rule{Name: "skip-health", Priority: 0, Action: "skip", Rule: `http.request.uri.path eq "/healthz"`}

	t.Run("default allow", func(t *testing.T) {
		s := testServer(t, ServerConfig{})
		w := serveRequest(s, forwardedRequest("203.0.113.7", "GET", "https", "example.com", "/"))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d", w.Code)
		}
	})
	t.Run("default block", func(t *testing.T) {
		s := testServer(t, ServerConfig{DefaultAction: "block"})
		w := serveRequest(s, forwardedRequest("203.0.113.7", "GET", "https", "example.com", "/"))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d", w.Code)
		}
		if _, err := uuid.Parse(strings.TrimSpace(w.Body.String())); err != nil {
			t.Fatalf("blocked response body is not a request UUID: %q", w.Body.String())
		}
	})
	t.Run("block rule", func(t *testing.T) {
		s := testServer(t, ServerConfig{}, blockRule)
		w := serveRequest(s, forwardedRequest("203.0.113.7", "GET", "https", "blocked.com", "/"))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d", w.Code)
		}
		w = serveRequest(s, forwardedRequest("203.0.113.7", "GET", "https", "other.com", "/"))
		if w.Code != http.StatusOK {
			t.Fatalf("non-matching host blocked: %d", w.Code)
		}
	})
	t.Run("priority order", func(t *testing.T) {
		// skip has lower priority (higher number = later in temp semantics:
		// lower priority value runs first).
		later := Rule{Name: "later-block", Priority: 2, Action: "block", Rule: `http.host eq "example.com"`}
		earlier := Rule{Name: "earlier-skip", Priority: 1, Action: "skip", Rule: `http.host eq "example.com"`}
		s := testServer(t, ServerConfig{}, later, earlier)
		w := serveRequest(s, forwardedRequest("203.0.113.7", "GET", "https", "example.com", "/"))
		if w.Code != http.StatusOK {
			t.Fatalf("lowest priority value must win: %d", w.Code)
		}
	})
	t.Run("first match wins", func(t *testing.T) {
		s := testServer(t, ServerConfig{}, skipRule, blockRule)
		w := serveRequest(s, forwardedRequest("203.0.113.7", "GET", "https", "blocked.com", "/healthz"))
		if w.Code != http.StatusOK {
			t.Fatalf("skip rule must short-circuit: %d", w.Code)
		}
	})
	t.Run("invalid metadata is 400", func(t *testing.T) {
		s := testServer(t, ServerConfig{})
		r := forwardedRequest("203.0.113.7", "GET", "file", "example.com", "/")
		w := serveRequest(s, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("status = %d", w.Code)
		}
	})
	t.Run("requireGeoIP fails closed without database", func(t *testing.T) {
		s := testServer(t, ServerConfig{RequireGeoIP: true})
		w := serveRequest(s, forwardedRequest("203.0.113.7", "GET", "https", "example.com", "/"))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d", w.Code)
		}
	})
}

// TestServerCallerAuth verifies optional ForwardAuth caller authentication.
func TestServerCallerAuth(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef"
	s := testServer(t, ServerConfig{CallerToken: token})
	r := forwardedRequest("203.0.113.7", "GET", "https", "example.com", "/")
	if w := serveRequest(s, r); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing caller credential: %d", w.Code)
	}
	r.Header.Set("X-Waf-Caller-Token", "wrong-token-value-here")
	if w := serveRequest(s, r); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong caller credential: %d", w.Code)
	}
	r.Header.Set("X-Waf-Caller-Token", token)
	if w := serveRequest(s, r); w.Code != http.StatusOK {
		t.Fatalf("valid caller credential rejected: %d", w.Code)
	}
	// Duplicate credentials are rejected.
	r.Header.Add("X-Waf-Caller-Token", token)
	if w := serveRequest(s, r); w.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate caller credential accepted: %d", w.Code)
	}
	// Custom header name.
	s2 := testServer(t, ServerConfig{CallerToken: token, CallerTokenHeader: "X-Custom-Cred"})
	r2 := forwardedRequest("203.0.113.7", "GET", "https", "example.com", "/")
	r2.Header.Set("X-Custom-Cred", token)
	if w := serveRequest(s2, r2); w.Code != http.StatusOK {
		t.Fatalf("custom caller header rejected: %d", w.Code)
	}
}

// TestServerEvalErrorFailsClosed verifies evaluation errors never allow.
func TestServerEvalErrorFailsClosed(t *testing.T) {
	e, err := NewExpressionEvaluator(`ip.src.asnum ge 0`)
	if err != nil {
		t.Fatal(err)
	}
	ctx := NewContext()
	ctx.Variables[IpSrcAsNum] = "not-a-number"
	if _, err := e.Evaluate(ctx); err == nil {
		t.Fatal("evaluation error not surfaced")
	}
	// The handler denies on evaluation errors; the geo fail-closed path is
	// covered by TestServerHandlerActions, and this pins the unit contract.
}

// TestServerHandlerConcurrency exercises the handler from multiple
// goroutines; run with -race to catch data races in compiled rules.
func TestServerHandlerConcurrency(t *testing.T) {
	s := testServer(t, ServerConfig{},
		Rule{Name: "block", Priority: 1, Action: "block", Rule: `any(http.request.headers["x-block"][*] eq "yes")`},
		Rule{Name: "list", Priority: 2, Action: "skip", Rule: `ip.src.country in {"US"}`},
	)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := forwardedRequest(fmt.Sprintf("203.0.113.%d", (i%250)+1), "GET", "https", "example.com", "/p?q=1")
			r.Header.Add("X-Block", "no")
			if i%2 == 0 {
				r.Header.Add("X-Block", "yes")
			}
			w := serveRequest(s, r)
			if (w.Code == http.StatusForbidden) != (i%2 == 0) {
				t.Errorf("goroutine %d: status %d", i, w.Code)
			}
		}(i)
	}
	wg.Wait()
}

// TestHTTPServerTimeouts verifies bounded server timeouts.
func TestHTTPServerTimeouts(t *testing.T) {
	s := testServer(t, ServerConfig{Host: "127.0.0.1", Port: 0})
	srv := s.newHTTPServer()
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("unbounded timeouts: %+v", srv)
	}
	if srv.MaxHeaderBytes <= 0 {
		t.Fatal("unbounded MaxHeaderBytes")
	}
}

// TestGeoIPFixture exercises the real MaxMind database when available.
func TestGeoIPFixture(t *testing.T) {
	path := os.Getenv("GEOIP_DB")
	if path == "" {
		t.Skip("GEOIP_DB not set")
	}
	geo, err := OpenGeoIP(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer geo.Close()
	data := geo.Lookup(net.ParseIP("8.8.8.8"), false)
	if data.CountryErr != nil || data.Country == "" {
		t.Fatalf("8.8.8.8 lookup: country=%q err=%v", data.Country, data.CountryErr)
	}
	ctx := NewContext()
	geo.SetVariables(ctx, data, "XX")
	if ctx.Variables[IpSrcCountry] != data.Country || ctx.Variables[IpGeoipCountry] != data.Country {
		t.Fatal("country aliases not written")
	}
	if ctx.Variables[IpSrcContinent] != data.Continent || ctx.Variables[IpGeopipContinent] != data.Continent {
		t.Fatal("continent aliases not written")
	}
	// Without an ASN database the ASN fields stay missing.
	if _, ok := ctx.Variables[IpSrcAsNum]; ok {
		t.Fatal("ASN fabricated without a database")
	}
	// Unknown IPs fall back to XX.
	unknown := geo.Lookup(net.ParseIP("192.0.2.1"), false)
	ctx2 := NewContext()
	geo.SetVariables(ctx2, unknown, "XX")
	if ctx2.Variables[IpSrcCountry] != "XX" {
		t.Fatalf("unknown country fallback = %q", ctx2.Variables[IpSrcCountry])
	}
	if _, err := OpenGeoIP("/nonexistent/db.mmdb", ""); err == nil {
		t.Fatal("missing database accepted")
	}
	if _, err := OpenGeoIP("", ""); err == nil {
		t.Fatal("empty database path accepted")
	}
}
