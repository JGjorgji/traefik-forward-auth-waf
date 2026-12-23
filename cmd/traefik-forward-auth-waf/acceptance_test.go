package main

import (
	"strings"
	"testing"
)

// Acceptance tests derived from the official Cloudflare Rules language
// documentation (https://developers.cloudflare.com/rules/), independent of
// the historical regressions in rule_engine_test.go.

// evalRule is a helper that compiles and evaluates one rule.
func evalRule(t *testing.T, rule string, ctx *Context) bool {
	t.Helper()
	e, err := NewExpressionEvaluator(rule)
	if err != nil {
		t.Fatalf("compile %q: %v", rule, err)
	}
	got, err := e.Evaluate(ctx)
	if err != nil {
		t.Fatalf("evaluate %q: %v", rule, err)
	}
	return got
}

func rejectRule(t *testing.T, rule string) {
	t.Helper()
	if _, err := NewExpressionEvaluator(rule); err == nil {
		t.Fatalf("invalid rule accepted: %q", rule)
	}
}

func baseContext() *Context {
	ctx := NewContext()
	ctx.Variables = map[string]string{
		HttpHost:                    "www.example.com",
		HttpRequestMethod:           "GET",
		HttpRequestUri:              "/api/v1/items?page=2",
		HttpRequestUriPath:          "/api/v1/items",
		HttpRequestUriQuery:         "page=2",
		HttpRequestUriPathExtension: "",
		HttpRequestFullUri:          "https://www.example.com/api/v1/items?page=2",
		HttpRequestScheme:           "https",
		Proto:                       "https",
		Ssl:                         "true",
		IpSrc:                       "203.0.113.50",
		IpSrcCountry:                "US",
		IpSrcContinent:              "NA",
		IpSrcAsNum:                  "64512",
		IpGeoipCountry:              "US",
		IpGeopipContinent:           "NA",
		IpGeoipAsNum:                "64512",
		UserAgent:                   "Mozilla/5.0",
		HttpRequestReferer:          "https://ref.example/start",
		HttpCookie:                  "session=abc; theme=dark",
	}
	ctx.Headers = map[string][]string{
		"user-agent":   {"Mozilla/5.0"},
		"content-type": {"application/json"},
		"x-role":       {"reader", "admin"},
		"x-empty":      {""},
		"x-comma":      {"no, yes"},
	}
	// Aligned name/value arrays: one name per value, sorted name order.
	ctx.HeaderNames = []string{"Content-Type", "User-Agent", "X-Empty", "X-Comma", "X-Role", "X-Role"}
	ctx.HeaderValues = []string{"application/json", "Mozilla/5.0", "", "no, yes", "reader", "admin"}
	ctx.Args = map[string][]string{"page": {"2"}, "tag": {"a", "b"}}
	ctx.ArgNames = []string{"page", "tag", "tag"}
	ctx.ArgValues = []string{"2", "a", "b"}
	ctx.Cookies = map[string][]string{"session": {"abc"}, "theme": {"dark"}}
	ctx.CookieOrder = []string{"session", "theme"}
	return ctx
}

// TestAcceptanceComparisonOperators covers eq/ne/lt/le/gt/ge with both word
// and symbol notation, including boundary values.
func TestAcceptanceComparisonOperators(t *testing.T) {
	ctx := baseContext()
	cases := []struct {
		rule string
		want bool
	}{
		{`http.host eq "www.example.com"`, true},
		{`http.host == "www.example.com"`, true},
		{`http.host eq "WWW.EXAMPLE.COM"`, false}, // strings compare case-sensitively
		{`http.host ne "other.com"`, true},
		{`http.host != "other.com"`, true},
		{`http.host ne "www.example.com"`, false},
		{`len(http.host) gt 10`, true},
		{`len(http.host) ge 15`, true},  // boundary: equal
		{`len(http.host) gt 15`, false}, // boundary: one over
		{`len(http.host) lt 16`, true},
		{`len(http.host) le 15`, true},
		{`http.request.method lt "H"`, true}, // "G" < "H"
		{`http.request.method gt "H"`, false},
		{`ip.src.asnum ge 64512`, true},
		{`ip.src.asnum le 64512`, true},
		{`ip.src.asnum eq 64512`, true},
		{`ip.src.asnum gt 64513`, false},
		{`ip.src.asnum lt -1`, false},
		{`ip.src.asnum ge -1`, true},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAcceptanceStringOperators covers contains, wildcard, strict wildcard,
// matches and ~.
func TestAcceptanceStringOperators(t *testing.T) {
	ctx := baseContext()
	cases := []struct {
		rule string
		want bool
	}{
		{`http.request.uri.path contains "/v1/"`, true},
		{`http.request.uri.path contains "/v2/"`, false},
		{`http.request.uri.path contains ""`, true}, // empty string is contained in everything
		{`http.host wildcard "*.EXAMPLE.com"`, true},
		{`http.host strict wildcard "*.example.com"`, true}, // case matches exactly
		{`http.host strict wildcard "*.EXAMPLE.com"`, false},
		{`http.host wildcard "www.*"`, true},
		{`http.request.uri.path wildcard "*items*"`, true},
		{`http.host wildcard "/api*"`, false}, // whole-value match against host
		{`http.host matches "^www\."`, true},
		{`http.host ~ "^www\."`, true}, // ~ is the C-style matches operator
		{`http.host matches "example"`, true},
		{`http.host matches "^example"`, false},
		// Per Cloudflare docs, * matches zero or more characters and crosses
		// slashes, so "/api/*" matches "/api/v1/items".
		{`http.request.uri.path wildcard "/api/*"`, true},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAcceptanceLogicalOperators covers and/or/xor/not with word and symbol
// notation and Cloudflare precedence (not > and > xor > or).
func TestAcceptanceLogicalOperators(t *testing.T) {
	ctx := baseContext()
	cases := []struct {
		rule string
		want bool
	}{
		{`http.host eq "www.example.com" and ssl`, true},
		{`http.host eq "www.example.com" && ssl`, true},
		{`ssl`, true},
		{`not ssl`, false},
		{`!ssl`, false},
		{`http.host eq "a" or http.host eq "www.example.com"`, true},
		{`http.host eq "a" || http.host eq "www.example.com"`, true},
		{`true ^^ false`, true},
		{`true ^^ true`, false},
		// Precedence: and binds tighter than or.
		{`false or true and false`, false},
		{`true or false and false`, true},
		// and binds tighter than xor; xor binds tighter than or.
		{`false xor true and true`, true}, // (true and true)=true; false xor true=true
		{`not http.host eq "a"`, true},
		{`not (http.host eq "www.example.com")`, false},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAcceptancePrecedenceExplicit pins the exact Cloudflare precedence with
// truth tables over three booleans.
func TestAcceptancePrecedenceExplicit(t *testing.T) {
	ctx := baseContext()
	cases := []struct {
		rule string
		want bool
	}{
		{`http.host eq "www.example.com" or http.host eq "x" and http.host eq "y"`, true},
		{`http.host eq "x" or http.host eq "y" and http.host eq "www.example.com"`, false},
		{`http.host eq "x" or http.host eq "y" and http.host eq "z"`, false},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAcceptanceFunctions exercises every supported function.
func TestAcceptanceFunctions(t *testing.T) {
	ctx := baseContext()
	ctx.Variables[HttpRequestUriPathExtension] = ""
	cases := []struct {
		rule string
		want bool
	}{
		{`lower(http.host) eq "www.example.com"`, true},
		{`upper(http.host) eq "WWW.EXAMPLE.COM"`, true},
		{`starts_with(http.request.uri.path, "/api")`, true},
		{`starts_with(http.request.uri.path, "/web")`, false},
		{`ends_with(http.request.uri.path, "/items")`, true},
		{`ends_with(http.request.uri.path, "/users")`, false},
		{`any(http.request.headers["x-role"][*] eq "admin")`, true},
		{`all(http.request.headers["x-role"][*] eq "admin")`, false},
		{`any(http.request.headers["x-role"][*] eq "reader")`, true},
		{`len(http.host) eq 15`, true},
		{`len(http.request.headers["x-role"]) eq 2`, true}, // hmm: direct array len
		{`url_decode(http.referer) eq "https://ref.example/start"`, true},
		{`has_key(http.request.headers, "x-role")`, true},
		{`has_key(http.request.headers, "x-missing")`, false},
		{`has_key(http.request.cookies, "session")`, true},
		{`has_key(http.request.uri.args, "page")`, true},
		{`coalesce(http.referer, http.user_agent) eq "https://ref.example/start"`, true},
		{`concat("https://", "example.com") eq "https://example.com"`, true},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	// trim/substring require a field or expression source, not a literal.
	ctxTrim := baseContext()
	ctxTrim.Variables[HttpRequestReferer] = "  padded  "
	if !evalRule(t, `trim(http.referer) eq "padded"`, ctxTrim) {
		t.Fatal("default trim failed")
	}
	if !evalRule(t, `trim_start(http.referer) eq "padded  "`, ctxTrim) {
		t.Fatal("trim_start failed")
	}
	if !evalRule(t, `trim_end(http.referer) eq "  padded"`, ctxTrim) {
		t.Fatal("trim_end failed")
	}
	rejectRule(t, `trim("  x  ") eq "x"`)
}

// TestAcceptanceFunctionEdges covers boundary and missing-value behavior of
// functions.
func TestAcceptanceFunctionEdges(t *testing.T) {
	ctx := baseContext()
	// len of missing is missing: Cloudflare docs example
	// `not len(http.request.uri.args["order"]) >= 0` is true.
	if !evalRule(t, `not len(http.request.uri.args["order"]) >= 0`, ctx) {
		t.Fatal("len(missing) >= 0 should be false (missing), so not is true")
	}
	// url_decode with plus and escapes.
	ctx2 := baseContext()
	ctx2.Variables[HttpRequestReferer] = "a%20b+c"
	if !evalRule(t, `url_decode(http.referer) eq "a b c"`, ctx2) {
		t.Fatal("url_decode should decode %20 and +")
	}
	ctx3 := baseContext()
	ctx3.Variables[HttpRequestReferer] = "%252F"
	if !evalRule(t, `url_decode(http.referer, "r") eq "/"`, ctx3) {
		t.Fatal("recursive url_decode should decode twice")
	}
	if !evalRule(t, `url_decode(http.referer) eq "%2F"`, ctx3) {
		t.Fatal("single url_decode should decode once")
	}
	// substring with negative indexes.
	ctx4 := baseContext()
	ctx4.Variables[HttpRequestReferer] = "hello world"
	for _, tc := range []struct {
		rule string
		want bool
	}{
		{`substring(http.referer, 0, 5) eq "hello"`, true},
		{`substring(http.referer, 0) eq "hello world"`, true},
		{`substring(http.referer, 0, 0) eq ""`, true},
		{`substring(http.referer, -5, -1) eq "worl"`, true},
		{`substring(http.referer, 8, 2) eq ""`, true},
		{`substring(http.referer, 100) eq ""`, true},
		{`substring(http.referer, 0, -100) eq ""`, true},
		{`substring(http.referer, 6) eq "world"`, true},
		{`substring(http.referer, -5) eq "world"`, true},
		{`substring(http.referer, -100, 100) eq "hello world"`, true},
		{`substring(http.referer, 5, 100) eq " world"`, true},
	} {
		if got := evalRule(t, tc.rule, ctx4); got != tc.want {
			t.Fatalf("%s: got %v want %v", tc.rule, got, tc.want)
		}
	}
	// trim with custom cutset.
	ctx5 := baseContext()
	ctx5.Variables[HttpRequestReferer] = "xxhelloxx"
	if !evalRule(t, `trim(http.referer, "x") eq "hello"`, ctx5) {
		t.Fatal("custom trim set failed")
	}
	// coalesce skips missing values.
	ctx6 := baseContext()
	delete(ctx6.Variables, HttpRequestReferer)
	if !evalRule(t, `coalesce(http.referer, http.user_agent) eq "Mozilla/5.0"`, ctx6) {
		t.Fatal("coalesce should skip missing first argument")
	}
	if evalRule(t, `coalesce(http.referer, http.user_agent) eq "https://ref.example/start"`, ctx6) {
		t.Fatal("coalesce returned missing value")
	}
	// any/all over an empty (missing) array.
	ctx7 := baseContext()
	if !evalRule(t, `not any(http.request.headers["missing"][*] eq "x")`, ctx7) {
		t.Fatal("any over missing array should be false")
	}
	if !evalRule(t, `all(http.request.headers["missing"][*] eq "x")`, ctx7) {
		t.Fatal("all over missing array should be true")
	}
}

// TestAcceptanceMissingValues pins Cloudflare's nil comparison table.
func TestAcceptanceMissingValues(t *testing.T) {
	empty := NewContext() // no variables at all
	cases := []struct {
		rule string
		want bool
	}{
		// Both sides missing.
		{`http.host eq http.referer`, true},
		{`http.host ne http.referer`, false},
		{`http.host lt http.referer`, false},
		{`http.host le http.referer`, true},
		{`http.host gt http.referer`, false},
		{`http.host ge http.referer`, true},
		// One side missing.
		{`http.host eq "x"`, false},
		{`http.host ne "x"`, true},
		{`http.host lt "x"`, false},
		{`http.host le "x"`, false},
		{`http.host gt "x"`, false},
		{`http.host ge "x"`, false},
		// Non-comparison operators never match missing values.
		{`http.host contains "x"`, false},
		{`http.host wildcard "*"`, false},
		{`http.host matches "x"`, false},
		{`http.host in {"x"}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, empty); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAcceptanceIPAddresses covers IPv4/IPv6 literals, CIDRs and explicit
// ranges in both quoted and unquoted form.
func TestAcceptanceIPAddresses(t *testing.T) {
	ctx := baseContext() // ip.src = 203.0.113.50
	cases := []struct {
		rule string
		want bool
	}{
		{`ip.src eq "203.0.113.50"`, true},
		{`ip.src eq 203.0.113.50`, true},
		{`ip.src ne "203.0.113.51"`, true},
		{`ip.src in {"203.0.113.0/24"}`, true},
		{`ip.src in {203.0.113.0/24}`, true},
		{`ip.src in {"198.51.100.0/24"}`, false},
		{`ip.src in {"198.51.100.3..198.51.100.7"}`, false},
		{`ip.src in {"203.0.113.40..203.0.113.60"}`, true},
		{`ip.src in {"203.0.113.40..203.0.113.49"}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	// IPv6.
	ctx6 := baseContext()
	ctx6.Variables[IpSrc] = "2001:db8::1"
	for _, tc := range []struct {
		rule string
		want bool
	}{
		{`ip.src eq "2001:db8::1"`, true},
		{`ip.src eq 2001:db8::1`, true},
		{`ip.src in {"2001:db8::/32"}`, true},
		{`ip.src in {"2001:db8::1..2001:db8::ff"}`, true},
		{`ip.src ne "2001:db8::2"`, true},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx6); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	// Mixed families never match.
	ctxMix := baseContext()
	ctxMix.Variables[IpSrc] = "2001:db8::1"
	if evalRule(t, `ip.src in {"192.0.2.0/24"}`, ctxMix) {
		t.Fatal("IPv6 address matched an IPv4 CIDR")
	}
}

// TestAcceptanceInvalidIPRules verifies startup rejection of malformed IP
// literals so a block rule can never silently never-match.
func TestAcceptanceInvalidIPRules(t *testing.T) {
	for _, rule := range []string{
		`ip.src eq 2001:db8::g`,
		`ip.src eq "10.0.0.1/24"`,
		`ip.src in {"not-an-ip"}`,
		`ip.src in {"10.0.0.0/999"}`,
		`ip.src in {"10.0.0.5..10.0.0.1"}`,
		`ip.src in {"2001:db8::1..10.0.0.1"}`,
	} {
		rejectRule(t, rule)
	}
}

// TestCIDRRejectedOutsideMembershipSets pins the review finding that
// `ip.src eq 192.0.2.0/24` was accepted and silently never matched. CIDRs
// are only valid inside `in` sets and named lists; scalar comparisons
// reject them (IPv4, IPv6, quoted and unquoted forms, either operand side)
// with the reason and the offending position in the error.
func TestCIDRRejectedOutsideMembershipSets(t *testing.T) {
	for _, rule := range []string{
		// Unquoted CIDR on either side.
		`ip.src eq 192.0.2.0/24`,
		`192.0.2.0/24 eq ip.src`,
		`ip.src ne 192.0.2.0/24`,
		// Quoted compatibility form, IPv4 and IPv6, either side.
		`ip.src eq "192.0.2.0/24"`,
		`"192.0.2.0/24" eq ip.src`,
		`ip.src ne "2001:db8::/32"`,
		`ip.src lt "10.0.0.0/8"`,
		`ip.src gt "2001:db8::/32"`,
	} {
		rejectRule(t, rule)
	}
	// The error names the reason and the position; loadConfig wraps it
	// with the rule name at the config level.
	_, err := NewExpressionEvaluator(`ip.src eq "192.0.2.0/24"`)
	if err == nil {
		t.Fatal("quoted CIDR accepted")
	}
	if !strings.Contains(err.Error(), "CIDR") || !strings.Contains(err.Error(), "byte") {
		t.Fatalf("error lacks reason/position: %v", err)
	}
	// Valid forms stay accepted: single IPs (both quoting styles) and CIDR
	// membership via inline sets and named lists.
	ctx := baseContext()
	for _, rule := range []string{
		`ip.src eq 203.0.113.50`,
		`ip.src eq "203.0.113.50"`,
		`ip.src in {192.0.2.0/24 203.0.113.0/24}`,
		`ip.src in {"203.0.113.0/24"}`,
	} {
		if !evalRule(t, rule, ctx) {
			t.Errorf("%s did not match 203.0.113.50", rule)
		}
	}
	lists, err := compileLists(map[string]ListConfig{
		"offices": {Type: "ip", Values: []string{"203.0.113.0/24"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewExpressionEvaluatorWithLists(`ip.src in $offices`, lists)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := e.Evaluate(ctx); err != nil || !ok {
		t.Fatalf("named CIDR list membership: %v %v", ok, err)
	}
}

// TestAcceptanceIntegerRanges covers integer set membership and negative
// integers.
func TestAcceptanceIntegerRanges(t *testing.T) {
	ctx := baseContext() // asnum 64512
	for _, tc := range []struct {
		rule string
		want bool
	}{
		{`ip.src.asnum in {64512}`, true},
		{`ip.src.asnum in {64511 64513}`, false},
		{`ip.src.asnum in {64000..65000}`, true},
		{`ip.src.asnum in {64512..64512}`, true},
		{`ip.src.asnum in {65000..66000}`, false},
		{`ip.src.asnum in {-10..-1}`, false},
		{`ip.src.asnum lt -1`, false},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	// Boundary: range endpoints are inclusive.
	ctxEdge := baseContext()
	ctxEdge.Variables[IpSrcAsNum] = "64000"
	if !evalRule(t, `ip.src.asnum in {64000..65000}`, ctxEdge) {
		t.Fatal("lower range endpoint must be inclusive")
	}
	ctxEdge.Variables[IpSrcAsNum] = "65000"
	if !evalRule(t, `ip.src.asnum in {64000..65000}`, ctxEdge) {
		t.Fatal("upper range endpoint must be inclusive")
	}
	// Invalid ranges are rejected at startup.
	rejectRule(t, `ip.src.asnum in {5..1}`)
	rejectRule(t, `ip.src.asnum in {abc}`)
}

// TestAcceptanceHeaders covers header array semantics: lowercase keys,
// multiple values, indexing, no implicit comma splitting, missing vs empty.
func TestAcceptanceHeaders(t *testing.T) {
	ctx := baseContext()
	cases := []struct {
		rule string
		want bool
	}{
		// Lowercase wire headers are addressed case-insensitively.
		{`http.request.headers["content-type"][0] eq "application/json"`, true},
		// Multiple values keep their order and are not split on commas.
		{`http.request.headers["x-role"][0] eq "reader"`, true},
		{`http.request.headers["x-role"][1] eq "admin"`, true},
		{`http.request.headers["x-role"][2] eq "admin"`, false}, // out of bounds: missing
		{`any(http.request.headers["x-comma"][*] eq "yes")`, false},
		{`any(http.request.headers["x-comma"][*] contains "yes")`, true},
		// Missing vs empty.
		{`http.request.headers["x-empty"][0] eq ""`, true},
		{`http.request.headers["x-missing"][0] eq ""`, false},
		{`http.request.headers["x-missing"][0] ne ""`, true},
		{`http.request.headers["x-missing"][0] eq http.request.headers["x-also-missing"][0]`, true},
		// names/values arrays.
		{`any(http.request.headers.names[*] eq "X-Role")`, true},
		{`any(lower(http.request.headers.names[*])[*] eq "x-role")`, true},
		{`any(http.request.headers.values[*] eq "admin")`, true},
		// One name per value: x-role contributes two entries.
		{`len(http.request.headers.names) eq 6`, true},
		{`len(http.request.headers.values) eq 6`, true},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	// Uppercase header map keys are a configuration mistake and must be
	// rejected so policies cannot silently miss headers.
	rejectRule(t, `http.request.headers["X-Role"][0] eq "admin"`)
	// Bare array comparisons are rejected.
	rejectRule(t, `http.request.headers["x-role"] eq "admin"`)
	rejectRule(t, `http.request.headers["x-role"][*] eq "admin"`)
	// Bare map fields are only valid inside has_key.
	rejectRule(t, `http.request.headers eq "x"`)
	rejectRule(t, `len(http.request.headers) eq 1`)
	rejectRule(t, `http.request.headers in {"x"}`)
}

// TestAcceptanceQueryAndCookieFields covers uri.args, cookies and http.cookie.
func TestAcceptanceQueryAndCookieFields(t *testing.T) {
	ctx := baseContext()
	cases := []struct {
		rule string
		want bool
	}{
		{`http.request.uri.args["page"][0] eq "2"`, true},
		{`any(http.request.uri.args["tag"][*] eq "b")`, true},
		{`all(http.request.uri.args["tag"][*] ne "c")`, true},
		{`http.request.uri.args["missing"][0] eq ""`, false},
		// names/values hold every occurrence in wire order.
		{`any(http.request.uri.args.names[*] eq "tag")`, true},
		{`any(http.request.uri.args.values[*] eq "a")`, true},
		{`len(http.request.uri.args.names) eq 3`, true},
		{`len(http.request.uri.args.values) eq 3`, true},
		// Cookies are Map<Array<String>>: index or expand the value array.
		{`http.request.cookies["session"][0] eq "abc"`, true},
		{`http.request.cookies["theme"][0] eq "dark"`, true},
		{`any(http.request.cookies["session"][*] eq "abc")`, true},
		{`http.request.cookies["missing"][0] eq ""`, false},
		{`http.cookie contains "session=abc"`, true},
		{`http.request.cookies["session"][0] eq http.request.cookies["theme"][0]`, false},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	// Unindexed cookie arrays are rejected like other map arrays.
	rejectRule(t, `http.request.cookies["session"] eq "abc"`)
	// Repeated cookie names merge their values in request order.
	merge := baseContext()
	merge.Cookies["session"] = []string{"abc", "second"}
	if !evalRule(t, `any(http.request.cookies["session"][*] eq "second")`, merge) {
		t.Fatal("merged cookie values not visible through any()")
	}
	if !evalRule(t, `len(http.request.cookies["session"]) eq 2`, merge) {
		t.Fatal("merged cookie length wrong")
	}
	if evalRule(t, `http.request.cookies["session"][1] eq "abc"`, merge) {
		t.Fatal("cookie value order not preserved")
	}
}

// TestAcceptanceGeoFields covers country/continent/ASN aliases and the
// documented ASN-missing semantics.
func TestAcceptanceGeoFields(t *testing.T) {
	ctx := baseContext()
	for _, tc := range []struct {
		rule string
		want bool
	}{
		{`ip.src.country eq "US"`, true},
		{`ip.geoip.country eq "US"`, true},
		{`ip.src.continent eq "NA"`, true},
		{`ip.geoip.continent eq "NA"`, true},
		{`ip.src.asnum eq 64512`, true},
		{`ip.geoip.asnum eq 64512`, true},
		{`ip.src.country in {"MK" "US"}`, true},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	// Without an ASN database the field is missing, never fabricated.
	ctxNoASN := baseContext()
	delete(ctxNoASN.Variables, IpSrcAsNum)
	delete(ctxNoASN.Variables, IpGeoipAsNum)
	if evalRule(t, `ip.src.asnum eq 0`, ctxNoASN) {
		t.Fatal("missing asnum must not compare as 0")
	}
	if !evalRule(t, `not ip.src.asnum eq 0`, ctxNoASN) {
		t.Fatal("missing asnum eq 0 must be false")
	}
}

// TestAcceptanceLocalExtensionFields documents the retained local fields.
func TestAcceptanceLocalExtensionFields(t *testing.T) {
	ctx := baseContext()
	ctx.Variables[AuthHeader] = "token-value"
	for _, tc := range []struct {
		rule string
		want bool
	}{
		{`proto eq "https"`, true},
		{`authheader eq "token-value"`, true},
		{`ssl`, true},
		{`not ssl`, false},
		{`http.request.scheme eq "https"`, true},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	// Boolean comparison operators are not supported.
	rejectRule(t, `ssl eq true`)
	rejectRule(t, `ssl gt false`)
	// Comparison operators on bare boolean fields are rejected; bare use is fine.
}

// TestAcceptanceNamedLists covers $list references and their validation.
func TestAcceptanceNamedLists(t *testing.T) {
	lists, err := compileLists(map[string]ListConfig{
		"countries": {Type: "string", Values: []string{"US", "MK"}},
		"offices":   {Type: "ip", Values: []string{"198.51.100.0/24", "203.0.113.50"}},
		"ports":     {Type: "integer", Values: []string{"80", "443", "64000..65000"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := baseContext()
	cases := []struct {
		rule string
		want bool
	}{
		{`ip.src.country in $countries`, true},
		{`ip.src in $offices`, true},
		{`ip.src.asnum in $ports`, true},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			e, err := NewExpressionEvaluatorWithLists(tc.rule, lists)
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.Evaluate(ctx)
			if err != nil || got != tc.want {
				t.Fatalf("got %v (%v), want %v", got, err, tc.want)
			}
		})
	}
	// Type mismatch and undefined lists are startup errors.
	for _, rule := range []string{
		`ip.src in $countries`,
		`ip.src.country in $offices`,
		`ip.src.asnum in $offices`,
		`ip.src in $undefined`,
	} {
		if _, err := NewExpressionEvaluatorWithLists(rule, lists); err == nil {
			t.Fatalf("accepted invalid list rule %q", rule)
		}
	}
	// Invalid list definitions are rejected.
	for _, bad := range []struct {
		name  string
		lists map[string]ListConfig
	}{
		{"bad name", map[string]ListConfig{"Bad-Name": {Type: "string", Values: []string{"x"}}}},
		{"bad type", map[string]ListConfig{"x": {Type: "float", Values: []string{"1"}}}},
		{"empty", map[string]ListConfig{"x": {Type: "string", Values: nil}}},
		{"bad value", map[string]ListConfig{"x": {Type: "ip", Values: []string{"nope"}}}},
	} {
		if _, err := compileLists(bad.lists); err == nil {
			t.Fatalf("accepted invalid list %s", bad.name)
		}
	}
}

// TestAcceptanceResourceLimits verifies the documented bounds.
func TestAcceptanceResourceLimits(t *testing.T) {
	// Expression length.
	rejectRule(t, strings.Repeat(" ", maxExpressionLength+1))
	rejectRule(t, `http.host eq "`+strings.Repeat("a", maxExpressionLength)+`"`)
	// Nesting depth.
	deep := strings.Repeat("not ", maxExpressionDepth+1) + "true"
	rejectRule(t, deep)
	rejectRule(t, strings.Repeat("(", maxExpressionDepth+2)+"true"+strings.Repeat(")", maxExpressionDepth+2))
	// Regex count per rule.
	var sb strings.Builder
	sb.WriteString(`http.host eq "x"`)
	for i := 0; i <= maxRegexesPerRule; i++ {
		sb.WriteString(` or http.host matches "a"`)
	}
	if _, err := NewExpressionEvaluator(sb.String()); err == nil {
		t.Fatal("rule with more than maxRegexesPerRule regexes accepted")
	}
	// Wildcard star limit.
	stars := strings.TrimSuffix(strings.Repeat("*a", maxWildcardStars+1), "a")
	rejectRule(t, `http.host wildcard "`+stars+`"`)
	rejectRule(t, `http.host wildcard "**"`)
	// Inline set size. Integer elements keep 1025 elements inside the
	// expression-length limit so the element limit itself is what rejects.
	items := make([]string, 0, maxInlineSetElements+1)
	for i := 0; i <= maxInlineSetElements; i++ {
		items = append(items, "1")
	}
	rejectRule(t, `ip.src.asnum in {`+strings.Join(items, " ")+`}`)
	// A set at the limit is accepted.
	atLimit := make([]string, 0, maxInlineSetElements)
	for i := 0; i < maxInlineSetElements; i++ {
		atLimit = append(atLimit, "1")
	}
	if _, err := NewExpressionEvaluator(`ip.src.asnum in {` + strings.Join(atLimit, " ") + `}`); err != nil {
		t.Fatalf("set at documented limit rejected: %v", err)
	}
}

// TestAcceptanceBackwardCompatibility pins behavior carried over from the
// original single-file engine (legacy header expressions, quoted IPs,
// GeoIP aliases, proto field, boolean precedence).
func TestAcceptanceBackwardCompatibility(t *testing.T) {
	ctx := baseContext()
	ctx.Headers["x-custom-header"] = []string{"custom-value"}
	ctx.HeaderNames = append(ctx.HeaderNames, "X-Custom-Header")
	ctx.HeaderValues = append(ctx.HeaderValues, "custom-value")
	for _, tc := range []struct {
		rule string
		want bool
	}{
		// Legacy header access style.
		{`http.request.headers["x-custom-header"][0] eq "custom-value"`, true},
		// Legacy quoted IP comparison.
		{`ip.src eq "203.0.113.50"`, true},
		// Legacy GeoIP alias fields.
		{`ip.geoip.country eq ip.src.country`, true},
		// Legacy proto extension.
		{`proto eq "https"`, true},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAcceptanceFieldFieldComparisons verifies that two fields can be
// compared directly (Cloudflare allows field-to-field comparisons).
func TestAcceptanceFieldFieldComparisons(t *testing.T) {
	ctx := baseContext()
	for _, tc := range []struct {
		rule string
		want bool
	}{
		{`http.host eq http.referer`, false},
		{`ip.src.country eq ip.geoip.country`, true},
		{`len(http.host) eq len(http.referer)`, false},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			if got := evalRule(t, tc.rule, ctx); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	// Dynamic RHS is rejected for operators that require literals.
	rejectRule(t, `http.host contains http.referer`)
	rejectRule(t, `http.host wildcard http.referer`)
	rejectRule(t, `http.host matches http.referer`)
	rejectRule(t, `http.host in http.referer`)
}

// TestAcceptanceFunctionTypeErrors pins startup type checking.
func TestAcceptanceFunctionTypeErrors(t *testing.T) {
	for _, rule := range []string{
		`lower(5) eq "a"`,
		`upper(http.request.method) gt 5`,
		`starts_with(http.host)`,
		`starts_with(http.host, 5)`,
		`any(http.host eq "a")`,
		`all(http.host)`,
		`len(ssl) eq 1`,
		`url_decode(5) eq "a"`,
		`url_decode(http.host, "x") eq "a"`,
		`has_key(http.host, "a")`,
		`has_key(http.request.headers, 5)`,
		`coalesce(http.host, ip.src) eq "a"`,
		`concat(http.host, ip.src) eq "a"`,
		`trim(5) eq "a"`,
		`trim(http.host, "aa") eq "a"`, // duplicate bytes in trim set
		`substring(http.host, "a") eq "a"`,
		`substring(http.host, -1.5) eq "a"`,
		`substring(http.host, len(http.host)) eq "a"`,
		`substring(http.host, 0, ip.src.asnum) eq "a"`,
		`substring(http.host, -9223372036854775809) eq "a"`,
		`substring(http.host, 0, 9223372036854775808) eq "a"`,
		`unknown_func(http.host)`,
	} {
		rejectRule(t, rule)
	}
	// Nested transformations stay valid.
	ctx := baseContext()
	if !evalRule(t, `upper(lower(upper(http.host))) eq "WWW.EXAMPLE.COM"`, ctx) {
		t.Fatal("nested case transformations failed")
	}
}
