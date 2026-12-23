package main

import (
	"strings"
	"testing"
)

func TestCloudflareExpressions(t *testing.T) {
	ctx := NewContext()
	ctx.Variables = map[string]string{
		HttpHost: "WWW.example.com", HttpRequestUri: "/admin/users?next=/public", HttpRequestUriPath: "/admin/users",
		HttpRequestUriQuery: "next=/public", HttpRequestMethod: "GET", Proto: "http", UserAgent: "Mozilla/5.0 EVILBOT/1.0",
		IpSrc: "2001:db8::1", IpSrcAsNum: "64512", IpGeoipAsNum: "64512", IpSrcCountry: "US",
	}
	ctx.Headers = map[string][]string{"x-role": {"reader", "admin"}, "x-list": {"no, yes"}, "empty": {""}, "unicode": {"ÄBC"}}
	// HeaderNames/HeaderValues left nil: the engine derives the aligned
	// name/value arrays from the map (documented fallback for hand-built
	// contexts). Wire casing only exists in adapter-built contexts.
	cases := []struct {
		rule string
		want bool
	}{
		{`http.request.uri wildcard "/ADMIN*"`, true},
		{`http.user_agent wildcard "*evilbot*"`, true},
		{`http.request.uri.path strict wildcard "/Admin*"`, false},
		{`http.request.uri.path strict wildcard "/admin*"`, true},
		{`http.request.uri.path wildcard "admin*"`, false},
		{`http.request.uri.path contains "/users"`, true},
		{`http.host eq "www.example.com"`, false},
		{`lower(http.host) eq "www.example.com"`, true},
		{`upper(http.host) == "WWW.EXAMPLE.COM"`, true},
		{`http.request.method ne "get"`, true},
		{`http.request.uri eq "/admin/users"`, false},
		{`http.request.uri.path eq "/admin/users"`, true},
		{`http.request.uri.query eq "next=/public"`, true},
		{`http.host eq "WWW.example.com" or http.request.method eq "POST" and proto eq "https"`, true},
		{`not (http.host eq "WWW.example.com" or proto eq "https")`, false},
		{`not http.request.method eq "POST"`, true},
		{`true or false and false`, true},
		{`"a literal with spaces" eq "a literal with spaces"`, true},
		{`false xor true and true or false`, true},
		{`!false && true || false`, true},
		{`any(http.request.headers["x-role"][*] eq "admin")`, true},
		{`all(http.request.headers["x-role"][*] eq "admin")`, false},
		{`not any(http.request.headers["x-role"][*] eq "admin")`, false},
		{`any(http.request.headers["x-role"][*] eq "ADMIN")`, false},
		{`any(upper(http.request.headers["x-role"][*])[*] eq "ADMIN")`, true},
		{`any(lower(http.request.headers.names[*])[*] eq "x-role")`, true},
		{`http.request.headers["x-role"][1] eq "admin"`, true},
		{`http.request.headers["x-role"][0] eq "admin"`, false},
		{`http.request.headers["missing"][0] eq ""`, false},
		{`http.request.headers["missing"][0] ne ""`, true},
		{`http.request.headers["x-role"][99] eq ""`, false},
		{`http.request.headers["missing"][0] eq http.request.headers["x-role"][99]`, true},
		{`not any(http.request.headers["missing"][*] eq "admin")`, true},
		{`any(http.request.headers["empty"][*] eq "")`, true},
		{`any(http.request.headers["x-list"][*] eq "yes")`, false},
		{`any(http.request.headers["x-list"][*] contains "yes")`, true},
		{`lower(http.request.headers["unicode"][0]) eq "Äbc"`, true},
		{`lower(http.request.headers["unicode"][0]) eq "äbc"`, false},
		{`starts_with(http.request.uri.path, "/admin/")`, true},
		{`ends_with(lower(http.host), ".com")`, true},
		{`any(starts_with(http.request.headers["x-role"][*], "ad")[*])`, true},
		{`ip.src in {2001:db8::/32 192.0.2.0/24}`, true},
		{`ip.src eq 2001:0db8:0:0:0:0:0:1`, true},
		{`ip.src eq "2001:db8::1"`, true},
		{`ip.src ne 2001:db8::2`, true},
		{`ip.src.asnum in {64512 64513}`, true},
		{`ip.geoip.asnum ge 64512`, true},
		{`ip.src.country in {"MK" "US"}`, true},
		{`http.user_agent matches "EVILBOT/[0-9.]+"`, true},
		{`http.user_agent matches "ADBOT/[0-9.]+"`, false},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			e, err := NewExpressionEvaluator(tc.rule)
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.Evaluate(ctx)
			if err != nil || got != tc.want {
				t.Fatalf("got %v (%v), want %v", got, err, tc.want)
			}
		})
	}
}

func TestCloudflareWildcardLiterals(t *testing.T) {
	cases := []struct {
		rule, value string
		want        bool
	}{
		{`http.host wildcard r"a\*b"`, "a*b", true},
		{`http.host wildcard r"a\*b"`, "axxb", false},
		{`http.host wildcard r"a\\b"`, `a\b`, true},
		{`http.host wildcard "a?b"`, "acb", false},
		{`http.host wildcard "a?b"`, "a?b", true},
		{`http.host wildcard "[ab]"`, "a", false},
		{`http.host wildcard "[ab]"`, "[ab]", true},
		{`http.host wildcard "é*"`, "é/x", true},
		{`http.host wildcard r#"a"*"#`, `a"/b`, true},
		{`http.host wildcard "*"`, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.rule+tc.value, func(t *testing.T) {
			e, err := NewExpressionEvaluator(tc.rule)
			if err != nil {
				t.Fatal(err)
			}
			ctx := NewContext()
			ctx.Variables[HttpHost] = tc.value
			got, err := e.Evaluate(ctx)
			if err != nil || got != tc.want {
				t.Fatalf("got %v (%v), want %v", got, err, tc.want)
			}
		})
	}
}

func TestCloudflareRejectInvalidRules(t *testing.T) {
	cases := []string{
		`http.host eq "a" http.host eq "b"`, `http.host eq "a")`,
		`http.request.headers["x-role"] eq "admin"`,
		`http.request.headers["x-role"][*] eq "admin"`,
		`any(http.host eq "a")`, `any(http.request.headers["x"][*])`,
		`lower(http.request.headers["x"]) eq "a"`, `lower(http.host)`,
		`http.request.headers["X-Role"][0] eq "a"`,
		`http.request.headers.names[-1] eq "a"`,
		`http.request.headers.names["*"] eq "a"`,
		`http.request.headers.names[99999999999999999] eq "a"`,
		`http.host wildcard "**"`, `http.host wildcard r"a\x"`,
		`http.host wildcard http.user_agent`, `http.host strict "x"`,
		`ip.src in {"10.0.0.0/999"}`, `ip.src in {"not-an-ip"}`,
		`ip.src eq 2001:db8::g`, `ip.src eq "10.0.0.1/24"`,
		`ip.src.asnum eq "64512"`, `http.host eq 5`,
		`http.host in {"a"[0]}`,
		`lower() eq "a"`, `starts_with(http.host)`,
		`not`, `http.host eq`, `http.request.unknown eq "a"`,
		strings.Repeat("not ", 100) + "true", strings.Repeat(" ", 4097),
	}
	for _, rule := range cases {
		t.Run(rule, func(t *testing.T) {
			if _, err := NewExpressionEvaluator(rule); err == nil {
				t.Fatalf("invalid rule accepted: %s", rule)
			}
		})
	}
	// NOTE: `http.host matches "a"` was previously in the reject list because
	// the original engine did not implement `matches`. The Cloudflare rules
	// language defines `matches` (Go RE2 regex, partial match), so it is now
	// a valid expression and is covered by the positive test tables instead.
}
