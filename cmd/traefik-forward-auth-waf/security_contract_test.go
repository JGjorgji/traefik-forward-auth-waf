//go:build securitylab

package main

// Adversarial contracts intentionally fail against vulnerable behavior. Keep
// outside the ordinary Go suite: the lab copies this file into its unit image.
import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestSecurityRejectTrailingRuleTokens(t *testing.T) {
	for _, rule := range []string{
		`http.host eq "public.lab" )`,
		`(http.host eq "public.lab") (http.request.method eq "POST")`,
		`http.host eq "public.lab" "ignored"`,
	} {
		t.Run(rule, func(t *testing.T) {
			if _, err := NewExpressionEvaluator(rule); err == nil {
				t.Fatalf("accepted partially parsed security rule: %s", rule)
			}
		})
	}
}

func TestSecurityGlobCrossesPathSeparators(t *testing.T) {
	cases := []struct{ rule, field, value string }{
		{`http.request.uri wildcard "/admin*"`, HttpRequestUri, "/admin/users/alice"},
		{`any(http.request.headers["user-agent"][*] wildcard "*evilbot*")`, UserAgent, "Mozilla/5.0 evilbot/1.0"},
	}
	for _, tc := range cases {
		t.Run(tc.value, func(t *testing.T) {
			e, err := NewExpressionEvaluator(tc.rule)
			if err != nil {
				t.Fatal(err)
			}
			ctx := NewContext()
			ctx.Variables[tc.field] = tc.value
			if tc.field == UserAgent {
				ctx.Headers["user-agent"] = []string{tc.value}
			}
			matched, err := e.Evaluate(ctx)
			if err != nil || !matched {
				t.Fatalf("expected HTTP string wildcard to match; got matched=%v err=%v", matched, err)
			}
		})
	}
}

func TestSecurityDocumentedUserAgentField(t *testing.T) {
	if _, err := NewExpressionEvaluator(`http.user_agent wildcard "*evilbot*"`); err != nil {
		t.Fatalf("documented field is rejected: %v", err)
	}
}

func TestSecurityAnyNegation(t *testing.T) {
	e, err := NewExpressionEvaluator(`not any(http.request.headers["x-role"][*] eq "admin")`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		values []string
		want   bool
	}{
		{[]string{"reader", "admin"}, false}, {[]string{"reader"}, true}, {nil, true},
	} {
		ctx := NewContext()
		ctx.Headers["x-role"] = tc.values
		got, err := e.Evaluate(ctx)
		if err != nil || got != tc.want {
			t.Fatalf("not any(%v): got %v, %v; want %v", tc.values, got, err, tc.want)
		}
	}
}

func TestSecurityBooleanPrecedence(t *testing.T) {
	// Explicitly grouped rules work today. This contract exposes the difference
	// from conventional AND-before-OR in unparenthesized configurations.
	e, err := NewExpressionEvaluator(`http.host eq "public.lab" or http.request.method eq "POST" and proto eq "https"`)
	if err != nil {
		t.Fatal(err)
	}
	ctx := NewContext()
	ctx.Variables[HttpHost] = "public.lab"
	ctx.Variables[HttpRequestMethod] = "GET"
	ctx.Variables[Proto] = "http"
	matched, err := e.Evaluate(ctx)
	if err != nil || !matched {
		t.Fatalf("AND-before-OR contract violated; got %v, %v (parenthesize rules)", matched, err)
	}
}

func TestSecurityInvalidCIDRRejected(t *testing.T) {
	if _, err := NewExpressionEvaluator(`ip.src in {"10.0.0.0/999"}`); err == nil {
		t.Fatal("invalid CIDR accepted; a block rule can silently never match")
	}
}

func securityServer(t *testing.T, rules []Rule, require bool) *Server {
	t.Helper()
	path := os.Getenv("GEOIP_DB")
	if path == "" {
		t.Fatal("GEOIP_DB is required for these contracts")
	}
	geo, err := OpenGeoIP(path, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { geo.Close() })
	cfg := &Config{Server: ServerConfig{RequireGeoIP: require}}
	s, err := NewServer(cfg, nil, geo, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	s.rules = rules
	for _, rule := range rules {
		e, err := NewExpressionEvaluator(rule.Rule)
		if err != nil {
			t.Fatal(err)
		}
		s.parsedRules = append(s.parsedRules, *e)
	}
	return s
}

func securityRequest(s *Server, xff string, extra http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "http://waf/", nil)
	r.RemoteAddr = "192.0.2.25:1234"
	r.Header.Set("X-Forwarded-Method", "GET")
	r.Header.Set("X-Forwarded-Host", "public.lab")
	r.Header.Set("X-Forwarded-Proto", "http")
	r.Header.Set("X-Forwarded-Uri", "/")
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	for k, values := range extra {
		r.Header[k] = values
	}
	w := httptest.NewRecorder()
	s.handler(w, r)
	return w
}

func TestSecurityGeoIPFixture(t *testing.T) {
	s := securityServer(t, nil, true)
	code, err := s.getCountryByIP(net.ParseIP("8.8.8.8"))
	if err != nil || code == "" {
		t.Fatalf("real GeoIP fixture lookup failed: country=%q err=%v", code, err)
	}
	t.Logf("local GeoIP fixture resolves 8.8.8.8 to %s", code)
}

func TestSecurityRequireGeoIPRejectsUnknown(t *testing.T) {
	s := securityServer(t, nil, true)
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "192.0.2.1", "::1", "2001:db8::1"} {
		t.Run(ip, func(t *testing.T) {
			if w := securityRequest(s, ip, nil); w.Code != http.StatusForbidden {
				t.Fatalf("requireGeoIP=true accepted unknown country: %s (status %d)", ip, w.Code)
			}
		})
	}
}

func TestSecurityMalformedIdentityDenied(t *testing.T) {
	s := securityServer(t, nil, false)
	for _, ip := range []string{"", "garbage", ", 8.8.8.8", "8.8.8.8:1234", "127.0.0.1\x00"} {
		t.Run(ip, func(t *testing.T) {
			if w := securityRequest(s, ip, nil); w.Code != http.StatusBadRequest {
				t.Fatalf("malformed identity accepted: %q (status %d)", ip, w.Code)
			}
		})
	}
}

func TestSecurityRepeatedHeaderDeny(t *testing.T) {
	s := securityServer(t, []Rule{{Name: "deny", Action: "block", Rule: `any(http.request.headers["x-blocked"][*] eq "yes")`}}, false)
	w := securityRequest(s, "8.8.8.8", http.Header{"X-Blocked": {"no", "yes"}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("deny token in second header ignored: status %d", w.Code)
	}
}

func TestSecurityExplicitDefaultDeny(t *testing.T) {
	s := securityServer(t, []Rule{
		{Name: "allow public", Action: "skip", Rule: `http.host eq "public.lab"`},
		{Name: "catch all", Action: "block", Rule: `http.host wildcard "*"`},
	}, false)
	if w := securityRequest(s, "8.8.8.8", nil); w.Code != 200 {
		t.Fatalf("allow rule failed: %d", w.Code)
	}
	w := securityRequest(s, "8.8.8.8", http.Header{"X-Forwarded-Host": {"private.lab"}})
	if w.Code != 403 {
		t.Fatalf("default deny failed: %d", w.Code)
	}
}

func FuzzSecurityParserNoPanic(f *testing.F) {
	for _, seed := range []string{
		`http.host eq "public.lab"`, `not any(http.request.headers["x-role"][*] eq "admin")`,
		`any(lower(http.request.headers["authorization"][*])[*] eq "token")`, "(", "", strings.Repeat("(", 64),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, rule string) {
		if len(rule) > 4096 {
			t.Skip()
		}
		e, err := NewExpressionEvaluator(rule)
		if err == nil {
			_, _ = e.Evaluate(NewContext())
		}
	})
}
