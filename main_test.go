package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestPathFields(t *testing.T) {
	cases := []struct{ raw, path, query string }{
		{"/admin?next=/public", "/admin", "next=/public"},
		{"/%61dmin/%2E%2e/admin", "/admin", ""},
		{"/admin%2fusers", "/admin%2Fusers", ""},
		{"/admin%252fusers", "/admin%252fusers", ""},
		{"/a//../admin", "/a/admin", ""},
		{"/a/../admin/.", "/admin/", ""},
		{"/admin/..", "/", ""},
		{`/admin\x`, "/admin%5Cx", ""},
		{"/é", "/%C3%A9", ""},
		{"/admin?", "/admin", ""},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			uri, path, query, rawPath, err := normalizeRequestURI(tc.raw, NormRFC3986)
			if err != nil || path != tc.path || query != tc.query {
				t.Fatalf("got %q %q, %v; want %q %q", path, query, err, tc.path, tc.query)
			}
			want := tc.path
			if strings.Contains(tc.raw, "?") {
				want += "?" + tc.query
			}
			if uri != want || rawPath != strings.SplitN(tc.raw, "?", 2)[0] {
				t.Fatalf("wrong normalized URI/raw path: %q / %q", uri, rawPath)
			}
		})
	}
	for _, raw := range []string{"", "https://other/admin", "/%", "/%xx", "/x#frag", "/x?bad=%zz", "/x\x00"} {
		if _, _, _, _, err := normalizeRequestURI(raw, NormRFC3986); err == nil {
			t.Fatalf("invalid URI accepted: %q", raw)
		}
	}
}

func TestForwardedMetadataValidation(t *testing.T) {
	r := httptest.NewRequest("GET", "http://waf/", nil)
	for name, value := range map[string]string{"X-Forwarded-For": "8.8.8.8, 192.0.2.25", "X-Forwarded-Method": "GET", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "Example.test:8443", "X-Forwarded-Uri": "/%61dmin?x=1"} {
		r.Header.Set(name, value)
	}
	ctx, ip, err := requestContext(r)
	if err != nil {
		t.Fatal(err)
	}
	if ip.String() != "8.8.8.8" || ctx.Variables[HttpHost] != "Example.test" || ctx.Variables[HttpRequestUriPath] != "/admin" || ctx.Variables[HttpRequestFullUri] != "https://Example.test:8443/admin?x=1" {
		t.Fatalf("wrong metadata: %v", ctx.Variables)
	}
	for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Method", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Uri"} {
		t.Run(name, func(t *testing.T) {
			clone := r.Clone(r.Context())
			clone.Header.Del(name)
			if _, _, err := requestContext(clone); err == nil {
				t.Fatal("missing metadata accepted")
			}
			clone.Header = r.Header.Clone()
			clone.Header.Add(name, r.Header.Get(name))
			if _, _, err := requestContext(clone); err == nil {
				t.Fatal("duplicate metadata accepted")
			}
		})
	}
	for name, value := range map[string]string{"X-Forwarded-For": "8.8.8.8, invalid", "X-Forwarded-Method": "GET POST", "X-Forwarded-Proto": "file", "X-Forwarded-Host": "user@host", "X-Forwarded-Uri": "https://other/"} {
		clone := r.Clone(r.Context())
		clone.Header.Set(name, value)
		if _, _, err := requestContext(clone); err == nil {
			t.Fatalf("invalid metadata accepted: %s=%s", name, value)
		}
	}
	clone := r.Clone(r.Context())
	clone.Header.Add("X-Custom-Auth", "secret")
	clone.Header.Add("X-Custom-Auth", "wrong")
	if _, _, err := requestContext(clone); err == nil {
		t.Fatal("ambiguous credential accepted")
	}
}

func TestConfigValidationAndOrdering(t *testing.T) {
	server := "\nserver:\n  port: 1111\n  dbPath: /GeoLite2-Country.mmdb\n"
	for _, body := range []string{
		"rules:\n  - action: allow\n    rule: 'true'", "rules:\n  - action: block\n    rule: 'http.host eq \"a\" )'",
		"rules: []\nunknown: true", "rules: []\nserverTypo: {}", "rules: []\n---\nrules: []",
	} {
		if _, _, err := loadConfig([]byte(body + server)); err == nil {
			t.Fatalf("bad config accepted: %s", body)
		}
	}
	data := `rules:
  - name: first
    priority: 2
    action: block
    rule: 'true'
  - name: second
    priority: 2
    action: skip
    rule: 'true'
  - name: before
    priority: 1
    action: block
    rule: 'false'
` + server
	cfg, parsed, err := loadConfig([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 3 || cfg.Rules[0].Name != "before" || cfg.Rules[1].Name != "first" || cfg.Rules[2].Name != "second" {
		t.Fatal("equal-priority YAML ordering changed")
	}
}
