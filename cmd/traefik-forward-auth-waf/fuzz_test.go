package main

import (
	"strings"
	"testing"
)

// Bounded fuzz targets. Seeds run with the normal suite; run
// `go test -fuzz FuzzX -fuzztime 30s ./cmd/traefik-forward-auth-waf` for extended campaigns.

func FuzzNormalizeRequestURI(f *testing.F) {
	for _, seed := range []string{
		"/", "/a/b?c=d", "/a/../b", "/%2e%2e/admin", "/a%5Cb", "//a///b",
		"/a?x=%2Fy+z", "/é", "/%C3%A9", "/x?bad=%zz", "/x#frag", "/%",
		strings.Repeat("/seg", 64), "/." + strings.Repeat("/..", 64),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		for _, mode := range []NormMode{NormRaw, NormRFC3986, NormCloudflare} {
			// Must never panic; errors are acceptable, garbage results are not
			// reachable beyond the documented modes.
			uri, path, query, rawPath, err := normalizeRequestURI(raw, mode)
			if err != nil {
				continue
			}
			if !strings.HasPrefix(path, "/") {
				t.Fatalf("normalized path lost leading slash: %q from %q", path, raw)
			}
			if strings.ContainsAny(uri, "#\r\n\x00") {
				t.Fatalf("normalized URI contains forbidden bytes: %q", uri)
			}
			if rawPath != splitRawPath(raw) && mode == NormRaw {
				t.Fatalf("raw mode altered path: %q != %q", rawPath, raw)
			}
			_ = query
		}
	})
}

func splitRawPath(raw string) string {
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		return raw[:i]
	}
	return raw
}

func FuzzCompileRule(f *testing.F) {
	for _, seed := range []string{
		`http.host eq "a"`, `not any(http.request.headers["x"][*] eq "a")`,
		`ip.src in {10.0.0.0/8}`, `ip.src.asnum in {1..5}`, `http.host in $list`,
		`http.request.uri.path matches "a+"`, `ssl`, ``, `(`, `"unterminated`,
		`http.host wildcard "**"`, `len(http.request.headers) eq 1`,
		`http.host contains http.referer`, `[[[`, `has_key(http.request.cookies, "a")`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, rule string) {
		if len(rule) > 4096 {
			t.Skip()
		}
		e, err := NewExpressionEvaluator(rule)
		if err != nil {
			return
		}
		// A compiled rule must evaluate against any context without panicking.
		ctx := NewContext()
		ctx.Variables[HttpHost] = "a.example"
		ctx.Variables[IpSrc] = "10.0.0.1"
		ctx.Headers["x"] = []string{"a", "b"}
		_, _ = e.Evaluate(ctx)
		_, _ = e.Evaluate(NewContext())
	})
}

func FuzzParseQueryArgs(f *testing.F) {
	for _, seed := range []string{"a=1&b=2", "a", "=v", "&&", "a=1&a=2", "x=%2Fy+z", "a=1&b=2&a=3", strings.Repeat("k=v&", 64)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, query string) {
		args, names, values := parseQueryArgs(query)
		// names and values stay aligned: one entry per occurrence.
		if len(names) != len(values) {
			t.Fatalf("names/values misaligned: %v %v", names, values)
		}
		// The per-key map must account for exactly the occurrences in the
		// ordered arrays, and vice versa.
		counts := map[string]int{}
		for _, name := range names {
			counts[name]++
		}
		for name, count := range counts {
			if len(args[name]) != count {
				t.Fatalf("map/occurrence mismatch for %q: %d in names, %d in map", name, count, len(args[name]))
			}
		}
		if len(args) != len(counts) {
			t.Fatalf("map has keys absent from names: %v %v", args, names)
		}
	})
}

func FuzzParseCookies(f *testing.F) {
	for _, seed := range []string{"a=1; b=2", "a=1; a=2", "novalue", "=x", "a=1;;b=2", "s%65ssion=a; session=b", "a=%zz", "a=1; a="} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		cookies, order := parseCookies([]string{header})
		for _, name := range order {
			vals, ok := cookies[name]
			if !ok || len(vals) == 0 {
				t.Fatalf("ordered cookie %q missing from map", name)
			}
		}
		// Order holds each decoded name exactly once; the map never holds
		// more names than the order.
		if len(order) != len(cookies) {
			t.Fatalf("order/map mismatch: %v %v", order, cookies)
		}
		seen := map[string]bool{}
		for _, name := range order {
			if seen[name] {
				t.Fatalf("duplicate name in order: %q", name)
			}
			seen[name] = true
		}
	})
}
