package main

import (
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// Benchmarks for the hot paths. Run with:
//
//	go test -run '^$' -bench . -benchmem ./cmd/traefik-forward-auth-waf

func BenchmarkNormalizeRequestURI(b *testing.B) {
	raw := "/api/v1/users/12345/items?sort=name&page=2&filter=active%3Dtrue"
	for _, mode := range []NormMode{NormRaw, NormRFC3986, NormCloudflare} {
		b.Run(mode.String(), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, _, _, _, err := normalizeRequestURI(raw, mode); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkRemoveDotSegments shows linear scaling across input sizes.
func BenchmarkRemoveDotSegments(b *testing.B) {
	for _, segments := range []int{10, 100, 1000, 10000} {
		var sb strings.Builder
		for i := 0; i < segments; i++ {
			sb.WriteString("/segment")
		}
		for i := 0; i < segments; i++ {
			sb.WriteString("/..")
		}
		path := sb.String()
		b.Run(fmt.Sprintf("segments=%d", segments), func(b *testing.B) {
			b.SetBytes(int64(len(path)))
			for i := 0; i < b.N; i++ {
				removeDotSegments(path)
			}
		})
	}
}

func BenchmarkWildcardMatch(b *testing.B) {
	w, err := compileWildcard("*evilbot*", true)
	if err != nil {
		b.Fatal(err)
	}
	value := "Mozilla/5.0 (compatible; EvilBot/2.1; +http://example.bot)"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !w.match(value) {
			b.Fatal("no match")
		}
	}
}

func BenchmarkCompileRule(b *testing.B) {
	const rule = `any(http.request.headers["user-agent"][*] wildcard "*bot*") and not ip.src.country in {"CN" "RU"}`
	for i := 0; i < b.N; i++ {
		if _, err := NewExpressionEvaluator(rule); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEvaluateSubstring(b *testing.B) {
	e, err := NewExpressionEvaluator(`substring(http.request.uri.path, 1, -6) eq "api/v1"`)
	if err != nil {
		b.Fatal(err)
	}
	ctx := baseContext()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if matched, err := e.Evaluate(ctx); err != nil || !matched {
			b.Fatalf("matched = %v, error = %v", matched, err)
		}
	}
}

func BenchmarkEvaluateRule(b *testing.B) {
	e, err := NewExpressionEvaluator(`any(http.request.headers["user-agent"][*] wildcard "*bot*") and not ip.src.country in {"CN" "RU"}`)
	if err != nil {
		b.Fatal(err)
	}
	ctx := baseContext()
	ctx.Headers["user-agent"] = []string{"Mozilla/5.0"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := e.Evaluate(ctx); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRequestContext(b *testing.B) {
	opts := DefaultRequestOptions()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest("GET", "http://waf/", nil)
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		r.Header.Set("X-Forwarded-Method", "GET")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Host", "example.com")
		r.Header.Set("X-Forwarded-Uri", "/api/v1/items?page=2")
		r.Header.Add("User-Agent", "Mozilla/5.0")
		if _, _, err := requestContextWithOptions(r, opts); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkServerHandler measures the full decision path with a nil GeoIP
// database (the lookup itself is dominated by MaxMind mmap reads in
// production; see the Docker integration lab for end-to-end numbers).
func BenchmarkServerHandler(b *testing.B) {
	e, err := NewExpressionEvaluator(`http.host eq "blocked.com"`)
	if err != nil {
		b.Fatal(err)
	}
	parsed := []ExpressionEvaluator{*e}
	s, err := NewServer(&Config{
		Rules:  []Rule{{Name: "r", Priority: 1, Action: "block", Rule: `http.host eq "blocked.com"`}},
		Server: ServerConfig{Port: 1111, DbPath: "/unused.mmdb"},
	}, parsed, nil, zap.NewNop())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	w := httptest.NewRecorder()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest("GET", "http://waf/", nil)
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		r.Header.Set("X-Forwarded-Method", "GET")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Host", "example.com")
		r.Header.Set("X-Forwarded-Uri", "/api/v1/items?page=2")
		s.handler(w, r)
	}
}

// BenchmarkServerHandlerGeoIP measures the full decision path with the
// local Country database loaded (skipped when GEOIP_DB is unset): the
// per-request GeoIP read plus rule evaluation.
func BenchmarkServerHandlerGeoIP(b *testing.B) {
	dbPath := os.Getenv("GEOIP_DB")
	if dbPath == "" {
		b.Skip("GEOIP_DB not set")
	}
	geo, err := OpenGeoIP(dbPath, "")
	if err != nil {
		b.Fatal(err)
	}
	defer geo.Close()
	e, err := NewExpressionEvaluator(`any(http.request.headers["x-flag"][*] eq "yes") and http.host eq "blocked.com"`)
	if err != nil {
		b.Fatal(err)
	}
	parsed := []ExpressionEvaluator{*e}
	s, err := NewServer(&Config{
		Rules:  []Rule{{Name: "r", Priority: 1, Action: "block", Rule: `any(http.request.headers["x-flag"][*] eq "yes") and http.host eq "blocked.com"`}},
		Server: ServerConfig{Port: 1111, DbPath: dbPath},
	}, parsed, geo, zap.NewNop())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	w := httptest.NewRecorder()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest("GET", "http://waf/", nil)
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		r.Header.Set("X-Forwarded-Method", "GET")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-Host", "example.com")
		r.Header.Set("X-Forwarded-Uri", "/api/v1/items?page=2")
		r.Header.Add("X-Flag", "no")
		s.handler(w, r)
	}
}

// --- Large-list membership benchmarks (P3-1) --------------------------------

// setSizes covers a representative policy list, a large list and the
// documented per-list maximum.
var setSizes = []int{100, 1000, 10000}

func buildStringSet(n int) *compiledSet {
	values := make([]string, n)
	for i := range values {
		values[i] = fmt.Sprintf("agent-%d.example.com", i)
	}
	s, err := compileStringSet(values)
	if err != nil {
		panic(err)
	}
	return s
}

func buildNumberSet(n int) (*compiledSet, int64) {
	values := make([]string, n)
	for i := range values {
		values[i] = fmt.Sprintf("%d", 1000+i*7)
	}
	s, err := compileNumberSet(values)
	if err != nil {
		panic(err)
	}
	return s, 1000 + int64(n/2)*7
}

func buildIPSet(n int) (*compiledSet, net.IP) {
	// 10.x.y.0/24 style spread across /16 boundaries.
	values := make([]string, n)
	for i := range values {
		values[i] = fmt.Sprintf("10.%d.%d.7", i/256, i%256)
	}
	s, err := compileIPSet(values)
	if err != nil {
		panic(err)
	}
	half := n / 2
	return s, net.ParseIP(fmt.Sprintf("10.%d.%d.7", half/256, half%256))
}

func BenchmarkSetLookupString(b *testing.B) {
	for _, n := range setSizes {
		s := buildStringSet(n)
		hit := fmt.Sprintf("agent-%d.example.com", n/2)
		b.Run(fmt.Sprintf("size=%d/hit", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if !s.containsString(hit) {
					b.Fatal("miss")
				}
			}
		})
		b.Run(fmt.Sprintf("size=%d/miss", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if s.containsString("nope.example.com") {
					b.Fatal("hit")
				}
			}
		})
	}
}

func BenchmarkSetLookupNumber(b *testing.B) {
	for _, n := range setSizes {
		s, hit := buildNumberSet(n)
		b.Run(fmt.Sprintf("size=%d/hit", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if !s.containsNumber(hit) {
					b.Fatal("miss")
				}
			}
		})
		b.Run(fmt.Sprintf("size=%d/miss", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if s.containsNumber(-1) {
					b.Fatal("hit")
				}
			}
		})
	}
}

func BenchmarkSetLookupIP(b *testing.B) {
	for _, n := range setSizes {
		s, hit := buildIPSet(n)
		b.Run(fmt.Sprintf("size=%d/hit", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if !s.containsIP(hit) {
					b.Fatal("miss")
				}
			}
		})
		b.Run(fmt.Sprintf("size=%d/miss", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if s.containsIP(net.ParseIP("192.168.255.254")) {
					b.Fatal("hit")
				}
			}
		})
	}
}

func BenchmarkSetLookupMixed(b *testing.B) {
	// A realistic large policy list: exact IPs plus CIDRs plus ranges.
	const n = 10000
	values := make([]string, 0, n)
	for i := 0; i < n/2; i++ {
		values = append(values, fmt.Sprintf("10.%d.%d.7", i/256, i%256))
	}
	for i := 0; i < n/4; i++ {
		values = append(values, fmt.Sprintf("192.0.%d.0/24", i%256))
	}
	for i := 0; i < n/4; i++ {
		values = append(values, fmt.Sprintf("198.51.%d.1..198.51.%d.200", i%256, i%256))
	}
	s, err := compileIPSet(values)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("hit", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			// i=4999 is the last exact IP: 10.19.135.7.
			if !s.containsIP(net.ParseIP("10.19.135.7")) {
				b.Fatal("miss")
			}
		}
	})
	b.Run("miss", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if s.containsIP(net.ParseIP("172.16.0.1")) {
				b.Fatal("hit")
			}
		}
	})
}
