package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// captureLogger builds a JSON logger writing into a shared buffer so
// decision logs can be inspected field-by-field.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
	l   *zap.Logger
}

func newLogCapture() *logCapture {
	c := &logCapture{}
	enc := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	c.l = zap.New(zapcore.NewCore(enc, zapcore.AddSync(&safeBuffer{c}), zap.DebugLevel))
	return c
}

type safeBuffer struct {
	c *logCapture
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.c.mu.Lock()
	defer b.c.mu.Unlock()
	return b.c.buf.Write(p)
}

// entries decodes the captured JSON lines.
func (c *logCapture) entries(t *testing.T) []map[string]any {
	t.Helper()
	c.mu.Lock()
	lines := strings.Split(strings.TrimSpace(c.buf.String()), "\n")
	c.mu.Unlock()
	var out []map[string]any
	for _, line := range lines {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line not JSON: %v (%s)", err, line)
		}
		out = append(out, m)
	}
	return out
}

// Synthetic secrets that must never appear in any log line, whatever the
// decision path.
const (
	secretQuery  = "SYNTHQUERYVALUE-9f3a"
	secretCookie = "SYNTHCOOKIEVALUE-77bc"
	secretToken  = "SYNTHCALLERTOKEN-2d81"
	secretHeader = "SYNTHHEADERVALUE-44e0"
)

// loggingServer builds a server like testServer but with a capturing
// logger.
func loggingServer(t *testing.T, cap *logCapture, cfg ServerConfig, rules ...Rule) *Server {
	t.Helper()
	s := testServer(t, cfg, rules...)
	s.logger = cap.l
	return s
}

// secretRequest builds a request carrying synthetic secrets in the query
// string, a cookie and a header; uri defaults to a secret-carrying path.
func secretRequest(caller, uri string) *http.Request {
	if uri == "" {
		uri = "/p?q=" + secretQuery + "&token=" + secretQuery
	}
	r := forwardedRequest("203.0.113.7", "GET", "https", "example.com", uri)
	r.AddCookie(&http.Cookie{Name: "session", Value: secretCookie})
	r.Header.Set("X-Secret", secretHeader)
	if caller != "" {
		r.Header.Set("X-Waf-Caller-Token", caller)
	}
	return r
}

// assertNoSecrets scans every captured line for synthetic secrets.
func assertNoSecrets(t *testing.T, cap *logCapture) {
	t.Helper()
	secrets := map[string]string{
		"query":  secretQuery,
		"cookie": secretCookie,
		"token":  secretToken,
		"header": secretHeader,
	}
	for _, e := range cap.entries(t) {
		line, _ := json.Marshal(e)
		s := string(line)
		for name, secret := range secrets {
			if strings.Contains(s, secret) {
				t.Errorf("log line leaks %s secret: %s", name, s)
			}
		}
	}
}

// TestLoggingNoQuerySecrets verifies every decision path logs the path
// only: allow, skip, block, default-deny, GeoIP denial, invalid metadata
// and debug output must never carry query strings, cookies, header values
// or caller credentials, while request IDs and rule names survive for
// troubleshooting.
func TestLoggingNoQuerySecrets(t *testing.T) {
	block := Rule{Name: "block-secret-header", Priority: 1, Action: "block", Rule: `any(http.request.headers["x-secret"][*] contains "SYNTH")`}
	skip := Rule{Name: "skip-health", Priority: 0, Action: "skip", Rule: `http.request.uri.path eq "/healthz"`}

	t.Run("allow", func(t *testing.T) {
		cap := newLogCapture()
		s := loggingServer(t, cap, ServerConfig{CallerToken: secretToken})
		w := serveRequest(s, secretRequest(secretToken, ""))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d", w.Code)
		}
		assertNoSecrets(t, cap)
		assertDecisionLog(t, cap, "none")
	})
	t.Run("skip", func(t *testing.T) {
		cap := newLogCapture()
		s := loggingServer(t, cap, ServerConfig{CallerToken: secretToken}, skip)
		w := serveRequest(s, secretRequest(secretToken, "/healthz?probe="+secretQuery))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d", w.Code)
		}
		assertNoSecrets(t, cap)
		assertDecisionLog(t, cap, "skip-health")
	})
	t.Run("block", func(t *testing.T) {
		cap := newLogCapture()
		s := loggingServer(t, cap, ServerConfig{CallerToken: secretToken}, block)
		w := serveRequest(s, secretRequest(secretToken, ""))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d", w.Code)
		}
		assertNoSecrets(t, cap)
		assertDecisionLog(t, cap, "block-secret-header")
	})
	t.Run("default deny", func(t *testing.T) {
		cap := newLogCapture()
		s := loggingServer(t, cap, ServerConfig{CallerToken: secretToken, DefaultAction: "block"})
		w := serveRequest(s, secretRequest(secretToken, ""))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d", w.Code)
		}
		assertNoSecrets(t, cap)
		assertDecisionLog(t, cap, "default-deny")
	})
	t.Run("geoip denial", func(t *testing.T) {
		cap := newLogCapture()
		// nil GeoIP: every lookup fails; strict mode denies before rules.
		s := loggingServer(t, cap, ServerConfig{CallerToken: secretToken, RequireGeoIP: true}, block)
		w := serveRequest(s, secretRequest(secretToken, ""))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d", w.Code)
		}
		assertNoSecrets(t, cap)
		found := false
		for _, e := range cap.entries(t) {
			if e["rule"] == "undefined" {
				found = true
			}
		}
		if !found {
			t.Fatal("GeoIP denial not logged with rule=undefined")
		}
	})
	t.Run("invalid metadata", func(t *testing.T) {
		cap := newLogCapture()
		s := loggingServer(t, cap, ServerConfig{CallerToken: secretToken}, block)
		r := secretRequest(secretToken, "")
		r.Header.Set("X-Forwarded-For", "not-an-ip")
		w := serveRequest(s, r)
		if w.Code == http.StatusOK {
			t.Fatal("invalid metadata allowed")
		}
		assertNoSecrets(t, cap)
	})
	t.Run("debug no-match lines", func(t *testing.T) {
		cap := newLogCapture()
		s := loggingServer(t, cap, ServerConfig{CallerToken: secretToken}, block)
		// A request that does not match the block rule logs debug
		// "Rule did not match" lines.
		r := secretRequest(secretToken, "")
		r.Header.Del("X-Secret")
		w := serveRequest(s, r)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d", w.Code)
		}
		assertNoSecrets(t, cap)
		assertDecisionLog(t, cap, "block-secret-header") // debug line carries the rule
		// The path field never carries the query or a secret.
		for _, e := range cap.entries(t) {
			if p, ok := e["path"].(string); ok && strings.Contains(p, "?") {
				t.Errorf("path field carries a query string: %q", p)
			}
			if p, ok := e["path"].(string); ok && strings.Contains(p, secretQuery) {
				t.Errorf("path field carries a secret: %q", p)
			}
		}
	})
}

// assertDecisionLog checks that at least one line logged the given rule
// with a request UUID and a path field.
func assertDecisionLog(t *testing.T, cap *logCapture, rule string) {
	t.Helper()
	for _, e := range cap.entries(t) {
		if e["rule"] != rule {
			continue
		}
		if uuid, ok := e["uuid"].(string); !ok || uuid == "" {
			t.Fatalf("decision log for %q lacks a request uuid: %v", rule, e)
		}
		if e["path"] == nil {
			t.Fatalf("decision log for %q lacks the path field: %v", rule, e)
		}
		return
	}
	t.Fatalf("no decision log for rule %q; entries: %d", rule, len(cap.entries(t)))
}

// TestLoggingCallerRejectionHidesToken verifies the 401 path logs the
// rejection without the credential value.
func TestLoggingCallerRejectionHidesToken(t *testing.T) {
	cap := newLogCapture()
	s := loggingServer(t, cap, ServerConfig{CallerToken: secretToken})
	r := secretRequest("wrong-"+secretToken, "")
	w := serveRequest(s, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
	assertNoSecrets(t, cap)
	if len(cap.entries(t)) == 0 {
		t.Fatal("caller rejection not logged")
	}
}
