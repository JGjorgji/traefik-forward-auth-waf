package main

import (
	"strings"
	"testing"
)

// TestEvaluatorHooks exercises the compatibility hook setters kept for the
// historical single-file engine API.
func TestEvaluatorHooks(t *testing.T) {
	t.Run("custom inequality", func(t *testing.T) {
		e, err := NewExpressionEvaluator(`http.host ne "X"`)
		if err != nil {
			t.Fatal(err)
		}
		// Case-insensitive inequality: default ne("x", "X") is true, the
		// hook must make it false.
		e.SetNotEqualityFn(func(a, b string) bool { return !strings.EqualFold(a, b) })
		ctx := NewContext()
		ctx.Variables[HttpHost] = "x"
		if got, err := e.Evaluate(ctx); err != nil || got {
			t.Fatalf("got %v (%v)", got, err)
		}
	})
	t.Run("custom wildcard", func(t *testing.T) {
		e, err := NewExpressionEvaluator(`http.host wildcard "fixed"`)
		if err != nil {
			t.Fatal(err)
		}
		called := false
		e.SetWildCardFn(func(value, pattern string) bool {
			called = true
			return value == "anything"
		})
		ctx := NewContext()
		ctx.Variables[HttpHost] = "anything"
		if got, err := e.Evaluate(ctx); err != nil || !got || !called {
			t.Fatalf("got %v (%v) called=%v", got, err, called)
		}
	})
	t.Run("set hooks remain usable", func(t *testing.T) {
		e := NewEvaluator()
		e.InSetFn = func(a string, bs []string) bool { return a == "forced" }
		e.InIpSetFn = func(a string, bs []string) bool { return a == "forced" }
		if !e.InSetFn("forced", nil) || e.InSetFn("x", nil) {
			t.Fatal("SetInFn hook not applied")
		}
		if !e.InIpSetFn("forced", nil) || e.InIpSetFn("x", nil) {
			t.Fatal("SetInIpSetFn hook not applied")
		}
		// The ExpressionEvaluator compatibility setters compile without
		// effect on precompiled rules; smoke-test the API surface.
		ee, err := NewExpressionEvaluator(`http.host in {"a"}`)
		if err != nil {
			t.Fatal(err)
		}
		ee.SetInFn(func(a string, bs []string) bool { return true })
		ee.SetInIpSetFn(func(a string, bs []string) bool { return true })
		ee.SetNotEqualityFn(func(a, b string) bool { return true })
		ee.SetWildCardFn(func(a, b string) bool { return true })
	})
}

// TestURLDecodeEdges covers invalid escapes, unicode mode and round bounds.
func TestURLDecodeEdges(t *testing.T) {
	checks := []struct{ input, mode, want string }{
		{"100%", "", "100%"},
		{"%zz", "", "%zz"},
		{"%2", "", "%2"},
		{"a+b", "", "a b"},
		{"%C3%A9", "", "\xc3\xa9"},
		{"%2541", "r", "A"},
		{"%252541", "r", "A"}, // recursive decoding collapses fully within the round bound
		{"%252541", "", "%2541"},
		{"%u0041", "u", "A"},
		{"%u00e9", "u", "é"},
		{"%uZZZZ", "u", "%uZZZZ"},
		{"%u0041", "", "%u0041"}, // unicode escapes need the "u" option
		{"%", "", "%"},
	}
	for _, tc := range checks {
		got := urlDecode(tc.input, tc.mode == "r", strings.Contains(tc.mode, "u"))
		if got != tc.want {
			t.Errorf("urlDecode(%q, %q) = %q, want %q", tc.input, tc.mode, got, tc.want)
		}
	}
	// Recursive decoding through a request field.
	ctx := baseContext()
	ctx.Variables[HttpRequestReferer] = "%252F"
	if !evalRule(t, `url_decode(http.referer, "r") eq "/"`, ctx) {
		t.Fatal("recursive url_decode failed")
	}
}

// TestStringEscapeErrors covers the documented escaping rejections.
func TestStringEscapeErrors(t *testing.T) {
	for _, rule := range []string{
		`http.host eq "dangling\`,      // unterminated (backslash eats quote)
		`http.host eq "bad \q escape"`, // basic mode: only \" and \\
		`http.host matches "dangling\`, // regex mode unterminated
	} {
		if _, err := NewExpressionEvaluator(rule); err == nil {
			t.Fatalf("invalid escape accepted: %q", rule)
		}
	}
	// Valid escapes.
	ctx := baseContext()
	ctx.Variables[HttpHost] = `quote"and\slash`
	if !evalRule(t, `http.host eq "quote\"and\\slash"`, ctx) {
		t.Fatal("basic escapes failed")
	}
	// Regex mode passes \d etc. through to the regex engine (RE2).
	ctx.Variables[HttpHost] = "a1b2"
	if !evalRule(t, `http.host matches "^[a-z]\d[a-z]\d$"`, ctx) {
		t.Fatal("regex escapes failed")
	}
}

// TestBuildLoggerLevels covers logger configuration.
func TestBuildLoggerLevels(t *testing.T) {
	for _, level := range []string{"", "debug", "info", "warn", "error", "bogus"} {
		logger, err := buildLogger(level)
		if err != nil {
			t.Fatalf("level %q: %v", level, err)
		}
		logger.Info("test")
	}
}

// TestWildcardPatternEdges covers compile-time validation and matching
// edge cases.
func TestWildcardPatternEdges(t *testing.T) {
	// Empty pattern matches only the empty value.
	w, err := compileWildcard("", true)
	if err != nil {
		t.Fatal(err)
	}
	if !w.match("") || w.match("x") {
		t.Fatal("empty pattern semantics wrong")
	}
	// Escape-only patterns.
	w, err = compileWildcard(`\*`, false)
	if err != nil {
		t.Fatal(err)
	}
	if !w.match("*") || w.match("**") || w.match("a*b") {
		t.Fatal("escaped star pattern semantics wrong")
	}
	// Invalid patterns rejected at compile time.
	for _, bad := range []string{`**`, `a\q`, `trailing\`, strings.Repeat("*a", maxWildcardStars+1)} {
		if _, err := compileWildcard(bad, true); err == nil {
			t.Fatalf("invalid wildcard accepted: %q", bad)
		}
	}
	// Star at the limit is accepted (stars separated: consecutive stars are
	// invalid regardless of count).
	if _, err := compileWildcard(strings.TrimSuffix(strings.Repeat("*a", maxWildcardStars), "a"), true); err != nil {
		t.Fatalf("star-limit pattern rejected: %v", err)
	}
	// Unicode values are compared byte-wise; ASCII folding only.
	w, _ = compileWildcard("Ä*", true)
	if w.match("äbc") {
		// ASCII-only folding leaves non-ASCII bytes untouched: pattern
		// "Ä*" (bytes C3 84) must not match "äbc" (bytes C3 A4).
		t.Fatal("ASCII-only folding violated: Ä* matched äbc")
	}
}

// TestIntegerLiteralEdges covers large and negative integer handling.
func TestIntegerLiteralEdges(t *testing.T) {
	ctx := baseContext()
	ctx.Variables[IpSrcAsNum] = "9223372036854775807" // int64 max
	if !evalRule(t, `ip.src.asnum le 9223372036854775807`, ctx) {
		t.Fatal("int64 max comparison failed")
	}
	if evalRule(t, `ip.src.asnum gt 9223372036854775807`, ctx) {
		t.Fatal("int64 max gt itself matched")
	}
	// Out-of-range literals are startup errors, not silent wraparounds.
	rejectRule(t, `ip.src.asnum eq 99999999999999999999`)
	rejectRule(t, `ip.src.asnum in {99999999999999999999}`)
	// Negative comparison.
	ctx.Variables[IpSrcAsNum] = "-5"
	if !evalRule(t, `ip.src.asnum lt 0`, ctx) {
		t.Fatal("negative integer comparison failed")
	}
	if !evalRule(t, `ip.src.asnum in {-10..-1}`, ctx) {
		t.Fatal("negative range membership failed")
	}
}

// TestLenOfArrays covers len over every array-producing field.
func TestLenOfArrays(t *testing.T) {
	ctx := baseContext()
	// One name per value: x-role contributes two entries.
	if !evalRule(t, `len(http.request.headers.names) eq 6`, ctx) {
		t.Fatal("len(headers.names)")
	}
	if !evalRule(t, `len(http.request.headers.values) eq 6`, ctx) {
		// 1+1+2+1+1 values across five headers.
		t.Fatal("len(headers.values)")
	}
	// names/values hold every occurrence, duplicates included.
	if !evalRule(t, `len(http.request.uri.args.names) eq 3`, ctx) {
		t.Fatal("len(args.names)")
	}
	if !evalRule(t, `len(http.request.uri.args.values) eq 3`, ctx) {
		t.Fatal("len(args.values)")
	}
	// len() of a cookie value array.
	if !evalRule(t, `len(http.request.cookies["theme"]) eq 1`, ctx) {
		t.Fatal("len(cookie array)")
	}
	// Cloudflare len() supports String and Array only: scalars that are
	// neither (IP, integer, boolean) are startup errors.
	rejectRule(t, `len(ip.src) eq 12`)
	rejectRule(t, `len(ssl) eq 1`)
	rejectRule(t, `len(ip.src.asnum) eq 1`)
}
