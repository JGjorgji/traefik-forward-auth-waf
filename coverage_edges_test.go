package main

import (
	"errors"
	"net"
	"os"
	"strings"
	"testing"
)

// TestTypeStringHelpers covers the debug stringifiers used in error paths.
func TestTypeStringHelpers(t *testing.T) {
	nodeCases := map[NodeType]string{
		NODE_EXPRESSION:    "expression",
		NODE_STATEMENT:     "statement",
		NODE_COMPOUND:      "compound",
		NODE_FUNCTION_CALL: "function",
		NODE_HEADER_ACCESS: "mapAccess",
		NODE_ARRAY_ACCESS:  "arrayAccess",
		NODE_FIELD:         "field",
		NODE_NOT:           "not",
		NODE_BOOL:          "bool",
		NODE_LIST_REF:      "listRef",
		NodeType(200):      "unknown",
	}
	for kind, want := range nodeCases {
		if got := kind.String(); got != want {
			t.Errorf("NodeType(%d).String() = %q, want %q", kind, got, want)
		}
	}
	valueCases := map[valueType]string{
		typeString:   "string",
		typeIP:       "IP",
		typeNumber:   "integer",
		typeBool:     "boolean",
		typeMap:      "map",
		valueType(9): "unknown",
	}
	for kind, want := range valueCases {
		if got := kind.String(); got != want {
			t.Errorf("valueType(%d).String() = %q, want %q", kind, got, want)
		}
	}
}

// TestParseNormModeCoversAllInputs pins the documented aliases.
func TestParseNormModeCoversAllInputs(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want NormMode
	}{
		{"", NormRFC3986},
		{"rfc3986", NormRFC3986},
		{"RFC3986", NormRFC3986},
		{"raw", NormRaw},
		{"disabled", NormRaw},
		{"cloudflare", NormCloudflare},
	} {
		got, err := ParseNormMode(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseNormMode(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseNormMode("bogus"); err == nil {
		t.Fatal("invalid mode accepted")
	}
}

// TestMapFieldNameEdges covers the non-map and wrapper paths.
func TestMapFieldNameEdges(t *testing.T) {
	if name, ok := mapFieldName(Node{Type: NODE_FIELD, Value: HttpHost}); ok || name != "" {
		t.Fatalf("scalar field accepted as map: %q %v", name, ok)
	}
	// A wrapped map field must still be recognized.
	wrapped := Node{Type: NODE_EXPRESSION, Children: []Node{{Type: NODE_FIELD, Value: "http.request.headers"}}}
	if name, ok := mapFieldName(wrapped); !ok || name != "http.request.headers" {
		t.Fatalf("wrapped map field not recognized: %q %v", name, ok)
	}
	// Unknown field names are never maps.
	if _, ok := mapFieldName(Node{Type: NODE_FIELD, Value: "nope.nope"}); ok {
		t.Fatal("unknown field treated as map")
	}
}

// TestRangeParseEdges covers the explicit range literal parser directly.
func TestRangeParseEdges(t *testing.T) {
	for _, bad := range []string{"1", "a..b", "1..", "..2", "5..1", "x..y"} {
		if _, _, err := parseIntegerRange(bad); err == nil {
			t.Fatalf("integer range accepted: %q", bad)
		}
	}
	start, end, err := parseIntegerRange(" 1 .. 5 ")
	if err != nil || start != 1 || end != 5 {
		t.Fatalf("valid range rejected: %d..%d %v", start, end, err)
	}
	// IP ranges: reversed order is a startup error.
	if _, _, err := parseIPRange("198.51.100.7..198.51.100.3"); err == nil {
		t.Fatal("reversed IP range accepted")
	}
	// literalInteger sees through wrappers but rejects non-numbers.
	num := &Node{Type: NODE_EXPRESSION, IsLiteral: true, LiteralType: typeNumber, Value: "42"}
	if v, ok := literalInteger(num); !ok || v != 42 {
		t.Fatalf("literalInteger(42) = %d %v", v, ok)
	}
	str := &Node{Type: NODE_EXPRESSION, IsLiteral: true, LiteralType: typeString, Value: "42"}
	if _, ok := literalInteger(str); ok {
		t.Fatal("literalInteger accepted a string literal")
	}
	// unwrapExpression on a bare node returns it unchanged.
	bare := &Node{Type: NODE_FIELD, Value: HttpHost}
	if unwrapExpression(bare) != bare {
		t.Fatal("unwrapExpression mutated a bare node")
	}
}

// TestGetCountryByIPCompat covers the retained compatibility helper.
func TestGetCountryByIPCompat(t *testing.T) {
	s := testServer(t, ServerConfig{})
	if _, err := s.getCountryByIP(net.ParseIP("8.8.8.8")); err != errGeoNotConfigured {
		t.Fatalf("nil geo returned %v, want errGeoNotConfigured", err)
	}
	path := os.Getenv("GEOIP_DB")
	if path == "" {
		t.Skip("GEOIP_DB not set")
	}
	geo, err := OpenGeoIP(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer geo.Close()
	s2 := testServer(t, ServerConfig{})
	s2.geo = geo
	if country, err := s2.getCountryByIP(net.ParseIP("8.8.8.8")); err != nil || country == "" {
		t.Fatalf("8.8.8.8 lookup: %q %v", country, err)
	}
	// A failing lookup surfaces its error.
	if _, err := s2.getCountryByIP(nil); err == nil {
		t.Fatal("nil IP lookup did not error")
	}
}

// TestGeoIPASNBranch covers the ASN database startup validation and the
// remaining SetVariables/Lookup edge paths.
func TestGeoIPASNBranch(t *testing.T) {
	path := os.Getenv("GEOIP_DB")
	if path == "" {
		t.Skip("GEOIP_DB not set")
	}
	// A bogus ASN path must fail at startup.
	if _, err := OpenGeoIP(path, "/nonexistent/asn.mmdb"); err == nil {
		t.Fatal("bogus ASN database accepted")
	}
	// The same Country database in the ASN slot is a role mismatch and must
	// be rejected at startup with an actionable error (the review found it
	// silently accepted, fabricating ASN 0 for every IP).
	if _, err := OpenGeoIP(path, path); err == nil {
		t.Fatal("country database accepted in the ASN slot")
	} else if !strings.Contains(err.Error(), "ASN database") {
		t.Fatalf("role-mismatch error not actionable: %v", err)
	}
	// SetVariables with empty data and no unknown code leaves fields unset.
	geo, err := OpenGeoIP(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer geo.Close()
	ctx := NewContext()
	geo.SetVariables(ctx, GeoData{}, "")
	if len(ctx.Variables) != 0 {
		t.Fatalf("empty data wrote %v", ctx.Variables)
	}
	// A nil IP makes the lookup fail; the error surfaces, not a panic.
	if data := geo.Lookup(nil, false); data.CountryErr == nil {
		t.Fatal("nil IP lookup did not error")
	}
	// SetVariables with a failed lookup and an unknown code still writes XX
	// only when data is empty-but-valid; a failed record has no country.
	ctx2 := NewContext()
	geo.SetVariables(ctx2, GeoData{CountryErr: errors.New("boom")}, "XX")
	if ctx2.Variables[IpSrcCountry] != "XX" {
		t.Fatalf("fallback missing: %v", ctx2.Variables)
	}
}

// TestASCIIEqualFoldEdges covers the early-exit paths.
func TestASCIIEqualFoldEdges(t *testing.T) {
	if asciiEqualFold("abc", "abd") {
		t.Fatal("mismatch detected as equal")
	}
	if asciiEqualFold("ab", "abc") || asciiEqualFold("abc", "ab") {
		t.Fatal("length mismatch detected as equal")
	}
	if !asciiEqualFold("ABC", "abc") {
		t.Fatal("ASCII fold failed")
	}
	if !asciiEqualFold("\xc3\xa9", "\xc3\xa9") {
		t.Fatal("non-ASCII bytes must compare equal to themselves")
	}
}

// TestRawStringLexerEdges covers raw-string lexer error paths.
func TestRawStringLexerEdges(t *testing.T) {
	l := &Lexer{input: `r"unterminated`}
	if _, err := l.readRawString(); err == nil {
		t.Fatal("unterminated raw string accepted")
	}
	l = &Lexer{input: `rX"bad`}
	if _, err := l.readRawString(); err == nil {
		t.Fatal("raw string without quote accepted")
	}
	l = &Lexer{input: "r" + strings.Repeat("#", 256) + `"x"`}
	if _, err := l.readRawString(); err == nil {
		t.Fatal("excessive hash count accepted")
	}
	// Valid raw string with hash delimiters.
	l = &Lexer{input: `r#"a"b"#`}
	content, err := l.readRawString()
	if err != nil || content != `a"b` {
		t.Fatalf("raw hash string: %q %v", content, err)
	}
	// isAllDigits edge cases.
	if isAllDigits("") || !isAllDigits("123") || isAllDigits("12a") {
		t.Fatal("isAllDigits misbehaves")
	}
	// normMode falls back to RFC 3986 on an impossible value (loadConfig
	// rejects invalid values, so this exercises the defensive branch).
	cfg := ServerConfig{NormalizationMode: "nonsense"}
	if cfg.normMode() != NormRFC3986 {
		t.Fatal("normMode did not fall back")
	}
}

// TestUnwrapExpressionEdges covers the multi-child wrapper bail-out.
func TestUnwrapExpressionEdges(t *testing.T) {
	multi := &Node{Type: NODE_EXPRESSION, Children: []Node{{Type: NODE_FIELD, Value: "a"}, {Type: NODE_FIELD, Value: "b"}}}
	if unwrapExpression(multi).Type != NODE_EXPRESSION {
		t.Fatal("multi-child node was unwrapped")
	}
}

// TestValidatorRejectsExtraRejects covers validator error branches not yet
// exercised: bare maps outside has_key, wrong-arity functions and bad
// membership operands.
func TestValidatorRejectsExtraRejects(t *testing.T) {
	for _, rule := range []string{
		`http.request.headers eq "x"`,             // bare map comparison
		`has_key(http.request.headers)`,           // missing key argument
		`lower()`,                                 // zero-arity function call
		`len("a", "b")`,                           // too many arguments
		`substring(http.host, 1, 2, 3)`,           // wrong arity
		`http.host contains http.request.headers`, // map as RHS of contains
		`http.host in http.referer`,               // non-set RHS
		`http.host matches 5`,                     // regex RHS must be a string
		`url_decode(http.host, "x")`,              // invalid decode option
		`trim(http.host, "aa")`,                   // duplicate bytes in trim set
		`coalesce(http.host, )`,                   // trailing comma
		`http.host eq "a" and`,                    // missing operand
		`in`,                                      // keyword with no operand
		`http.host eq "a" or or http.host eq "b"`, // double logical operator
		`not`,                             // not with nothing
		`http.request.uri.path[0] eq "a"`, // index on non-map field
		`http.cookie["a"] eq "b" and http.cookie`,  // scalar after map comparison
		`http.host wildcard "a**b"`,                // invalid wildcard
		`http.host wildcard "a*b*c*d*e*f*g*h*i*j"`, // 9 stars > limit of 8
	} {
		if _, err := NewExpressionEvaluator(rule); err == nil {
			t.Errorf("invalid rule accepted: %q", rule)
		}
	}
}

// TestFunctionArgumentRejections covers runtime type errors for functions
// fed wrong argument types (validator catches static mistakes; these reach
// runtime through dynamic paths).
func TestFunctionArgumentRejections(t *testing.T) {
	ctx := baseContext()
	ctx.Variables[HttpRequestUriPath] = "/abc"
	for _, rule := range []string{
		`lower(5) eq "a"`,
		`starts_with(http.host, 5)`,
		`ends_with(http.host, len(http.host))`,
		`any(5)`,
		`all(5)`,
		`concat("a")`,
		`coalesce()`,
		`substring(http.host, "a", 2)`,
		`substring(http.host, 5, 2)`,
		`substring(http.host, -1, 2)`,
		`substring(http.host, 1, 99)`,
		`trim(http.host, 5)`,
		`url_decode(5)`,
		`has_key(http.host, "a")`,
		`not has_key(http.host, "a")`,
	} {
		e, err := NewExpressionEvaluator(rule)
		if err != nil {
			continue // rejected at startup is also acceptable
		}
		if _, err := e.Evaluate(ctx); err == nil {
			t.Errorf("runtime error not surfaced for %q", rule)
		}
	}
}

// TestUnicodeAndSubstringEdges covers the remaining numeric boundaries.
func TestUnicodeAndSubstringEdges(t *testing.T) {
	// parseUnicodeEscape rejects wrong length and bad hex.
	if _, ok := parseUnicodeEscape("00"); ok {
		t.Fatal("short escape accepted")
	}
	if _, ok := parseUnicodeEscape("zzzz"); ok {
		t.Fatal("bad hex accepted")
	}
	if r, ok := parseUnicodeEscape("0041"); !ok || r != 'A' {
		t.Fatalf("valid escape failed: %q %v", r, ok)
	}
	// substringBytes boundaries.
	if got := substringBytes("abc", 1, 1); got != "" {
		t.Fatalf("empty slice: %q", got)
	}
	if got := substringBytes("abc", -99, -99); got != "" {
		t.Fatalf("underflow slice: %q", got)
	}
	if got := substringBytes("abc", 0, 99); got != "abc" {
		t.Fatalf("overflow slice: %q", got)
	}
	if got := substringBytes("abc", -2, -1); got != "b" {
		t.Fatalf("negative index slice: %q", got)
	}
	// url_decode with an invalid unicode escape passes it through.
	ctx := baseContext()
	ctx.Variables[HttpRequestReferer] = "%uGGGG"
	if !evalRule(t, `url_decode(http.referer, "u") eq "%uGGGG"`, ctx) {
		t.Fatal("invalid unicode escape altered")
	}
	// Parser's EOF token past the end.
	p := NewParser([]Token{{Type: TOKEN_EOF}})
	p.advance()
	if p.current().Type != TOKEN_EOF {
		t.Fatal("EOF not returned past end")
	}
}

// TestRequestFieldsLogging covers the structured log field builder: the
// error variant adds one field, the nil-error variant omits it.
func TestRequestFieldsLogging(t *testing.T) {
	s := testServer(t, ServerConfig{})
	base := s.requestFields("id", "GET", "https", "example.com", "/", "203.0.113.7", "rule", nil)
	if len(base) != 7 {
		t.Fatalf("expected 7 base fields, got %d", len(base))
	}
	withErr := s.requestFields("id", "GET", "https", "example.com", "/", "203.0.113.7", "rule",
		errors.New("boom"))
	if len(withErr) != 8 {
		t.Fatalf("expected 8 fields with error, got %d", len(withErr))
	}
}
