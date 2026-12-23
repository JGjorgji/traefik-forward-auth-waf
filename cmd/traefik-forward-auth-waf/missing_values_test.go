package main

import (
	"net/http"
	"testing"
)

// Three-valued (Kleene) logic regression tests for the review finding that
// a missing operand inherited the left operand's presence: `missing or
// false` used to error while `false or missing` returned 200, and
// `has_key(missing) or true` evaluated as a non-match.

// missingBoolContext removes the only boolean field from the context so
// `ssl` evaluates as a missing boolean.
func missingBoolContext() *Context {
	ctx := baseContext()
	delete(ctx.Variables, Ssl)
	return ctx
}

// missingStringContext removes the referer so predicate chains over
// http.referer evaluate with a missing input.
func missingStringContext() *Context {
	ctx := baseContext()
	delete(ctx.Variables, HttpRequestReferer)
	return ctx
}

// TestKleeneTable exercises and/or/xor over the full {missing, true,
// false} operand cross product in BOTH operand orders. Missing results
// evaluate to false (non-match); a dominating operand (present false for
// and, present true for or) decides even against missing; xor with any
// missing operand stays missing.
func TestKleeneTable(t *testing.T) {
	ctx := missingBoolContext()
	// (operand A, operator, operand B, expected Evaluate result)
	cases := []struct {
		a, op, b string
		want     bool
	}{
		// and: false dominates.
		{"ssl", "and", "true", false},
		{"true", "and", "ssl", false},
		{"ssl", "and", "false", false},
		{"false", "and", "ssl", false},
		{"ssl", "and", "ssl", false},
		{"true", "and", "true", true},
		{"true", "and", "false", false},
		{"false", "and", "true", false},
		{"false", "and", "false", false},
		// or: true dominates.
		{"ssl", "or", "false", false},
		{"false", "or", "ssl", false},
		{"ssl", "or", "true", true},
		{"true", "or", "ssl", true},
		{"ssl", "or", "ssl", false},
		{"true", "or", "true", true},
		{"true", "or", "false", true},
		{"false", "or", "true", true},
		{"false", "or", "false", false},
		// xor: any missing operand yields missing (false at Evaluate).
		{"ssl", "xor", "true", false},
		{"true", "xor", "ssl", false},
		{"ssl", "xor", "false", false},
		{"false", "xor", "ssl", false},
		{"ssl", "xor", "ssl", false},
		{"true", "xor", "true", false},
		{"true", "xor", "false", true},
		{"false", "xor", "true", true},
		{"false", "xor", "false", false},
	}
	for _, tc := range cases {
		rule := tc.a + " " + tc.op + " " + tc.b
		if got := evalRule(t, rule, ctx); got != tc.want {
			t.Errorf("%s = %v, want %v", rule, got, tc.want)
		}
	}
}

// TestKleeneNestedFunctions verifies negation and nested functions over
// missing and present inputs: function chains keep the missing state
// instead of erroring or fabricating values.
func TestKleeneNestedFunctions(t *testing.T) {
	present := baseContext()
	present.Variables[HttpRequestReferer] = "News.example.com/x"
	for _, tc := range []struct {
		rule string
		want bool
	}{
		{`starts_with(lower(http.referer), "news")`, true},
		{`not starts_with(lower(http.referer), "news")`, false},
		{`upper(http.referer) contains "NEWS" and true`, true},
		{`not (upper(http.referer) contains "NOSUCH") or false`, true},
	} {
		if got := evalRule(t, tc.rule, present); got != tc.want {
			t.Errorf("present %s = %v, want %v", tc.rule, got, tc.want)
		}
	}
	empty := missingStringContext()
	for _, tc := range []struct {
		rule string
		want bool
	}{
		// not missing stays missing: non-match, never an error.
		{`not starts_with(http.referer, "news")`, false},
		{`not starts_with(http.referer, "news") or true`, true},
		{`not starts_with(http.referer, "news") and false`, false},
		// The exact review repro, both operand orders.
		{`starts_with(http.referer, "news") or false`, false},
		{`starts_with(http.referer, "news") or true`, true},
		{`false or starts_with(http.referer, "news")`, false},
		{`true and starts_with(http.referer, "news")`, false},
		{`starts_with(http.referer, "news") and true`, false},
		{`upper(http.referer) contains "NEWS" and true`, false},
		{`upper(http.referer) contains "NEWS" or false`, false},
	} {
		if got := evalRule(t, tc.rule, empty); got != tc.want {
			t.Errorf("missing %s = %v, want %v", tc.rule, got, tc.want)
		}
	}
}

// TestKleeneMissingArrays covers quantifiers and expansions over missing
// arrays: expansion of a missing key behaves like an empty array (any()
// false, all() true), and the result feeds logical operators correctly.
func TestKleeneMissingArrays(t *testing.T) {
	ctx := baseContext()
	cases := []struct {
		rule string
		want bool
	}{
		{`any(http.request.headers["x-missing"][*] eq "v")`, false},
		{`any(http.request.headers["x-missing"][*] eq "v") or false`, false},
		{`any(http.request.headers["x-missing"][*] eq "v") or true`, true},
		{`false or any(http.request.headers["x-missing"][*] eq "v")`, false},
		{`all(http.request.headers["x-missing"][*] eq "v")`, true},
		{`all(http.request.headers["x-missing"][*] eq "v") and false`, false},
		{`all(http.request.headers["x-missing"][*] eq "v") and true`, true},
		{`any(http.request.headers["x-role"][*] eq "admin") or false`, true},
		// url_decode over a missing expanded array stays missing.
		{`any(url_decode(http.request.uri.args["missing"][*])[*] eq "x")`, false},
		{`any(url_decode(http.request.uri.args["missing"][*])[*] eq "x") or true`, true},
	}
	for _, tc := range cases {
		if got := evalRule(t, tc.rule, ctx); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.rule, got, tc.want)
		}
	}
}

// TestKleeneShortCircuit verifies short-circuiting only when the left
// operand alone decides: a corrupt right operand must not surface when the
// left decides, and must fail closed (surface) when it is needed. A
// missing left operand never short-circuits.
func TestKleeneShortCircuit(t *testing.T) {
	// A field whose stored value cannot parse is a genuine runtime error;
	// a missing boolean field exercises the no-short-circuit paths.
	corrupt := func(t *testing.T) *Context {
		t.Helper()
		ctx := missingBoolContext()
		ctx.Variables[IpSrcAsNum] = "not-a-number"
		return ctx
	}
	cases := []struct {
		rule string
		want bool // expected Evaluate outcome when no error is expected
		err  bool // expect a runtime error instead
	}{
		// Left false decides `and`: right never evaluated.
		{`false and (ip.src.asnum gt 5)`, false, false},
		{`http.host eq "nope" and (ip.src.asnum gt 5)`, false, false},
		// Left true decides `or`: right never evaluated.
		{`true or (ip.src.asnum gt 5)`, true, false},
		{`http.host eq "www.example.com" or (ip.src.asnum gt 5)`, true, false},
		// Missing left operand does NOT short-circuit: right is needed and
		// its error surfaces (fail closed at the handler).
		{`ssl and (ip.src.asnum gt 5)`, false, true},
		{`ssl or (ip.src.asnum gt 5)`, false, true},
		// Present left operand needs the right: error surfaces.
		{`true and (ip.src.asnum gt 5)`, false, true},
		{`false or (ip.src.asnum gt 5)`, false, true},
	}
	for _, tc := range cases {
		e, err := NewExpressionEvaluator(tc.rule)
		if err != nil {
			t.Fatalf("%s: compile: %v", tc.rule, err)
		}
		got, err := e.Evaluate(corrupt(t))
		if tc.err {
			if err == nil {
				t.Errorf("%s: expected runtime error, got %v", tc.rule, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: short-circuit failed, error leaked: %v", tc.rule, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s = %v, want %v", tc.rule, got, tc.want)
		}
	}
}

// TestKleeneHTTPDecisions pins the review's HTTP-level reproductions:
// missing Referer in both operand orders must yield the same decision,
// and has_key over a missing key must feed `or true` as a match.
func TestKleeneHTTPDecisions(t *testing.T) {
	block := func(rule string) *Server {
		return testServer(t, ServerConfig{}, Rule{Name: "kleene", Priority: 1, Action: "block", Rule: rule})
	}
	req := func(referer string) *http.Request {
		r := forwardedRequest("203.0.113.7", "GET", "https", "example.com", "/")
		if referer != "" {
			r.Header.Set("Referer", referer)
		}
		return r
	}
	cases := []struct {
		name    string
		rule    string
		referer string
		want    int
	}{
		// The exact review repro: missing Referer, both orders agree.
		{"missing or-false forward", `starts_with(http.referer, "news") or false`, "", http.StatusOK},
		{"missing or-false reversed", `false or starts_with(http.referer, "news")`, "", http.StatusOK},
		{"missing and-true", `starts_with(http.referer, "news") and true`, "", http.StatusOK},
		{"missing and-true reversed", `true and starts_with(http.referer, "news")`, "", http.StatusOK},
		// Present Referer matches in both orders.
		{"present or-false forward", `starts_with(http.referer, "news") or false`, "news.example.com/", http.StatusForbidden},
		{"present or-false reversed", `false or starts_with(http.referer, "news")`, "news.example.com/", http.StatusForbidden},
		// has_key feeds `or true` as a match. A present-false answer
		// (key absent) and a missing key argument both combine correctly;
		// the old bug turned the missing-key form into a non-match.
		{"has_key absent or true", `has_key(http.request.headers, "x-absent") or true`, "", http.StatusForbidden},
		{"has_key missing-key-arg or true", `has_key(http.request.headers, http.referer) or true`, "", http.StatusForbidden},
		{"has_key absent and false", `has_key(http.request.headers, "x-absent") and false`, "", http.StatusOK},
		{"has_key missing-key-arg and false", `has_key(http.request.headers, http.referer) and false`, "", http.StatusOK},
		{"has_key present and true", `has_key(http.request.headers, "referer") and true`, "https://example.com/", http.StatusForbidden},
		// Missing xor stays a non-match in both orders.
		{"missing xor true forward", `starts_with(http.referer, "news") xor true`, "", http.StatusOK},
		{"missing xor true reversed", `true xor starts_with(http.referer, "news")`, "", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := serveRequest(block(tc.rule), req(tc.referer))
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
		})
	}
}

// TestKleeneFunctionMissingInputs covers concat/has_key/coalesce with
// missing inputs (Cloudflare: concat skips missing args, all-missing stays
// missing; coalesce falls through to the next present argument).
func TestKleeneFunctionMissingInputs(t *testing.T) {
	ctx := missingStringContext()
	delete(ctx.Variables, UserAgent)
	cases := []struct {
		rule string
		want bool
	}{
		// concat skips the missing arguments; present parts survive.
		{`concat(http.host, http.referer) eq "www.example.com"`, true},
		{`concat(http.referer, http.host) eq "www.example.com"`, true},
		{`concat(http.referer, http.host, http.referer) eq "www.example.com"`, true},
		// All arguments missing: the result stays missing, never "".
		{`concat(http.referer, http.user_agent) eq ""`, false},
		{`len(concat(http.referer, http.referer)) gt 0`, false},
		// concat arrays: missing arrays skipped, values concatenated.
		{`any(concat(http.request.headers["x-missing"][*], http.request.headers["x-role"][*])[*] eq "admin")`, true},
		// coalesce falls through missing arguments.
		{`coalesce(http.referer, http.host) eq "www.example.com"`, true},
		{`coalesce(http.host, http.referer) eq "www.example.com"`, true},
		{`coalesce(http.referer, http.referer, http.host) eq "www.example.com"`, true},
		// has_key: a present answer combines classically; a missing key
		// ARGUMENT stays missing and feeds logical operators.
		{`not (has_key(http.request.headers, "x-absent") or false)`, true},
		{`(has_key(http.request.headers, "x-absent") or true) and true`, true},
		{`has_key(http.request.headers, http.referer) or true`, true},
		{`not has_key(http.request.headers, http.referer)`, false},
		{`has_key(http.request.headers, http.referer) and false`, false},
	}
	for _, tc := range cases {
		if got := evalRule(t, tc.rule, ctx); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.rule, got, tc.want)
		}
	}
}

func TestStandaloneStringPredicates(t *testing.T) {
	for _, rule := range []string{
		`starts_with(http.referer, "news")`,
		`ends_with(http.referer, ".html")`,
		`starts_with(http.request.headers["referer"][0], "news")`,
		`ends_with(http.request.headers["referer"][0], ".html")`,
	} {
		t.Run(rule, func(t *testing.T) {
			block := Rule{Name: "predicate", Action: "block", Rule: rule}
			s := testServer(t, ServerConfig{}, block)
			e, err := NewExpressionEvaluator(rule)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				referer string
				match   bool
				status  int
			}{
				{"", false, http.StatusOK},
				{"news/post.html", true, http.StatusForbidden},
				{"other/post.txt", false, http.StatusOK},
			} {
				r := forwardedRequest("203.0.113.7", "GET", "https", "example.com", "/")
				if tc.referer != "" {
					r.Header.Set("Referer", tc.referer)
				}
				ctx, _, err := requestContext(r)
				if err != nil {
					t.Fatal(err)
				}
				v, err := e.evaluator.value(e.ast, ctx)
				if err != nil || v.kind != typeBool || v.array || v.missing != (tc.referer == "") {
					t.Errorf("Referer %q: unexpected predicate result %+v, error %v", tc.referer, v, err)
				}
				if got, err := e.Evaluate(ctx); err != nil || got != tc.match {
					t.Errorf("Referer %q: got %v, %v, want %v", tc.referer, got, err, tc.match)
				}
				if got := serveRequest(s, r).Code; got != tc.status {
					t.Errorf("Referer %q: HTTP %d, want %d", tc.referer, got, tc.status)
				}
			}

			// Only reaching the second rule can allow this request.
			s = testServer(t, ServerConfig{DefaultAction: "block"}, block,
				Rule{Name: "next", Priority: 1, Action: "skip", Rule: "true"})
			r := forwardedRequest("203.0.113.7", "GET", "https", "example.com", "/")
			if got := serveRequest(s, r).Code; got != http.StatusOK {
				t.Errorf("missing predicate did not fall through to skip: HTTP %d", got)
			}
		})
	}
}

func TestStringTransformArrayShape(t *testing.T) {
	const nested = `lower(upper(url_decode(http.request.headers["x-source"][*])[*])[*])`
	for _, tc := range []struct {
		expr string
		kind valueType
	}{
		{nested, typeString},
		{`starts_with(` + nested + `[*], "news")`, typeBool},
		{`ends_with(` + nested + `[*], ".html")`, typeBool},
	} {
		// Inspect the array before len or a quantifier consumes its shape.
		e, err := NewExpressionEvaluator("len(" + tc.expr + ") eq 0")
		if err != nil {
			t.Fatal(err)
		}
		arg := e.ast.Children[0].Source.Children[0]
		for _, values := range [][]string{nil, {}, {"%4Eews.HTML", "other"}} {
			ctx := NewContext()
			if values != nil {
				ctx.Headers["x-source"] = values
			}
			v, err := e.evaluator.value(arg, ctx)
			if err != nil || v.kind != tc.kind || !v.array || v.missing != (values == nil) || len(v.items) != len(values) {
				t.Errorf("%s with %#v: got %+v, %v", tc.expr, values, v, err)
			}
			if tc.kind == typeBool {
				if got := evalRule(t, "any("+tc.expr+"[*])", ctx); got != (len(values) > 0) {
					t.Errorf("any(%s) with %#v = %v", tc.expr, values, got)
				}
				if got := evalRule(t, "all("+tc.expr+"[*])", ctx); got != (len(values) == 0) {
					t.Errorf("all(%s) with %#v = %v", tc.expr, values, got)
				}
			}
		}
	}
}
