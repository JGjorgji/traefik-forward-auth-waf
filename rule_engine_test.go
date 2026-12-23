package main

import (
	"sort"
	"strings"
	"testing"
)

func TestLexer(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []Token
		wantErr  bool
	}{
		{
			name:  "simple equality",
			input: `http.host eq "example.com"`,
			expected: []Token{
				{Type: TOKEN_FIELD, Value: "http.host", Position: 0},
				{Type: TOKEN_COMPARISON, Value: "eq", Position: 10},
				{Type: TOKEN_STRING, Value: "example.com", Position: 13},
				{Type: TOKEN_EOF, Value: "", Position: 26},
			},
			wantErr: false,
		},
		{
			name:  "header access with brackets",
			input: `http.request.headers["Authorization"] eq "Bearer token"`,
			expected: []Token{
				{Type: TOKEN_FIELD, Value: "http.request.headers", Position: 0},
				{Type: TOKEN_LBRACKET, Value: "[", Position: 20},
				{Type: TOKEN_STRING, Value: "Authorization", Position: 21},
				{Type: TOKEN_RBRACKET, Value: "]", Position: 36},
				{Type: TOKEN_COMPARISON, Value: "eq", Position: 38},
				{Type: TOKEN_STRING, Value: "Bearer token", Position: 41},
				{Type: TOKEN_EOF, Value: "", Position: 55},
			},
			wantErr: false,
		},
		{
			name:  "header names with index",
			input: `http.request.headers.names[0] eq "Content-Type"`,
			expected: []Token{
				{Type: TOKEN_FIELD, Value: "http.request.headers.names", Position: 0},
				{Type: TOKEN_LBRACKET, Value: "[", Position: 26},
				{Type: TOKEN_NUMBER, Value: "0", Position: 27},
				{Type: TOKEN_RBRACKET, Value: "]", Position: 28},
				{Type: TOKEN_COMPARISON, Value: "eq", Position: 30},
				{Type: TOKEN_STRING, Value: "Content-Type", Position: 33},
				{Type: TOKEN_EOF, Value: "", Position: 47},
			},
			wantErr: false,
		},
		{
			name:  "compound expression with parentheses",
			input: `(http.request.uri eq "*.jpg") and (ip.geoip.country in {"US" "MK"})`,
			expected: []Token{
				{Type: TOKEN_LPAREN, Value: "(", Position: 0},
				{Type: TOKEN_FIELD, Value: "http.request.uri", Position: 1},
				{Type: TOKEN_COMPARISON, Value: "eq", Position: 18},
				{Type: TOKEN_STRING, Value: "*.jpg", Position: 21},
				{Type: TOKEN_RPAREN, Value: ")", Position: 28},
				{Type: TOKEN_LOGICAL_OP, Value: "and", Position: 30},
				{Type: TOKEN_LPAREN, Value: "(", Position: 34},
				{Type: TOKEN_FIELD, Value: "ip.geoip.country", Position: 35},
				{Type: TOKEN_SET_COMPARISON, Value: "in", Position: 52},
				{Type: TOKEN_LCURLY, Value: "{", Position: 55},
				{Type: TOKEN_STRING, Value: "US", Position: 56},
				{Type: TOKEN_STRING, Value: "MK", Position: 61},
				{Type: TOKEN_RCURLY, Value: "}", Position: 65},
				{Type: TOKEN_RPAREN, Value: ")", Position: 66},
				{Type: TOKEN_EOF, Value: "", Position: 67},
			},
			wantErr: false,
		},
		{
			name:    "invalid token",
			input:   "http.host @ example.com",
			wantErr: true,
		},
		{
			name:    "unterminated string",
			input:   `http.host eq "example.com`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lexer := NewLexer(tt.input)
			tokens, err := lexer.Tokenize()

			if tt.wantErr {
				if err == nil {
					t.Error("expected error but got none")
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if len(tokens) != len(tt.expected) {
				t.Errorf("token count mismatch\nwant: %d\ngot:  %d", len(tt.expected), len(tokens))
				return
			}

			for i, token := range tokens {
				expectedToken := tt.expected[i]
				if token.Type != expectedToken.Type || token.Value != expectedToken.Value || token.Position != expectedToken.Position {
					t.Errorf("token %d mismatch\nwant: {Type:%d Value:%q Position:%d}\ngot:  {Type:%d Value:%q Position:%d}",
						i, expectedToken.Type, expectedToken.Value, expectedToken.Position,
						token.Type, token.Value, token.Position)
				}
			}
		})
	}
}

func TestParser(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected Node
		wantErr  bool
	}{
		{
			name:  "simple equality",
			input: `http.host eq "example.com"`,
			expected: Node{
				Type: NODE_EXPRESSION,
				Children: []Node{
					{
						Type:  NODE_STATEMENT,
						Value: "http.host eq",
						Children: []Node{
							{Type: NODE_EXPRESSION, Value: "example.com"},
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name:  "simple in set",
			input: `ip.geoip.country in {"US" "MK"}`,
			expected: Node{
				Type: NODE_EXPRESSION,
				Children: []Node{
					{
						Type:  NODE_STATEMENT,
						Value: "ip.geoip.country in",
						Children: []Node{
							{
								Type:  NODE_EXPRESSION,
								Value: "set",
								Children: []Node{
									{Type: NODE_EXPRESSION, Value: "US"},
									{Type: NODE_EXPRESSION, Value: "MK"},
								},
							},
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name:    "invalid syntax",
			input:   "http.host eq",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lexer := NewLexer(tt.input)
			tokens, err := lexer.Tokenize()
			if err != nil {
				if !tt.wantErr {
					t.Fatalf("lexer error: %v", err)
				}
				return
			}

			parser := NewParser(tokens)
			ast, err := parser.Parse()

			if tt.wantErr {
				if err == nil {
					t.Error("expected error but got none")
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			compareNodes(t, "", tt.expected, ast)
		})
	}
}

// Helper function to compare AST nodes
func compareNodes(t *testing.T, path string, expected, got Node) {
	if expected.Type != got.Type {
		t.Errorf("%s: node type mismatch\nwant: %v\ngot:  %v", path, expected.Type, got.Type)
	}
	if expected.Value != got.Value {
		t.Errorf("%s: node value mismatch\nwant: %v\ngot:  %v", path, expected.Value, got.Value)
	}
	if expected.Negated != got.Negated {
		t.Errorf("%s: node negated mismatch\nwant: %v\ngot:  %v", path, expected.Negated, got.Negated)
	}
	if len(expected.Children) != len(got.Children) {
		t.Errorf("%s: children count mismatch\nwant: %d\ngot:  %d", path, len(expected.Children), len(got.Children))
		return
	}
	for i := range expected.Children {
		childPath := path + "/" + expected.Children[i].Value
		compareNodes(t, childPath, expected.Children[i], got.Children[i])
	}
}

func TestEvaluator(t *testing.T) {
	tests := []struct {
		name       string
		expression string
		context    map[string]string
		headers    map[string][]string
		expected   bool
		wantErr    bool
	}{
		{
			name:       "simple equality match",
			expression: `http.host eq "example.com"`,
			context: map[string]string{
				"http.host": "example.com",
			},
			expected: true,
			wantErr:  false,
		},
		{
			name:       "simple equality non-match",
			expression: `http.host eq "example.com"`,
			context: map[string]string{
				"http.host": "other.com",
			},
			expected: false,
			wantErr:  false,
		},
		{
			name:       "compound AND expression",
			expression: `(http.host eq "example.com") and (ip.geoip.country eq "US")`,
			context: map[string]string{
				"http.host":        "example.com",
				"ip.geoip.country": "US",
			},
			expected: true,
			wantErr:  false,
		},
		{
			name:       "compound OR expression",
			expression: `(http.host eq "example.com") or (ip.geoip.country eq "US")`,
			context: map[string]string{
				"http.host":        "other.com",
				"ip.geoip.country": "US",
			},
			expected: true,
			wantErr:  false,
		},
		{
			name:       "negated in set",
			expression: `not ip.geoip.country in {"US" "CA"}`,
			context: map[string]string{
				"ip.geoip.country": "UK",
			},
			expected: true,
			wantErr:  false,
		},
		{
			name:       "IP in CIDR",
			expression: `ip.src in {"192.168.0.0/24"}`,
			context: map[string]string{
				"ip.src": "192.168.0.1",
			},
			expected: true,
			wantErr:  false,
		},
		{
			name:       "IP not in CIDR",
			expression: `ip.src in {"192.168.0.0/24"}`,
			context: map[string]string{
				"ip.src": "192.169.0.1",
			},
			expected: false,
			wantErr:  false,
		},
		{
			name:       "wildcard match",
			expression: `http.request.uri wildcard "/*.jpg"`,
			context: map[string]string{
				"http.request.uri": "/image.jpg",
			},
			expected: true,
			wantErr:  false,
		},
		{
			name:       "header access - Authorization header exists",
			expression: `http.request.headers["authorization"][0] eq "Bearer token123"`,
			context:    map[string]string{},
			headers: map[string][]string{
				"Authorization": {"Bearer token123"},
			},
			expected: true,
			wantErr:  false,
		},
		{
			name:       "header access - Content-Type wildcard",
			expression: `http.request.headers["content-type"][0] wildcard "application/*"`,
			context:    map[string]string{},
			headers: map[string][]string{
				"Content-Type": {"application/json"},
			},
			expected: true,
			wantErr:  false,
		},
		{
			name:       "header names access - first header name",
			expression: `http.request.headers.names[0] eq "Authorization"`,
			context:    map[string]string{},
			headers: map[string][]string{
				"Authorization": {"Bearer token123"},
				"Content-Type":  {"application/json"},
			},
			expected: true, // canonical-cased names in deterministic sorted order
			wantErr:  false,
		},
		{
			name:       "header access - case insensitive (lowercase rule, uppercase header)",
			expression: `http.request.headers["content-type"][0] eq "application/json"`,
			context:    map[string]string{},
			headers: map[string][]string{
				"Content-Type": {"application/json"},
			},
			expected: true,
			wantErr:  false,
		},
		{
			name:       "header access - case insensitive (normalized key, lowercase header)",
			expression: `http.request.headers["authorization"][0] eq "Bearer token123"`,
			context:    map[string]string{},
			headers: map[string][]string{
				"authorization": {"Bearer token123"},
			},
			expected: true,
			wantErr:  false,
		},
		{
			name:       "header access - case insensitive wire header",
			expression: `http.request.headers["x-custom-header"][0] eq "custom-value"`,
			context:    map[string]string{},
			headers: map[string][]string{
				"x-custom-header": {"custom-value"},
			},
			expected: true,
			wantErr:  false,
		},
		{
			// INTENTIONAL BEHAVIOR CHANGE: the original engine returned an
			// error for a missing field. Cloudflare's documented nil
			// comparison table makes a missing value compare false for eq
			// against a present value instead of failing evaluation.
			name:       "missing variable compares as nil",
			expression: `http.host eq "example.com"`,
			context:    map[string]string{},
			expected:   false,
			wantErr:    false,
		},
		{
			// Both sides missing: Cloudflare's nil table says nil eq nil.
			name:       "missing equals missing",
			expression: `http.host eq http.referer`,
			context:    map[string]string{},
			expected:   true,
			wantErr:    false,
		},
		{
			name:       "missing header",
			expression: `http.request.headers["missing"][0] eq "value"`,
			context:    map[string]string{},
			headers:    map[string][]string{},
			expected:   false, // Empty string != "value"
			wantErr:    false,
		},
		{
			name:       "missing header is distinct from empty",
			expression: `http.request.headers["missing"][0] eq ""`,
			context:    map[string]string{},
			headers:    map[string][]string{},
			expected:   false, // A missing indexed value is nil, not an empty string.
			wantErr:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			evaluator, err := NewExpressionEvaluator(tt.expression)
			if err != nil {
				if !tt.wantErr {
					t.Fatalf("failed to create evaluator: %v", err)
				}
				return
			}

			ctx := NewContext()
			ctx.Variables = tt.context
			if tt.headers != nil {
				// Mirror the adapter: lowercase map keys for lookup, plus
				// aligned canonical-cased name/value arrays (one name per
				// value, deterministic sorted name order).
				groups := make([]struct {
					name   string
					values []string
				}, 0, len(tt.headers))
				for headerName, headerValues := range tt.headers {
					ctx.Headers[strings.ToLower(headerName)] = headerValues
					groups = append(groups, struct {
						name   string
						values []string
					}{headerName, headerValues})
				}
				sort.Slice(groups, func(i, j int) bool { return groups[i].name < groups[j].name })
				for _, g := range groups {
					for range g.values {
						ctx.HeaderNames = append(ctx.HeaderNames, g.name)
					}
					ctx.HeaderValues = append(ctx.HeaderValues, g.values...)
				}
			}

			result, err := evaluator.Evaluate(ctx)

			if tt.wantErr {
				if err == nil {
					t.Error("expected error but got none")
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if result != tt.expected {
				t.Errorf("evaluation result mismatch\nwant: %v\ngot:  %v", tt.expected, result)
			}
		})
	}
}

func TestCustomEvaluatorFunctions(t *testing.T) {
	evaluator, err := NewExpressionEvaluator(`http.host eq "CUSTOM"`)
	if err != nil {
		t.Fatalf("failed to create evaluator: %v", err)
	}

	customCalled := false
	evaluator.SetEqualityFn(func(value string, target string) bool {
		customCalled = true
		return value == "custom" && target == "CUSTOM"
	})

	ctx := NewContext()
	ctx.Variables = map[string]string{
		"http.host": "custom",
	}

	result, err := evaluator.Evaluate(ctx)
	if err != nil {
		t.Fatalf("evaluation failed: %v", err)
	}

	if !customCalled {
		t.Error("custom equality function was not called")
	}

	if !result {
		t.Error("custom equality function returned unexpected result")
	}
}

func TestIPSetFunction(t *testing.T) {
	tests := []struct {
		name     string
		ip       string
		targets  []string
		expected bool
	}{
		{
			name:     "IP in CIDR",
			ip:       "192.168.1.1",
			targets:  []string{"192.168.1.0/24"},
			expected: true,
		},
		{
			name:     "IP not in CIDR",
			ip:       "192.168.2.1",
			targets:  []string{"192.168.1.0/24"},
			expected: false,
		},
		{
			name:     "IP equals exact IP",
			ip:       "192.168.1.1",
			targets:  []string{"192.168.1.1"},
			expected: true,
		},
		{
			name:     "Invalid IP",
			ip:       "invalid-ip",
			targets:  []string{"192.168.1.0/24"},
			expected: false,
		},
		{
			name:     "Invalid CIDR",
			ip:       "192.168.1.1",
			targets:  []string{"invalid-cidr"},
			expected: false,
		},
	}

	evaluator := NewEvaluator()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := evaluator.InIpSetFn(tt.ip, tt.targets)
			if result != tt.expected {
				t.Errorf("InIpSetFn result mismatch\nwant: %v\ngot:  %v", tt.expected, result)
			}
		})
	}
}

func TestWildcardFunction(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		pattern  string
		expected bool
	}{
		{
			name:     "exact match",
			value:    "example.jpg",
			pattern:  "example.jpg",
			expected: true,
		},
		{
			name:     "wildcard suffix match",
			value:    "image.jpg",
			pattern:  "*.jpg",
			expected: true,
		},
		{
			name:     "wildcard prefix match",
			value:    "prefix-name",
			pattern:  "prefix-*",
			expected: true,
		},
		{
			name:     "no match",
			value:    "example.png",
			pattern:  "*.jpg",
			expected: false,
		},
		{
			name:     "invalid pattern",
			value:    "example.jpg",
			pattern:  "[invalid",
			expected: false,
		},
	}

	evaluator := NewEvaluator()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := evaluator.WildCardFn(tt.value, tt.pattern)
			if result != tt.expected {
				t.Errorf("WildCardFn result mismatch\nwant: %v\ngot:  %v", tt.expected, result)
			}
		})
	}
}
