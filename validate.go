package main

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// validate type-checks the parsed AST, resolves named lists and compiles
// every expensive artifact (regular expressions, wildcard patterns, inline
// sets, ranges) once at startup. Rules that would only fail at request time
// are rejected here with the offending byte position.

type compiler struct {
	lists    listsByName
	regexes  int
	maxRegex int
	maxDepth int
}

func validate(n *Node, depth int, c *compiler) (expressionType, error) {
	if depth > c.maxDepth {
		return expressionType{}, fmt.Errorf("expression tree exceeds depth limit at byte %d", n.Position)
	}
	fail := func(format string, args ...interface{}) (expressionType, error) {
		return expressionType{}, fmt.Errorf("%s at byte %d", fmt.Sprintf(format, args...), n.Position)
	}
	switch n.Type {
	case NODE_FIELD:
		def, ok := fields[n.Value]
		if !ok {
			return fail("unsupported field %q", n.Value)
		}
		if def.kind == typeMap {
			return fail("field %q is a map and must be accessed with a key", n.Value)
		}
		return expressionType{kind: def.kind, array: def.array}, nil
	case NODE_HEADER_ACCESS:
		// Header, arg and cookie maps all hold arrays of strings
		// (Cloudflare Map<Array<String>> for http.request.cookies).
		def := fields[n.Field]
		return expressionType{kind: typeString, array: def.mapIsArr}, nil
	case NODE_ARRAY_ACCESS:
		t, err := validate(&n.Children[0], depth+1, c)
		if err != nil {
			return t, err
		}
		if !t.array || t.expanded {
			return fail("index requires an array, not a scalar or already-expanded array")
		}
		if n.Index == "*" {
			t.expanded = true
		} else {
			if _, err := strconv.ParseUint(n.Index, 10, 31); err != nil {
				return fail("array index is too large")
			}
			t.array = false
		}
		return t, nil
	case NODE_BOOL:
		return expressionType{kind: typeBool}, nil
	case NODE_LIST_REF:
		return fail("list reference is only valid on the right side of `in`")
	case NODE_EXPRESSION:
		if len(n.Children) == 1 {
			return validate(&n.Children[0], depth+1, c)
		}
		if len(n.Children) > 0 {
			return fail("unexpected set outside membership comparison")
		}
		if n.IsRange {
			return fail("range literals are only valid inside `in {...}` sets")
		}
		// Set members bypass scalar validation and are compiled by validateIn.
		if n.IsLiteral && n.LiteralType == typeIP {
			if err := validateScalarIP(n); err != nil {
				return expressionType{}, err
			}
		}
		if n.IsLiteral && n.LiteralType == typeNumber {
			// Reject out-of-range integers at startup instead of failing
			// closed on every request.
			if _, err := strconv.ParseInt(n.Value, 10, 64); err != nil {
				return fail("invalid integer literal %q", n.Value)
			}
		}
		return expressionType{kind: n.LiteralType}, nil
	case NODE_NOT:
		t, err := validate(&n.Children[0], depth+1, c)
		if err != nil {
			return t, err
		}
		if t.kind != typeBool || t.array && !t.expanded {
			return fail("`not` expects a boolean")
		}
		return t, nil
	case NODE_COMPOUND:
		a, err := validate(&n.Children[0], depth+1, c)
		if err != nil {
			return a, err
		}
		b, err := validate(&n.Children[2], depth+1, c)
		if err != nil {
			return b, err
		}
		if a.kind != typeBool || b.kind != typeBool || a.array || b.array {
			return fail("logical operators require scalar booleans")
		}
		return a, nil
	case NODE_FUNCTION_CALL:
		return c.validateFunction(n, depth, fail)
	case NODE_STATEMENT:
		return c.validateStatement(n, depth, fail)
	}
	return fail("unsupported expression node")
}

func (c *compiler) validateFunction(n *Node, depth int, fail func(string, ...interface{}) (expressionType, error)) (expressionType, error) {
	sig, ok := functionSignatures[n.Value]
	if !ok {
		return fail("unsupported function %q", n.Value)
	}
	if len(n.Children) < sig.minArgs || (sig.maxArgs >= 0 && len(n.Children) > sig.maxArgs) {
		return fail("function %q expects %d argument(s), got %d", n.Value, sig.minArgs, len(n.Children))
	}
	// has_key takes a bare map field as its first argument; the generic
	// validator would (correctly) reject bare map fields, so handle it here.
	if n.Value == "has_key" {
		src := unwrapExpression(&n.Children[0])
		if src.Type != NODE_FIELD || fields[src.Value].kind != typeMap {
			return fail("has_key requires a map field such as http.request.headers as first argument")
		}
		second, err := validate(&n.Children[1], depth+1, c)
		if err != nil {
			return second, err
		}
		if second.kind != typeString || second.array {
			return fail("has_key second argument must be a scalar string")
		}
		return expressionType{kind: typeBool}, nil
	}
	types := make([]expressionType, len(n.Children))
	var err error
	for i := range n.Children {
		types[i], err = validate(&n.Children[i], depth+1, c)
		if err != nil {
			return types[i], err
		}
	}
	scalarString := func(t expressionType) bool {
		return t.kind == typeString && !t.array
	}
	scalarNumber := func(t expressionType) bool {
		return t.kind == typeNumber && !t.array
	}
	// literalSourceForbidden functions reject plain string literals as source.
	if sig.literalSourceForbidden {
		src := &n.Children[0]
		if src.Type == NODE_EXPRESSION && src.IsLiteral && src.LiteralType == typeString {
			return fail("function %q source must be a field or expression, not a literal string", n.Value)
		}
	}
	switch n.Value {
	case "lower", "upper":
		a := types[0]
		if a.kind != typeString || (a.array && !a.expanded) {
			return fail("%s requires a string or an expanded string array", n.Value)
		}
		a.expanded = false
		return a, nil
	case "starts_with", "ends_with":
		a := types[0]
		if a.kind != typeString || (a.array && !a.expanded) {
			return fail("%s requires a string or an expanded string array as first argument", n.Value)
		}
		if !scalarString(types[1]) {
			return fail("%s second argument must be a scalar string", n.Value)
		}
		a.kind = typeBool
		a.expanded = false
		return a, nil
	case "any", "all":
		a := types[0]
		if len(n.Children) != 1 || a.kind != typeBool || !a.array || !a.expanded {
			return fail("%s requires an expanded boolean array, for example any(http.request.headers[\"name\"][*] eq \"value\")", n.Value)
		}
		return expressionType{kind: typeBool}, nil
	case "len":
		a := types[0]
		if a.kind == typeMap {
			return fail("len() does not accept maps directly")
		}
		// Cloudflare len() supports String and Array only; scalar
		// numbers/IPs/booleans are rejected instead of silently returning
		// a byte count of an internal representation.
		if !a.array && a.kind != typeString {
			return fail("len() requires a string or an array")
		}
		return expressionType{kind: typeNumber}, nil
	case "url_decode":
		a := types[0]
		if a.kind != typeString || (a.array && !a.expanded) {
			return fail("url_decode requires a string or an expanded string array")
		}
		if len(n.Children) == 2 {
			b := types[1]
			lit, ok := literalString(&n.Children[1])
			if !ok || b.array {
				return fail("url_decode options must be a literal string")
			}
			if lit != "r" && lit != "u" && lit != "ru" && lit != "ur" {
				return fail("url_decode options must be composed of \"r\" and/or \"u\", got %q", lit)
			}
		}
		a.expanded = false
		return a, nil
	case "coalesce":
		base := types[0]
		if base.array || base.kind == typeMap {
			return fail("coalesce requires scalar arguments")
		}
		for i, t := range types[1:] {
			if t.array || t.kind != base.kind {
				if err := checkIPMismatch(&n.Children[0], base, &n.Children[i+1], t); err != nil {
					return expressionType{}, err
				}
				return fail("coalesce arguments %d and 0 have different types", i+1)
			}
		}
		return base, nil
	case "concat":
		haveArray, haveString := false, false
		for i, t := range types {
			if t.kind != typeString {
				return fail("concat arguments must be strings or string arrays (argument %d)", i)
			}
			if t.array {
				haveArray = true
			} else {
				haveString = true
			}
		}
		if haveArray && haveString {
			return fail("concat cannot mix strings and arrays")
		}
		if haveArray {
			return expressionType{kind: typeString, array: true}, nil
		}
		return expressionType{kind: typeString}, nil
	case "trim", "trim_start", "trim_end":
		a := types[0]
		if a.kind != typeString || a.array {
			return fail("%s requires a scalar string", n.Value)
		}
		if len(n.Children) == 2 {
			lit, ok := literalString(&n.Children[1])
			if !ok || types[1].array {
				return fail("%s trim set must be a literal string", n.Value)
			}
			if err := checkTrimSet(lit); err != nil {
				return fail("%s: %s", n.Value, err)
			}
		}
		return expressionType{kind: typeString}, nil
	case "substring":
		a := types[0]
		if a.kind != typeString || a.array {
			return fail("substring requires a scalar string")
		}
		for i := 1; i < len(n.Children); i++ {
			if !scalarNumber(types[i]) {
				return fail("substring indexes must be integers")
			}
			if _, ok := literalInteger(&n.Children[i]); !ok {
				return fail("substring indexes must be literal integers")
			}
		}
		return expressionType{kind: typeString}, nil
	}
	return fail("unsupported function")
}

func validateScalarIP(n *Node) error {
	if strings.Contains(n.Value, "/") {
		return fmt.Errorf("expected a single IP address, got CIDR %q (use an `in` set or IP list) at byte %d", n.Value, n.Position)
	}
	if net.ParseIP(n.Value) == nil {
		return fmt.Errorf("invalid IP literal %q: expected a single IP address at byte %d", n.Value, n.Position)
	}
	return nil
}

// On type mismatches, report quoted networks at their literal instead of
// at the enclosing comparison or coalesce. String-only rules keep slashes.
func checkIPMismatch(left *Node, a expressionType, right *Node, b expressionType) error {
	switch {
	case a.kind == typeIP && b.kind == typeString:
		return checkQuotedIP(right)
	case b.kind == typeIP && a.kind == typeString:
		return checkQuotedIP(left)
	}
	return nil
}

func checkQuotedIP(n *Node) error {
	if _, ok := literalString(n); ok {
		return validateScalarIP(n)
	}
	if n.Type == NODE_FUNCTION_CALL && n.Value == "coalesce" {
		for i := range n.Children {
			if err := checkQuotedIP(&n.Children[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

func literalString(n *Node) (string, bool) {
	if n.Type == NODE_EXPRESSION && n.IsLiteral && !n.IsRange && n.LiteralType == typeString {
		return n.Value, true
	}
	return "", false
}

// unwrapExpression sees through single-child wrapper nodes.
func unwrapExpression(n *Node) *Node {
	for n.Type == NODE_EXPRESSION && len(n.Children) == 1 {
		n = &n.Children[0]
	}
	return n
}

func literalInteger(n *Node) (int64, bool) {
	if n.Type == NODE_EXPRESSION && n.IsLiteral && n.LiteralType == typeNumber {
		v, err := strconv.ParseInt(n.Value, 10, 64)
		return v, err == nil
	}
	return 0, false
}

// checkTrimSet enforces Cloudflare's "constant string without duplicate
// bytes" requirement for custom trim sets.
func checkTrimSet(lit string) error {
	seen := make(map[byte]bool)
	for i := 0; i < len(lit); i++ {
		if seen[lit[i]] {
			return fmt.Errorf("trim set %q contains duplicate bytes", lit)
		}
		seen[lit[i]] = true
	}
	return nil
}

func (c *compiler) validateStatement(n *Node, depth int, fail func(string, ...interface{}) (expressionType, error)) (expressionType, error) {
	a, err := validate(n.Source, depth+1, c)
	if err != nil {
		return a, err
	}
	op := n.Operator
	rhs := &n.Children[0]

	if op == "in" {
		return c.validateIn(n, a, rhs, depth, fail)
	}

	if a.array && !a.expanded {
		return fail("array comparisons require [0] or any/all with [*]; unindexed legacy header access is not supported")
	}
	// Quoted addresses on the right use the same scalar IP validation.
	if _, ok := literalString(rhs); ok && a.kind == typeIP {
		rhs.LiteralType = typeIP
	}
	b, err := validate(rhs, depth+1, c)
	if err != nil {
		return b, err
	}
	if b.array {
		return fail("right operand must be scalar")
	}
	if a.kind == typeBool || b.kind == typeBool {
		return fail("comparison operators do not support booleans; use the field directly or `not`")
	}
	if a.kind != b.kind {
		if err := checkIPMismatch(n.Source, a, rhs, b); err != nil {
			return expressionType{}, err
		}
		return fail("comparison operands have different types (%s vs %s)", a.kind, b.kind)
	}
	switch op {
	case "eq", "ne":
	case "lt", "le", "gt", "ge":
		if a.kind != typeNumber && a.kind != typeString {
			return fail("ordering requires strings or integers")
		}
	case "contains":
		if a.kind != typeString {
			return fail("contains requires strings")
		}
		if !isLiteralOperand(rhs) {
			return fail("contains requires a literal string on the right side")
		}
		if b.kind != typeString {
			return fail("contains requires strings")
		}
	case "wildcard", "strict wildcard":
		if a.kind != typeString {
			return fail("wildcard requires strings")
		}
		lit, ok := literalString(rhs)
		if !ok {
			return fail("wildcard requires a literal string pattern")
		}
		w, err := compileWildcard(lit, op == "wildcard")
		if err != nil {
			return fail("%s", err)
		}
		n.wildcard = w
	case "matches":
		if a.kind != typeString {
			return fail("matches requires strings")
		}
		lit, ok := literalString(rhs)
		if !ok {
			return fail("matches requires a literal regular expression")
		}
		c.regexes++
		if c.regexes > c.maxRegex {
			return fail("rule exceeds the maximum of %d regular expressions", c.maxRegex)
		}
		re, err := regexp.Compile(lit)
		if err != nil {
			return fail("invalid regular expression %q: %s", lit, err)
		}
		n.pattern = re
	default:
		return fail("unsupported comparison %q", op)
	}
	// The array/expanded flags are preserved so any()/all() can consume the
	// per-element comparison array; top-level rules still require a scalar.
	a.kind = typeBool
	return a, nil
}

func isLiteralOperand(n *Node) bool {
	return n.Type == NODE_EXPRESSION && n.IsLiteral
}

func (c *compiler) validateIn(n *Node, a expressionType, rhs *Node, depth int, fail func(string, ...interface{}) (expressionType, error)) (expressionType, error) {
	if a.kind == typeBool || a.kind == typeMap {
		return fail("`in` is not supported for %s fields", a.kind)
	}
	if a.array && !a.expanded {
		return fail("array membership requires [0] or any/all with [*]")
	}
	if rhs.Type == NODE_LIST_REF {
		list, ok := c.lists[rhs.Value]
		if !ok {
			return fail("undefined list %q", rhs.Value)
		}
		if list.kind != a.kind {
			return fail("list %q has type %s but field has type %s", rhs.Value, list.kind, a.kind)
		}
		n.list = list
		a.kind = typeBool
		return a, nil
	}
	// Inline set.
	if rhs.Type != NODE_EXPRESSION || rhs.Value != "set" {
		return fail("`in` requires an inline set or a named list")
	}
	var err error
	switch a.kind {
	case typeString:
		values := make([]string, 0, len(rhs.Children))
		for i := range rhs.Children {
			item := &rhs.Children[i]
			lit, ok := literalString(item)
			if !ok {
				return fail("set literal type does not match field")
			}
			values = append(values, lit)
		}
		n.set, err = compileStringSet(values)
	case typeNumber:
		values := make([]string, 0, len(rhs.Children))
		for i := range rhs.Children {
			item := &rhs.Children[i]
			if !isLiteralOperand(item) {
				return fail("set elements must be literals")
			}
			if item.IsRange {
				values = append(values, item.Value)
				continue
			}
			if item.LiteralType != typeNumber {
				return fail("integer set elements must be unquoted integers; ranges use start..end")
			}
			values = append(values, item.Value)
		}
		n.set, err = compileNumberSet(values)
	case typeIP:
		values := make([]string, 0, len(rhs.Children))
		for i := range rhs.Children {
			item := &rhs.Children[i]
			if !isLiteralOperand(item) {
				return fail("set elements must be literals")
			}
			if item.IsRange || item.LiteralType == typeIP {
				values = append(values, item.Value)
				continue
			}
			if item.LiteralType == typeString {
				// Quoted IP/CIDR/range members are a documented compatibility
				// extension carried over from the original implementation.
				values = append(values, item.Value)
				continue
			}
			return fail("set literal type does not match field")
		}
		n.set, err = compileIPSet(values)
	default:
		return fail("`in` is not supported for this type")
	}
	if err != nil {
		return fail("%s", err)
	}
	a.kind = typeBool
	return a, nil
}

// NewExpressionEvaluator compiles one rule expression. Named lists must be
// supplied through the compiler context; NewExpressionEvaluatorWithLists is
// the configuration-loading entry point.
type ExpressionEvaluator struct {
	ast       Node
	evaluator *Evaluator
}

// CompileExpression parses, type-checks and compiles one expression.
func CompileExpression(expression string, lists listsByName) (*ExpressionEvaluator, error) {
	tokens, err := NewLexer(expression).Tokenize()
	if err != nil {
		return nil, fmt.Errorf("lexer: %w", err)
	}
	ast, err := NewParser(tokens).Parse()
	if err != nil {
		return nil, fmt.Errorf("parser: %w", err)
	}
	c := &compiler{lists: lists, maxRegex: maxRegexesPerRule, maxDepth: maxExpressionDepth}
	kind, err := validate(&ast, 0, c)
	if err != nil {
		return nil, fmt.Errorf("invalid rule: %w", err)
	}
	if kind.kind != typeBool || kind.array {
		return nil, fmt.Errorf("rule must evaluate to a scalar boolean")
	}
	// Preparse numeric and IP literals once so request evaluation never
	// re-parses constants. Validation already rejected malformed literals;
	// a failure here is a compiler bug and fails the rule closed.
	if err := preparseLiterals(&ast); err != nil {
		return nil, fmt.Errorf("invalid rule: %w", err)
	}
	return &ExpressionEvaluator{ast: ast, evaluator: NewEvaluator()}, nil
}

// preparseLiterals walks the tree and fills the cached numeric/IP values of
// literal nodes.
func preparseLiterals(n *Node) error {
	if n.IsLiteral {
		switch n.LiteralType {
		case typeNumber:
			num, err := strconv.ParseInt(n.Value, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid integer literal %q at byte %d", n.Value, n.Position)
			}
			n.PreNumber = num
			n.HasNumber = true
		case typeIP:
			// CIDR members of `in { ... }` sets carry LiteralType typeIP
			// but are not single addresses; only preparse plain IPs.
			if strings.Contains(n.Value, "/") {
				break
			}
			ip := net.ParseIP(n.Value)
			if ip == nil {
				return fmt.Errorf("invalid IP literal %q at byte %d", n.Value, n.Position)
			}
			n.PreIP = ip
		}
	}
	if n.Source != nil {
		if err := preparseLiterals(n.Source); err != nil {
			return err
		}
	}
	for i := range n.Children {
		if err := preparseLiterals(&n.Children[i]); err != nil {
			return err
		}
	}
	return nil
}

// NewExpressionEvaluator compiles an expression without named lists.
func NewExpressionEvaluator(expression string) (*ExpressionEvaluator, error) {
	return CompileExpression(expression, nil)
}

// NewExpressionEvaluatorWithLists compiles an expression against the
// configured named lists.
func NewExpressionEvaluatorWithLists(expression string, lists listsByName) (*ExpressionEvaluator, error) {
	return CompileExpression(expression, lists)
}

func (ee *ExpressionEvaluator) Evaluate(ctx *Context) (bool, error) {
	return ee.evaluator.Evaluate(ee.ast, ctx)
}

// usesASNField reports whether the compiled expression references either
// ASN alias (ip.src.asnum / ip.geoip.asnum). The server uses this to skip
// the ASN database read on requests where the result can never matter.
func (ee *ExpressionEvaluator) usesASNField() bool {
	return astUsesASN(ee.ast)
}

func astUsesASN(n Node) bool {
	if n.Type == NODE_FIELD && (n.Value == IpSrcAsNum || n.Value == IpGeoipAsNum) {
		return true
	}
	if n.Source != nil && astUsesASN(*n.Source) {
		return true
	}
	for i := range n.Children {
		if astUsesASN(n.Children[i]) {
			return true
		}
	}
	return false
}

func (ee *ExpressionEvaluator) SetEqualityFn(fn func(string, string) bool) {
	ee.evaluator.EqualityFn = fn
}

func (ee *ExpressionEvaluator) SetInFn(fn func(string, []string) bool) {
	ee.evaluator.InSetFn = fn
}

func (ee *ExpressionEvaluator) SetInIpSetFn(fn func(string, []string) bool) {
	ee.evaluator.InIpSetFn = fn
}

func (ee *ExpressionEvaluator) SetNotEqualityFn(fn func(string, string) bool) {
	ee.evaluator.NotEqualityFn = fn
}

func (ee *ExpressionEvaluator) SetWildCardFn(fn func(string, string) bool) {
	ee.evaluator.WildCardFn = fn
	ee.evaluator.customWildcard = true
}
