package main

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Runtime evaluation. Compiled artifacts (regexes, wildcard patterns, sets,
// lists) are attached to AST nodes at startup; evaluation never compiles
// anything and never mutates the AST, so compiled rules are immutable and
// safe for concurrent use.

// Context carries the per-request field values consumed by rules.
//
// Variables holds scalar fields. A field absent from Variables evaluates to
// a missing value (nil) with Cloudflare's documented nil comparison table;
// the HTTP adapter populates every field it can derive from the request.
//
// The header and argument array fields are built once by the adapter from a
// single ordered sequence so names and values stay aligned index-by-index:
// one name per value, duplicates preserved, original wire order kept. When
// they are nil (hand-built contexts), evaluation derives the same aligned
// pair from the maps.
type Context struct {
	Variables map[string]string
	Headers   map[string][]string
	// HeaderNames holds one header name per value in HeaderValues, in
	// deterministic name order. HeaderValues holds the matching values.
	// Neither is mutated during evaluation.
	HeaderNames  []string
	HeaderValues []string
	// Args holds raw query arguments (no decoding) keyed by name.
	// ArgNames/ArgValues hold every occurrence in wire order (duplicates
	// preserved, raw encoding intact), per the Cloudflare
	// http.request.uri.args.names/.values fields.
	Args      map[string][]string
	ArgNames  []string
	ArgValues []string
	// Cookies maps decoded cookie names to ALL of their values in request
	// order (Cloudflare http.request.cookies is Map<Array<String>>).
	// CookieOrder records first-seen decoded-name order. Values are kept
	// verbatim; only names are URL-decoded.
	Cookies     map[string][]string
	CookieOrder []string
}

func NewContext() *Context {
	return &Context{
		Variables: map[string]string{},
		Headers:   map[string][]string{},
		Args:      map[string][]string{},
		Cookies:   map[string][]string{},
	}
}

type runtimeValue struct {
	kind           valueType
	s              string
	number         int64
	b              bool
	missing, array bool
	items          []runtimeValue
	// ip caches the parsed form of an IP value when the producer already
	// parsed it (compile-time literal or per-request field validation),
	// so comparisons never re-parse the same address.
	ip net.IP
}

func missingValue(kind valueType) runtimeValue {
	return runtimeValue{kind: kind, missing: true}
}

// parsedIP returns the cached parsed IP when present and falls back to
// parsing the string form (hand-built values, quoted compatibility forms).
func (v runtimeValue) parsedIP() net.IP {
	if v.ip != nil {
		return v.ip
	}
	return net.ParseIP(v.s)
}

func stringArray(values []string) runtimeValue {
	v := runtimeValue{kind: typeString, array: true}
	for _, s := range values {
		v.items = append(v.items, runtimeValue{kind: typeString, s: s})
	}
	return v
}

// missingStringArray represents an absent map key or out-of-bounds array.
func missingStringArray() runtimeValue {
	return runtimeValue{kind: typeString, array: true, missing: true}
}

// Evaluator keeps the historical hook functions for custom equality and
// wildcard behavior. Compiled sets are used for `in`; InSetFn/InIpSetFn
// remain available as utilities and for compatibility.
type Evaluator struct {
	EqualityFn     func(string, string) bool
	InSetFn        func(string, []string) bool
	InIpSetFn      func(string, []string) bool
	NotEqualityFn  func(string, string) bool
	WildCardFn     func(string, string) bool
	customWildcard bool
}

func NewEvaluator() *Evaluator {
	return &Evaluator{
		EqualityFn:    func(a, b string) bool { return a == b },
		NotEqualityFn: func(a, b string) bool { return a != b },
		InSetFn: func(a string, bs []string) bool {
			for _, b := range bs {
				if a == b {
					return true
				}
			}
			return false
		},
		InIpSetFn: func(a string, bs []string) bool {
			ip := net.ParseIP(a)
			if ip == nil {
				return false
			}
			for _, b := range bs {
				if strings.Contains(b, "/") {
					if _, subnet, err := net.ParseCIDR(b); err == nil && subnet.Contains(ip) {
						return true
					}
				} else if other := net.ParseIP(b); other != nil && other.Equal(ip) {
					return true
				}
			}
			return false
		},
		WildCardFn: func(a, b string) bool {
			w, err := compileWildcard(b, true)
			return err == nil && w.match(a)
		},
	}
}

func (e *Evaluator) value(n Node, ctx *Context) (runtimeValue, error) {
	switch n.Type {
	case NODE_EXPRESSION:
		if len(n.Children) == 1 {
			return e.value(n.Children[0], ctx)
		}
		v := runtimeValue{kind: n.LiteralType, s: n.Value}
		switch n.LiteralType {
		case typeNumber:
			// The compiler preparse pass fills PreNumber for every valid
			// literal; the ParseInt fallback keeps the evaluator safe for
			// hand-built trees.
			if n.HasNumber {
				v.number = n.PreNumber
				break
			}
			num, err := strconv.ParseInt(n.Value, 10, 64)
			if err != nil {
				return v, fmt.Errorf("invalid integer literal %q", n.Value)
			}
			v.number = num
		case typeIP:
			v.ip = n.PreIP
		}
		return v, nil
	case NODE_BOOL:
		return runtimeValue{kind: typeBool, b: n.Value == "true"}, nil
	case NODE_FIELD:
		def := fields[n.Value]
		if def.array {
			switch n.Value {
			case HttpRequestHeadersNames:
				if ctx.HeaderNames != nil {
					return stringArray(ctx.HeaderNames), nil
				}
				names, _ := headerArrays(ctx)
				return stringArray(names), nil
			case HttpRequestHeadersValues:
				if ctx.HeaderValues != nil {
					return stringArray(ctx.HeaderValues), nil
				}
				_, values := headerArrays(ctx)
				return stringArray(values), nil
			case HttpRequestUriArgsNames:
				return stringArray(ctx.ArgNames), nil
			case HttpRequestUriArgsValues:
				return stringArray(ctx.ArgValues), nil
			}
			return missingStringArray(), nil
		}
		s, ok := ctx.Variables[n.Value]
		if !ok {
			return missingValue(def.kind), nil
		}
		v := runtimeValue{kind: def.kind, s: s}
		switch def.kind {
		case typeNumber:
			num, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return v, fmt.Errorf("invalid numeric field %s", n.Value)
			}
			v.number = num
		case typeIP:
			ip := net.ParseIP(s)
			if ip == nil {
				return v, fmt.Errorf("invalid IP field %s", n.Value)
			}
			v.ip = ip
		case typeBool:
			if s != "true" && s != "false" {
				return v, fmt.Errorf("invalid boolean field %s", n.Value)
			}
			v.b = s == "true"
		}
		return v, nil
	case NODE_HEADER_ACCESS:
		switch n.Field {
		case HttpRequestHeaders:
			vals, ok := ctx.Headers[n.Value]
			if !ok {
				return missingStringArray(), nil
			}
			return stringArray(vals), nil
		case HttpRequestUriArgs:
			vals, ok := ctx.Args[n.Value]
			if !ok {
				return missingStringArray(), nil
			}
			return stringArray(vals), nil
		case HttpRequestCookies:
			vals, ok := ctx.Cookies[n.Value]
			if !ok {
				return missingStringArray(), nil
			}
			return stringArray(vals), nil
		}
		return runtimeValue{}, fmt.Errorf("unknown map field %q", n.Field)
	case NODE_ARRAY_ACCESS:
		v, err := e.value(n.Children[0], ctx)
		if err != nil {
			return v, err
		}
		if n.Index == "*" {
			return v, nil
		}
		if v.missing {
			return missingValue(v.kind), nil
		}
		idx, _ := strconv.ParseUint(n.Index, 10, 31)
		if idx >= uint64(len(v.items)) {
			return missingValue(v.kind), nil
		}
		return v.items[idx], nil
	case NODE_NOT:
		v, err := e.value(n.Children[0], ctx)
		if err != nil {
			return v, err
		}
		if v.array {
			for i := range v.items {
				if v.items[i].missing {
					continue
				}
				v.items[i].b = !v.items[i].b
			}
			return v, nil
		}
		if v.missing {
			return missingValue(typeBool), nil
		}
		v.b = !v.b
		return v, nil
	case NODE_COMPOUND:
		a, err := e.value(n.Children[0], ctx)
		if err != nil {
			return a, err
		}
		if a.array {
			return a, fmt.Errorf("logical operators require scalar booleans")
		}
		op := n.Children[1].Value
		// Short-circuit only when the left operand alone decides the result
		// (a present `false` for and, a present `true` for or). A missing
		// operand never short-circuits: its influence depends on the right
		// operand. xor always evaluates both sides.
		if !a.missing && ((op == "and" && !a.b) || (op == "or" && a.b)) {
			return runtimeValue{kind: typeBool, b: op == "or"}, nil
		}
		b, err := e.value(n.Children[2], ctx)
		if err != nil {
			return b, err
		}
		if b.array {
			return b, fmt.Errorf("logical operators require scalar booleans")
		}
		// Three-valued (Kleene) logic with the missing state computed
		// explicitly instead of inherited from either operand:
		//   and: false dominates; true+missing = missing; missing+missing = missing
		//   or:  true dominates;  false+missing = missing; missing+missing = missing
		//   xor: any missing operand yields missing
		if a.missing || b.missing {
			switch op {
			case "and":
				if !b.missing && !b.b {
					return runtimeValue{kind: typeBool, b: false}, nil
				}
			case "or":
				if !b.missing && b.b {
					return runtimeValue{kind: typeBool, b: true}, nil
				}
			}
			return missingValue(typeBool), nil
		}
		switch op {
		case "and":
			return runtimeValue{kind: typeBool, b: a.b && b.b}, nil
		case "or":
			return runtimeValue{kind: typeBool, b: a.b || b.b}, nil
		default:
			return runtimeValue{kind: typeBool, b: a.b != b.b}, nil
		}
	case NODE_FUNCTION_CALL:
		return e.callFunction(n, ctx)
	case NODE_STATEMENT:
		return e.statement(n, ctx)
	}
	return runtimeValue{}, fmt.Errorf("unsupported runtime expression")
}

// statement evaluates a comparison. Map-access LHS values are resolved with
// the field context stored on the statement source chain.
func (e *Evaluator) statement(n Node, ctx *Context) (runtimeValue, error) {
	a, err := e.value(*n.Source, ctx)
	if err != nil {
		return a, err
	}
	op := n.Operator
	var b runtimeValue
	if op != "in" {
		b, err = e.value(n.Children[0], ctx)
		if err != nil {
			return b, err
		}
	}
	compare := func(v runtimeValue) runtimeValue {
		return runtimeValue{kind: typeBool, b: e.compare(v, b, op, n)}
	}
	if a.array {
		out := runtimeValue{kind: typeBool, array: true}
		for i := range a.items {
			out.items = append(out.items, compare(a.items[i]))
		}
		return out, nil
	}
	return compare(a), nil
}

func (e *Evaluator) compare(a, b runtimeValue, op string, n Node) bool {
	// Operators other than the six comparison operators never match a
	// missing value (documented deviation from the nil comparison table,
	// which only covers eq/ne/lt/le/gt/ge).
	if a.missing || b.missing {
		switch op {
		case "eq":
			return a.missing && b.missing
		case "ne":
			return a.missing != b.missing
		case "le", "ge":
			return a.missing && b.missing
		default:
			return false
		}
	}
	equal := func() bool {
		switch a.kind {
		case typeIP:
			return a.parsedIP().Equal(b.parsedIP())
		case typeNumber:
			return a.number == b.number
		case typeBool:
			return a.b == b.b
		default:
			return e.EqualityFn(a.s, b.s)
		}
	}
	switch op {
	case "eq":
		return equal()
	case "ne":
		if a.kind == typeString {
			return e.NotEqualityFn(a.s, b.s)
		}
		return !equal()
	case "in":
		set := n.set
		if n.list != nil {
			set = n.list.set
		}
		if set == nil {
			return false
		}
		switch a.kind {
		case typeIP:
			return set.containsIP(a.parsedIP())
		case typeNumber:
			return set.containsNumber(a.number)
		default:
			return set.containsString(a.s)
		}
	case "contains":
		return strings.Contains(a.s, b.s)
	case "wildcard":
		if e.customWildcard {
			return e.WildCardFn(a.s, b.s)
		}
		return n.wildcard.match(a.s)
	case "strict wildcard":
		if e.customWildcard {
			return e.WildCardFn(a.s, b.s)
		}
		return n.wildcard.match(a.s)
	case "lt", "le", "gt", "ge":
		cmp := strings.Compare(a.s, b.s)
		if a.kind == typeNumber {
			cmp = 0
			if a.number < b.number {
				cmp = -1
			} else if a.number > b.number {
				cmp = 1
			}
		}
		switch op {
		case "lt":
			return cmp < 0
		case "le":
			return cmp <= 0
		case "gt":
			return cmp > 0
		default:
			return cmp >= 0
		}
	case "matches":
		return n.pattern.MatchString(a.s)
	}
	return false
}

// callFunction evaluates a function call node.
func (e *Evaluator) callFunction(n Node, ctx *Context) (runtimeValue, error) {
	a, err := e.value(n.Children[0], ctx)
	if err != nil {
		return a, err
	}
	args := []runtimeValue{a}
	for i := 1; i < len(n.Children); i++ {
		v, err := e.value(n.Children[i], ctx)
		if err != nil {
			return v, err
		}
		args = append(args, v)
	}
	switch n.Value {
	case "any", "all":
		if a.missing {
			// Expansion of a missing array behaves like an empty array.
			return runtimeValue{kind: typeBool, b: n.Value == "all"}, nil
		}
		result := n.Value == "all"
		for _, v := range a.items {
			if n.Value == "any" && v.b {
				result = true
				break
			}
			if n.Value == "all" && !v.b {
				result = false
				break
			}
		}
		return runtimeValue{kind: typeBool, b: result}, nil
	case "lower", "upper":
		return transformArray(a, typeString, func(v runtimeValue) runtimeValue {
			if n.Value == "lower" {
				v.s = asciiLower(v.s)
			} else {
				v.s = asciiUpper(v.s)
			}
			return v
		})
	case "starts_with", "ends_with":
		b := args[1]
		pred := func(v runtimeValue) runtimeValue {
			v.kind = typeBool
			if v.missing || b.missing {
				v.missing = true
				return v
			}
			if n.Value == "starts_with" {
				v.b = strings.HasPrefix(v.s, b.s)
			} else {
				v.b = strings.HasSuffix(v.s, b.s)
			}
			return v
		}
		return transformArray(a, typeBool, pred)
	case "len":
		if a.missing {
			return missingValue(typeNumber), nil
		}
		if a.array {
			return runtimeValue{kind: typeNumber, number: int64(len(a.items))}, nil
		}
		return runtimeValue{kind: typeNumber, number: int64(len(a.s))}, nil
	case "url_decode":
		opts := ""
		if len(args) == 2 && !args[1].missing {
			opts = args[1].s
		}
		recursive, unicodeMode := strings.Contains(opts, "r"), strings.Contains(opts, "u")
		// Element-wise over expanded arrays (e.g.
		// any(url_decode(http.request.uri.args["q"][*])[*] eq "x"));
		// a missing source stays missing.
		return transformArray(a, typeString, func(v runtimeValue) runtimeValue {
			v.s = urlDecode(v.s, recursive, unicodeMode)
			return v
		})
	case "has_key":
		mapField, ok := mapFieldName(n.Children[0])
		if !ok {
			return runtimeValue{}, fmt.Errorf("has_key requires a map field")
		}
		key := args[1]
		// The map field itself is never "missing" (an absent key inside the
		// map is the question being asked), so only the key can be missing.
		if key.missing {
			return missingValue(typeBool), nil
		}
		found := false
		switch mapField {
		case HttpRequestHeaders:
			_, found = ctx.Headers[key.s]
		case HttpRequestUriArgs:
			_, found = ctx.Args[key.s]
		case HttpRequestCookies:
			_, found = ctx.Cookies[key.s]
		}
		return runtimeValue{kind: typeBool, b: found}, nil
	case "coalesce":
		for _, v := range args {
			if !v.missing {
				return v, nil
			}
		}
		return missingValue(args[0].kind), nil
	case "concat":
		anyArray := false
		anyPresent := false
		var sb strings.Builder
		var items []runtimeValue
		for _, v := range args {
			if v.missing {
				// Cloudflare concat skips missing arguments.
				continue
			}
			anyPresent = true
			if v.array {
				anyArray = true
				items = append(items, v.items...)
			} else {
				sb.WriteString(v.s)
			}
		}
		if !anyPresent {
			// Every argument missing: the result stays missing.
			return missingValue(args[0].kind), nil
		}
		if anyArray {
			out := runtimeValue{kind: typeString, array: true}
			out.items = items
			return out, nil
		}
		return runtimeValue{kind: typeString, s: sb.String()}, nil
	case "trim", "trim_start", "trim_end":
		cutset := defaultTrimCutset
		if len(args) == 2 && !args[1].missing {
			cutset = args[1].s
		}
		return transformArray(a, typeString, func(v runtimeValue) runtimeValue {
			v.s = trimBytes(v.s, cutset, n.Value)
			return v
		})
	case "substring":
		if a.missing {
			return missingValue(typeString), nil
		}
		start := args[1].number
		end := int64(len(a.s))
		if len(args) == 3 {
			end = args[2].number
		}
		return runtimeValue{kind: typeString, s: substringBytes(a.s, start, end)}, nil
	}
	return runtimeValue{}, fmt.Errorf("unsupported function %q", n.Value)
}

// mapFieldName returns the map field name when the node is a direct map
// field reference.
func mapFieldName(n Node) (string, bool) {
	for n.Type == NODE_EXPRESSION && len(n.Children) == 1 {
		n = n.Children[0]
	}
	if n.Type == NODE_FIELD && fields[n.Value].kind == typeMap {
		return n.Value, true
	}
	return "", false
}

// The result type is known even when there is no element to transform.
func transformArray(a runtimeValue, kind valueType, fn func(runtimeValue) runtimeValue) (runtimeValue, error) {
	a.kind = kind
	if a.missing {
		return a, nil
	}
	if !a.array {
		return fn(a), nil
	}
	for i := range a.items {
		a.items[i] = fn(a.items[i])
	}
	return a, nil
}

const defaultTrimCutset = "\x09\x0a\x0b\x0c\x0d\x20"

func trimBytes(s, cutset, mode string) string {
	switch mode {
	case "trim_start":
		return strings.TrimLeft(s, cutset)
	case "trim_end":
		return strings.TrimRight(s, cutset)
	}
	return strings.Trim(s, cutset)
}

// substringBytes implements Cloudflare substring semantics with negative
// indexes counting from the end, clamped to the string bounds.
func substringBytes(s string, start, end int64) string {
	n := int64(len(s))
	if start < 0 {
		start += n
	}
	if end < 0 {
		end += n
	}
	if start < 0 {
		start = 0
	}
	if end > n {
		end = n
	}
	if start >= end {
		return ""
	}
	return s[start:end]
}

// urlDecode decodes percent escapes and `+` as spaces, per Cloudflare's
// url_decode documentation. Invalid escapes are passed through unchanged.
// Recursive mode ("r") repeats decoding up to maxURLDecodeRounds times.
func urlDecode(s string, recursive, unicodeMode bool) string {
	out := urlDecodeOnce(s, unicodeMode)
	for i := 1; recursive && out != s && i < maxURLDecodeRounds; i++ {
		s = out
		out = urlDecodeOnce(out, unicodeMode)
	}
	return out
}

func urlDecodeOnce(s string, unicodeMode bool) string {
	if !strings.ContainsRune(s, '%') && !strings.ContainsRune(s, '+') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			b.WriteByte(' ')
		case '%':
			if i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
				v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
				b.WriteByte(byte(v))
				i += 2
				continue
			}
			if unicodeMode && i+6 <= len(s) && s[i+1] == 'u' {
				if v, ok := parseUnicodeEscape(s[i+2 : i+6]); ok {
					b.WriteRune(v)
					i += 5
					continue
				}
			}
			b.WriteByte('%')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func parseUnicodeEscape(s string) (rune, bool) {
	if len(s) != 4 {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 16, 16)
	if err != nil {
		return 0, false
	}
	return rune(v), true
}

func isHex(c byte) bool {
	return digit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// Evaluate reduces the AST to the rule's boolean verdict. A missing final
// value means "no match" (false), mirroring Cloudflare where nil expressions
// do not match; runtime errors are returned so the server can fail closed.
func (e *Evaluator) Evaluate(node Node, ctx *Context) (bool, error) {
	v, err := e.value(node, ctx)
	if err != nil {
		return false, err
	}
	if v.kind != typeBool || v.array {
		return false, fmt.Errorf("rule must evaluate to a scalar boolean")
	}
	if v.missing {
		return false, nil
	}
	return v.b, nil
}

// sortedHeaderNames returns a deterministic ordering of header names.
func sortedHeaderNames(ctx *Context) []string {
	names := make([]string, 0, len(ctx.Headers))
	for name := range ctx.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// headerArrays derives the header name and value arrays from the header map
// in one pass so that every name lines up with its value index-by-index:
// one name per value, per-name value order preserved, comma-containing
// values never split. The adapter precomputes the same aligned pair once
// per request; this fallback keeps hand-built contexts consistent.
func headerArrays(ctx *Context) (names, values []string) {
	for _, name := range sortedHeaderNames(ctx) {
		vals := ctx.Headers[name]
		for range vals {
			names = append(names, name)
		}
		values = append(values, vals...)
	}
	return names, values
}
