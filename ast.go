package main

import (
	"bytes"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// This file defines the abstract syntax tree, the static type system and the
// Cloudflare field registry used by the rule engine.
//
// Type model (Cloudflare Rules language):
//
//   - String, Integer (Number), Boolean, IP address.
//   - Arrays of any of the above, produced by fields such as
//     http.request.headers.names or by [*] expansion inside functions.
//   - Maps (associative arrays) such as http.request.headers,
//     http.request.uri.args and http.request.cookies.
//   - Missing values (nil): an absent map key or an out-of-bounds index.
//     Nil is not a literal; comparisons follow the documented nil table.
//
// Node shapes produced by the parser are kept compatible with the historical
// single-file engine so existing AST regression tests remain meaningful.

type NodeType int

const (
	NODE_EXPRESSION NodeType = iota
	NODE_STATEMENT
	NODE_COMPOUND
	NODE_FUNCTION_CALL
	NODE_HEADER_ACCESS // map access: field["key"] for headers/args/cookies
	NODE_ARRAY_ACCESS
	NODE_FIELD
	NODE_NOT
	NODE_BOOL
	NODE_LIST_REF // $named_list on the right side of `in`
)

func (t NodeType) String() string {
	switch t {
	case NODE_EXPRESSION:
		return "expression"
	case NODE_STATEMENT:
		return "statement"
	case NODE_COMPOUND:
		return "compound"
	case NODE_FUNCTION_CALL:
		return "function"
	case NODE_HEADER_ACCESS:
		return "mapAccess"
	case NODE_ARRAY_ACCESS:
		return "arrayAccess"
	case NODE_FIELD:
		return "field"
	case NODE_NOT:
		return "not"
	case NODE_BOOL:
		return "bool"
	case NODE_LIST_REF:
		return "listRef"
	}
	return "unknown"
}

// Node is one AST node. Compiled artifacts (pattern, wildcard, set, list) are
// filled in during validation so request evaluation never compiles anything.
type Node struct {
	Type    NodeType
	Value   string
	Negated bool
	Index   string
	// Field names the map being accessed for NODE_HEADER_ACCESS nodes.
	Field       string
	Children    []Node
	Source      *Node
	Operator    string
	LiteralType valueType
	// IsLiteral marks nodes that are literals written in the expression
	// (string/number/IP/range/bool), used for startup type checks.
	IsLiteral bool
	// IsRange marks explicit range literals (1..5, 198.51.100.3..198.51.100.7)
	// which are only valid inside `in` sets.
	IsRange  bool
	pattern  *regexp.Regexp   // matches / ~ operator
	wildcard *wildcardPattern // wildcard / strict wildcard operator
	set      *compiledSet     // inline `in { ... }` set
	list     *compiledList    // `in $name` reference
	// Preparsed literal values: filled once at compile time so request
	// evaluation performs no strconv.ParseInt / net.ParseIP on constants.
	HasNumber bool
	PreNumber int64
	PreIP     net.IP
	Position  int // byte offset in the source expression
}

type valueType int

const (
	typeString valueType = iota
	typeIP
	typeNumber
	typeBool
	typeMap
)

func (v valueType) String() string {
	switch v {
	case typeString:
		return "string"
	case typeIP:
		return "IP"
	case typeNumber:
		return "integer"
	case typeBool:
		return "boolean"
	case typeMap:
		return "map"
	}
	return "unknown"
}

// expressionType is the static type of an expression subtree.
type expressionType struct {
	kind            valueType
	array, expanded bool
	// mapIsArray reports whether map values are arrays (headers/args) or
	// scalars (cookies). Only meaningful when kind == typeMap.
	mapIsArray bool
}

// Field registry -------------------------------------------------------------

// fieldDef describes one Cloudflare (or documented local extension) field.
type fieldDef struct {
	kind     valueType
	array    bool // field value is directly an array
	mapIsArr bool // for typeMap: values are arrays (else scalars)
	// optional fields may be absent from a request and evaluate to nil.
	optional bool
}

// Cloudflare field names and retained local extensions.
const (
	HttpRequestUri              = "http.request.uri"
	HttpRequestUriPath          = "http.request.uri.path"
	HttpRequestUriPathExtension = "http.request.uri.path.extension"
	HttpRequestUriQuery         = "http.request.uri.query"
	HttpRequestFullUri          = "http.request.full_uri"
	HttpRequestUriArgs          = "http.request.uri.args"
	HttpRequestUriArgsNames     = "http.request.uri.args.names"
	HttpRequestUriArgsValues    = "http.request.uri.args.values"
	RawHttpRequestUri           = "raw.http.request.uri"
	RawHttpRequestUriPath       = "raw.http.request.uri.path"
	RawHttpRequestUriQuery      = "raw.http.request.uri.query"
	HttpRequestMethod           = "http.request.method"
	HttpRequestReferer          = "http.referer"
	HttpHost                    = "http.host"
	HttpRequestHeaders          = "http.request.headers"
	HttpRequestHeadersNames     = "http.request.headers.names"
	HttpRequestHeadersValues    = "http.request.headers.values"
	HttpRequestCookies          = "http.request.cookies"
	HttpCookie                  = "http.cookie"
	HttpRequestScheme           = "http.request.scheme"
	Ssl                         = "ssl"
	IpSrc                       = "ip.src"
	IpGeoipCountry              = "ip.geoip.country"
	IpGeopipContinent           = "ip.geoip.continent"
	IpGeoipAsNum                = "ip.geoip.asnum"
	IpSrcCountry                = "ip.src.country"
	IpSrcContinent              = "ip.src.continent"
	IpSrcAsNum                  = "ip.src.asnum"
	Proto                       = "proto"      // Local extension retained for existing policies.
	AuthHeader                  = "authheader" // Local extension, not a Cloudflare field.
	UserAgent                   = "http.user_agent"
)

// fields maps every supported field name to its definition.
var fields = map[string]fieldDef{
	// Request line and authority.
	HttpRequestMethod:           {kind: typeString},
	HttpRequestUri:              {kind: typeString},
	HttpRequestUriPath:          {kind: typeString},
	HttpRequestUriPathExtension: {kind: typeString},
	HttpRequestUriQuery:         {kind: typeString},
	HttpRequestFullUri:          {kind: typeString},
	HttpHost:                    {kind: typeString},
	HttpRequestReferer:          {kind: typeString, optional: true},
	HttpRequestScheme:           {kind: typeString},
	Ssl:                         {kind: typeBool},
	UserAgent:                   {kind: typeString, optional: true},
	HttpCookie:                  {kind: typeString, optional: true},

	// Raw (pre-normalization) values.
	RawHttpRequestUri:      {kind: typeString},
	RawHttpRequestUriPath:  {kind: typeString},
	RawHttpRequestUriQuery: {kind: typeString},

	// Maps. Cookie values are arrays per Cloudflare
	// http.request.cookies (Map<Array<String>>): duplicate cookie names
	// merge their values in request order.
	HttpRequestHeaders: {kind: typeMap, mapIsArr: true},
	HttpRequestUriArgs: {kind: typeMap, mapIsArr: true},
	HttpRequestCookies: {kind: typeMap, mapIsArr: true},

	// Array fields.
	HttpRequestHeadersNames:  {kind: typeString, array: true},
	HttpRequestHeadersValues: {kind: typeString, array: true},
	HttpRequestUriArgsNames:  {kind: typeString, array: true},
	HttpRequestUriArgsValues: {kind: typeString, array: true},

	// Client identity.
	IpSrc:             {kind: typeIP},
	IpSrcCountry:      {kind: typeString, optional: true},
	IpSrcContinent:    {kind: typeString, optional: true},
	IpSrcAsNum:        {kind: typeNumber, optional: true},
	IpGeoipCountry:    {kind: typeString, optional: true},
	IpGeopipContinent: {kind: typeString, optional: true},
	IpGeoipAsNum:      {kind: typeNumber, optional: true},

	// Local extensions.
	Proto:      {kind: typeString},
	AuthHeader: {kind: typeString, optional: true},
}

// Fields known to be populated by the HTTP adapter. Anything else is a
// configuration mistake and is rejected at rule validation time.
var populatedFields = map[string]bool{
	HttpRequestMethod: true, HttpRequestUri: true, HttpRequestUriPath: true,
	HttpRequestUriPathExtension: true, HttpRequestUriQuery: true, HttpRequestFullUri: true,
	HttpHost: true, HttpRequestReferer: true, HttpRequestScheme: true, Ssl: true,
	UserAgent: true, HttpCookie: true,
	RawHttpRequestUri: true, RawHttpRequestUriPath: true, RawHttpRequestUriQuery: true,
	HttpRequestHeaders: true, HttpRequestUriArgs: true, HttpRequestCookies: true,
	HttpRequestHeadersNames: true, HttpRequestHeadersValues: true,
	HttpRequestUriArgsNames: true, HttpRequestUriArgsValues: true,
	IpSrc: true, IpSrcCountry: true, IpSrcContinent: true, IpSrcAsNum: true,
	IpGeoipCountry: true, IpGeopipContinent: true, IpGeoipAsNum: true,
	Proto: true, AuthHeader: true,
}

// functionSignatures describes each supported function for validation.
type functionSignature struct {
	// minArgs/maxArgs bound the argument count (-1 for unbounded).
	minArgs, maxArgs int
	// literalSourceForbidden marks functions whose first argument must be a
	// field or function result, not a literal (Cloudflare requirement).
	literalSourceForbidden bool
}

var functionSignatures = map[string]functionSignature{
	"lower":       {minArgs: 1, maxArgs: 1},
	"upper":       {minArgs: 1, maxArgs: 1},
	"starts_with": {minArgs: 2, maxArgs: 2},
	"ends_with":   {minArgs: 2, maxArgs: 2},
	"any":         {minArgs: 1, maxArgs: 1},
	"all":         {minArgs: 1, maxArgs: 1},
	"len":         {minArgs: 1, maxArgs: 1},
	"url_decode":  {minArgs: 1, maxArgs: 2, literalSourceForbidden: true},
	"has_key":     {minArgs: 2, maxArgs: 2},
	"coalesce":    {minArgs: 2, maxArgs: -1},
	"concat":      {minArgs: 1, maxArgs: -1},
	"trim":        {minArgs: 1, maxArgs: 2, literalSourceForbidden: true},
	"trim_start":  {minArgs: 1, maxArgs: 2, literalSourceForbidden: true},
	"trim_end":    {minArgs: 1, maxArgs: 2, literalSourceForbidden: true},
	"substring":   {minArgs: 2, maxArgs: 3, literalSourceForbidden: true},
}

// Resource limits enforced at configuration load time.
const (
	maxExpressionLength  = 4096
	maxExpressionDepth   = 64
	maxRegexesPerRule    = 64 // Cloudflare-documented per-rule regex limit.
	maxWildcardStars     = 8  // Cloudflare-documented wildcard DoS limit.
	maxInlineSetElements = 1024
	maxNamedLists        = 100
	maxListEntries       = 10000
	maxURILength         = 1 << 16 // 64 KiB; also bounded by MaxHeaderBytes.
	maxURLDecodeRounds   = 10      // bound for url_decode(..., "r").
)

// Helpers ---------------------------------------------------------------------

func asciiLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func digit(c byte) bool       { return c >= '0' && c <= '9' }

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

// asciiEqualFold compares two strings with ASCII case folding only, without
// allocating. Non-ASCII bytes must be equal.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// parseIPRange parses an explicit Cloudflare IP range "start..end".
func parseIPRange(s string) (net.IP, net.IP, error) {
	parts := strings.SplitN(s, "..", 2)
	if len(parts) != 2 {
		return nil, nil, fmt.Errorf("not an IP range")
	}
	start, end := net.ParseIP(strings.TrimSpace(parts[0])), net.ParseIP(strings.TrimSpace(parts[1]))
	if start == nil || end == nil {
		return nil, nil, fmt.Errorf("invalid IP range %q", s)
	}
	// Ranges must not mix address families.
	if (start.To4() == nil) != (end.To4() == nil) {
		return nil, nil, fmt.Errorf("IP range %q mixes IPv4 and IPv6", s)
	}
	// A reversed range would silently never match; reject it at startup.
	if bytes.Compare(start.To16(), end.To16()) > 0 {
		return nil, nil, fmt.Errorf("IP range %q has start greater than end", s)
	}
	return start, end, nil
}

// parseIntegerRange parses an explicit Cloudflare integer range "start..end".
func parseIntegerRange(s string) (int64, int64, error) {
	parts := strings.SplitN(s, "..", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("not an integer range")
	}
	start, err := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid integer range %q", s)
	}
	end, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid integer range %q", s)
	}
	if start > end {
		return 0, 0, fmt.Errorf("integer range %q has start greater than end", s)
	}
	return start, end, nil
}
