package main

import (
	"fmt"
	"strconv"
	"strings"
)

// URL normalization for rule evaluation, following Cloudflare's documented
// behavior (https://developers.cloudflare.com/rules/normalization/how-it-works/).
//
// Modes:
//   - NormRaw: keep the received path bytes untouched (still validated as an
//     origin-form request target).
//   - NormRFC3986: RFC 3986 normalization — percent-decode unreserved
//     characters, uppercase preserved escapes, percent-encode other literal
//     bytes, remove dot segments.
//   - NormCloudflare: Cloudflare normalization — convert literal backslashes
//     to forward slashes, merge successive forward slashes, then apply RFC
//     3986 normalization.
//
// Normalization applies only to rule evaluation; the request forwarded to the
// backend is never rewritten. Query strings are split off before path
// normalization and are never decoded or reordered.

type NormMode int

const (
	NormRaw NormMode = iota
	NormRFC3986
	NormCloudflare
)

func ParseNormMode(s string) (NormMode, error) {
	switch strings.ToLower(s) {
	case "", "rfc3986":
		return NormRFC3986, nil
	case "raw", "disabled":
		return NormRaw, nil
	case "cloudflare":
		return NormCloudflare, nil
	}
	return NormRFC3986, fmt.Errorf("unknown normalization mode %q; use raw, rfc3986 or cloudflare", s)
}

func (m NormMode) String() string {
	switch m {
	case NormRaw:
		return "raw"
	case NormCloudflare:
		return "cloudflare"
	}
	return "rfc3986"
}

// normalizeRequestURI validates an origin-form request target and returns the
// normalized URI (path plus query), normalized path, query, and the raw path
// exactly as received.
func normalizeRequestURI(raw string, mode NormMode) (uri, path, query, rawPath string, err error) {
	if !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "#\r\n\x00") {
		err = fmt.Errorf("forwarded URI must be an origin-form request target without a fragment")
		return
	}
	if len(raw) > maxURILength {
		err = fmt.Errorf("forwarded URI exceeds %d bytes", maxURILength)
		return
	}
	rawPath, query, hasQuery := strings.Cut(raw, "?")
	// The query is validated for plausible escapes but never rewritten.
	if !validQueryEscapes(query) {
		err = fmt.Errorf("invalid query escape")
		return
	}
	if !validPathEscapes(rawPath) {
		err = fmt.Errorf("invalid path escape")
		return
	}
	switch mode {
	case NormRaw:
		path = rawPath
	case NormRFC3986:
		path = removeDotSegments(rfc3986Encode(rawPath))
	case NormCloudflare:
		path = removeDotSegments(rfc3986Encode(mergeSlashes(replaceBackslashes(rawPath))))
	}
	uri = path
	if hasQuery {
		uri += "?" + query
	}
	return
}

func unreserved(c byte) bool {
	return asciiLetter(c) || digit(c) || c == '-' || c == '.' || c == '_' || c == '~'
}

// rfc3986Encode decodes percent-encoded unreserved characters, uppercases
// preserved escapes and percent-encodes every other literal byte. Reserved
// characters (: / ? # [ ] @ ! $ & ' ( ) * + , ; =) are neither encoded nor
// decoded; %2F and %25 therefore remain encoded.
func rfc3986Encode(rawPath string) string {
	var encoded strings.Builder
	encoded.Grow(len(rawPath) + 16)
	for i := 0; i < len(rawPath); i++ {
		c := rawPath[i]
		if c == '%' {
			if i+2 >= len(rawPath) || !isHex(rawPath[i+1]) || !isHex(rawPath[i+2]) {
				// Invalid escapes cannot occur for validated origin-form
				// targets, but never pass them through silently.
				encoded.WriteString("%25")
				continue
			}
			decoded, _ := strconv.ParseUint(rawPath[i+1:i+3], 16, 8)
			i += 2
			b := byte(decoded)
			if unreserved(b) {
				encoded.WriteByte(b)
			} else {
				fmt.Fprintf(&encoded, "%%%02X", b)
			}
			continue
		}
		if unreserved(c) || strings.ContainsRune(":/@!$&'()*+,;=[]", rune(c)) {
			encoded.WriteByte(c)
		} else {
			fmt.Fprintf(&encoded, "%%%02X", c)
		}
	}
	return encoded.String()
}

// replaceBackslashes converts literal backslashes to forward slashes.
// Percent-encoded backslashes (%5C) are left untouched.
func replaceBackslashes(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	return strings.ReplaceAll(s, `\`, `/`)
}

// mergeSlashes collapses runs of literal forward slashes into one. Encoded
// slashes (%2F) are not affected.
func mergeSlashes(s string) string {
	if !strings.Contains(s, "//") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	prevSlash := false
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			if prevSlash {
				continue
			}
			prevSlash = true
		} else {
			prevSlash = false
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// removeDotSegments implements RFC 3986 section 5.2.4 with amortized-linear
// behavior: completed segments are appended to a byte buffer and recorded in
// a start-offset stack so ".." removal truncates the buffer instead of
// rescanning it (the historical implementation was quadratic).
func removeDotSegments(input string) string {
	var out []byte
	var segStart []int
	i := 0
	for i < len(input) {
		switch {
		case strings.HasPrefix(input[i:], "../"):
			i += 3
		case strings.HasPrefix(input[i:], "./"):
			i += 2
		case strings.HasPrefix(input[i:], "/./"):
			i += 2
		case strings.HasPrefix(input[i:], "/.") && len(input)-i == 2:
			i = len(input)
			out = append(out, '/')
		case strings.HasPrefix(input[i:], "/../"):
			i += 3
			popSegment(&out, &segStart)
		case strings.HasPrefix(input[i:], "/..") && len(input)-i == 3:
			i = len(input)
			popSegment(&out, &segStart)
			out = append(out, '/')
		case input[i:] == "." || input[i:] == "..":
			i = len(input)
		default:
			end := len(input)
			start := i
			if input[i] == '/' {
				start = i + 1
			}
			if next := strings.IndexByte(input[start:], '/'); next >= 0 {
				end = start + next
			}
			mark := len(out)
			out = append(out, input[i:end]...)
			segStart = append(segStart, mark)
			i = end
		}
	}
	return string(out)
}

// popSegment removes the last completed segment by truncating the output
// buffer at the recorded segment start.
func popSegment(out *[]byte, segStart *[]int) {
	if len(*segStart) == 0 {
		*out = (*out)[:0]
		return
	}
	last := len(*segStart) - 1
	cut := (*segStart)[last]
	*out = (*out)[:cut]
	*segStart = (*segStart)[:last]
}

// validPathEscapes reports whether every '%' in the path starts a valid
// percent escape.
func validPathEscapes(path string) bool {
	for i := 0; i < len(path); i++ {
		if path[i] == '%' {
			if i+2 >= len(path) || !isHex(path[i+1]) || !isHex(path[i+2]) {
				return false
			}
			i += 2
		}
	}
	return true
}

// validQueryEscapes reports whether every '%' in the query starts a valid
// percent escape. The query content itself is preserved verbatim.
func validQueryEscapes(query string) bool {
	for i := 0; i < len(query); i++ {
		if query[i] == '%' {
			if i+2 >= len(query) || !isHex(query[i+1]) || !isHex(query[i+2]) {
				return false
			}
			i += 2
		}
	}
	return true
}
