package main

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Wildcard matching implements Cloudflare `wildcard` (case-insensitive) and
// `strict wildcard` (case-sensitive) semantics:
//
//   - the ENTIRE value must match the pattern,
//   - `*` matches zero or more characters and crosses `/` (slashes have no
//     special meaning),
//   - `\*` escapes a literal star and `\\` a literal backslash; no other
//     escape is valid,
//   - two unescaped `*` in a row are invalid,
//   - patterns may contain at most maxWildcardStars unescaped stars
//     (Cloudflare-documented DoS limit).
//
// The matcher is a port of the linear-time backtracking algorithm used by
// Cloudflare's open-source wildcard crate, adapted to precompiled pattern
// parts so request evaluation performs no pattern parsing and, for literal
// segments, no allocation. Case folding is ASCII-only (see README for the
// documented difference from Cloudflare's Unicode-aware implementation).

type wildcardPart struct {
	literal string
	star    bool
}

type wildcardPattern struct {
	parts []wildcardPart
	fold  bool
}

// compileWildcard validates and compiles a wildcard pattern once at startup.
func compileWildcard(pattern string, fold bool) (*wildcardPattern, error) {
	var parts []wildcardPart
	var cur strings.Builder
	stars := 0
	prevStar := false
	escaped := false
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch {
		case escaped:
			if c != '*' && c != '\\' {
				return nil, fmt.Errorf("wildcard escape must be \\* or \\\\; got \\%c", c)
			}
			cur.WriteByte(c)
			escaped = false
			prevStar = false
		case c == '\\':
			escaped = true
			prevStar = false
		case c == '*':
			if prevStar {
				return nil, fmt.Errorf("two unescaped asterisks in a row are not allowed in wildcard pattern %q", pattern)
			}
			stars++
			if stars > maxWildcardStars {
				return nil, fmt.Errorf("wildcard pattern %q contains more than %d asterisks", pattern, maxWildcardStars)
			}
			if cur.Len() > 0 {
				parts = append(parts, wildcardPart{literal: cur.String()})
				cur.Reset()
			}
			parts = append(parts, wildcardPart{star: true})
			prevStar = true
		default:
			cur.WriteByte(c)
			prevStar = false
		}
	}
	if escaped {
		return nil, fmt.Errorf("incomplete escape sequence at end of wildcard pattern %q", pattern)
	}
	if cur.Len() > 0 {
		parts = append(parts, wildcardPart{literal: cur.String()})
	}
	if fold {
		for i := range parts {
			if !parts[i].star {
				parts[i].literal = asciiLower(parts[i].literal)
			}
		}
	}
	return &wildcardPattern{parts: parts, fold: fold}, nil
}

func (w *wildcardPattern) litMatch(lit, v string) bool {
	if len(lit) > len(v) {
		return false
	}
	if w.fold {
		return asciiEqualFold(lit, v[:len(lit)])
	}
	return lit == v[:len(lit)]
}

// match reports whether the entire value matches the compiled pattern.
func (w *wildcardPattern) match(value string) bool {
	if w.fold {
		value = asciiLower(value)
	}
	parts := w.parts
	if len(parts) == 0 {
		return value == ""
	}
	pi, vi := 0, 0
	starPi, starVi := -1, 0
	for vi < len(value) {
		if pi < len(parts) {
			p := parts[pi]
			if p.star {
				starPi, starVi = pi, vi
				pi++
				continue
			}
			if w.litMatch(p.literal, value[vi:]) {
				vi += len(p.literal)
				pi++
				continue
			}
		}
		// Mismatch: backtrack so the most recent star consumes more input.
		if starPi < 0 {
			return false
		}
		starVi++
		vi = starVi
		pi = starPi + 1
		// Fast-forward to the next position where the literal after the star
		// can match, keeping the scan linear in practice.
		if pi < len(parts) && !parts[pi].star {
			lit := parts[pi].literal
			for vi < len(value) && !w.litMatch(lit, value[vi:]) {
				vi++
			}
		}
	}
	// Only trailing stars may remain unconsumed.
	for pi < len(parts) && parts[pi].star {
		pi++
	}
	return pi >= len(parts)
}

// Compiled membership sets ----------------------------------------------------

// compiledSet is a precompiled right-hand side of the `in` operator or a
// named list. Elements are validated and compiled once at configuration
// load. Exact strings, integers and IPs are hashed for O(1) membership;
// CIDRs and IP ranges stay linear (bounded by the documented list size and
// typically a small fraction of the entries).
type compiledSet struct {
	kind      valueType
	strings   map[string]struct{}
	numbers   map[int64]struct{}
	numRanges [][2]int64
	ipv4      map[[4]byte]struct{}
	ipv6      map[[16]byte]struct{}
	cidrs     []*net.IPNet
	ipRanges  [][2]net.IP // normalized to 4- or 16-byte form at compile time
}

func compileStringSet(values []string) (*compiledSet, error) {
	s := &compiledSet{kind: typeString, strings: make(map[string]struct{}, len(values))}
	for _, v := range values {
		s.strings[v] = struct{}{}
	}
	return s, nil
}

func compileNumberSet(values []string) (*compiledSet, error) {
	s := &compiledSet{kind: typeNumber, numbers: make(map[int64]struct{})}
	for _, v := range values {
		if strings.Contains(v, "..") {
			start, end, err := parseIntegerRange(v)
			if err != nil {
				return nil, err
			}
			s.numRanges = append(s.numRanges, [2]int64{start, end})
			continue
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid integer %q", v)
		}
		s.numbers[n] = struct{}{}
	}
	return s, nil
}

func compileIPSet(values []string) (*compiledSet, error) {
	s := &compiledSet{kind: typeIP, ipv4: map[[4]byte]struct{}{}, ipv6: map[[16]byte]struct{}{}}
	for _, v := range values {
		switch {
		case strings.Contains(v, ".."):
			start, end, err := parseIPRange(v)
			if err != nil {
				return nil, err
			}
			s.ipRanges = append(s.ipRanges, [2]net.IP{normalizeForCompare(start), normalizeForCompare(end)})
		case strings.Contains(v, "/"):
			_, subnet, err := net.ParseCIDR(v)
			if err != nil {
				return nil, fmt.Errorf("invalid IP CIDR literal: %s", v)
			}
			s.cidrs = append(s.cidrs, subnet)
		default:
			ip := net.ParseIP(v)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP literal: %s", v)
			}
			if !addIPKey(s, ip) {
				return nil, fmt.Errorf("invalid IP literal: %s", v)
			}
		}
	}
	return s, nil
}

// addIPKey indexes one exact IP under its normalized (4- or 16-byte) form.
func addIPKey(s *compiledSet, ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		var k [4]byte
		copy(k[:], v4)
		s.ipv4[k] = struct{}{}
		return true
	}
	if len(ip) == net.IPv6len {
		var k [16]byte
		copy(k[:], ip)
		s.ipv6[k] = struct{}{}
		return true
	}
	return false
}

func (s *compiledSet) containsString(v string) bool {
	_, ok := s.strings[v]
	return ok
}

func (s *compiledSet) containsNumber(v int64) bool {
	if _, ok := s.numbers[v]; ok {
		return true
	}
	for _, r := range s.numRanges {
		if v >= r[0] && v <= r[1] {
			return true
		}
	}
	return false
}

func normalizeForCompare(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

func (s *compiledSet) containsIP(v net.IP) bool {
	v = normalizeForCompare(v)
	// O(1) exact-IP check before the linear CIDR/range scans.
	if len(v) == 4 {
		var k [4]byte
		copy(k[:], v)
		if _, ok := s.ipv4[k]; ok {
			return true
		}
	} else if len(v) == net.IPv6len {
		var k [16]byte
		copy(k[:], v)
		if _, ok := s.ipv6[k]; ok {
			return true
		}
	}
	for _, cidr := range s.cidrs {
		if cidr.Contains(v) {
			return true
		}
	}
	for _, r := range s.ipRanges {
		start, end := r[0], r[1]
		if (len(v) == 4) != (len(start) == 4) {
			continue // mixed address families never match
		}
		if bytes.Compare(v, start) >= 0 && bytes.Compare(v, end) <= 0 {
			return true
		}
	}
	return false
}

// Named lists ------------------------------------------------------------------

// compiledList is a named list loaded from configuration and referenced in
// expressions as $name.
type compiledList struct {
	name string
	kind valueType
	set  *compiledSet
}

// listsByName resolves $name references at rule compile time.
type listsByName map[string]*compiledList
