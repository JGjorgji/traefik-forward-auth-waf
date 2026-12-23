package main

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Configuration is loaded once at startup, validated strictly and compiled
// completely before the server opens a socket.

type Rule struct {
	Name     string `yaml:"name"`
	Priority int    `yaml:"priority"`
	Rule     string `yaml:"rule"`
	Action   string `yaml:"action"`
}

type ServerConfig struct {
	Port         int    `yaml:"port"`
	Host         string `yaml:"host"`
	DbPath       string `yaml:"dbPath"`
	AsnDbPath    string `yaml:"asnDbPath"`
	RequireGeoIP bool   `yaml:"requireGeoIP"`
	LogLevel     string `yaml:"logLevel"`
	// NormalizationMode selects URL normalization for rule evaluation:
	// raw (disabled), rfc3986 (default) or cloudflare.
	NormalizationMode string `yaml:"normalizationMode"`
	// DefaultAction applies when no rule matches: allow (default,
	// historically compatible) or block.
	DefaultAction string `yaml:"defaultAction"`
	// CallerToken optionally authenticates the ForwardAuth caller by
	// requiring an exact match against CallerTokenHeader (constant-time).
	CallerToken       string `yaml:"callerToken"`
	CallerTokenHeader string `yaml:"callerTokenHeader"`
	// TrustedProxies lists CIDRs whose X-Forwarded-For entries are skipped
	// when resolving ip.src (rightmost-untrusted algorithm).
	TrustedProxies []string `yaml:"trustedProxies"`
}

type ListConfig struct {
	Type   string   `yaml:"type"`
	Values []string `yaml:"values"`
}

type Config struct {
	Rules  []Rule                `yaml:"rules"`
	Lists  map[string]ListConfig `yaml:"lists"`
	Server ServerConfig          `yaml:"server"`
}

var listNamePattern = regexp.MustCompile(`^[a-z0-9_]+$`)

// validActions are the only accepted rule actions.
var validActions = map[string]bool{"block": true, "skip": true}

var validDefaultActions = map[string]bool{"allow": true, "block": true}

// loadConfig parses, validates and compiles the configuration. Rule
// expressions are compiled against the configured named lists. Preserve the
// compiler diagnostic and its byte offset when adding the rule name.
func loadConfig(data []byte) (*Config, []ExpressionEvaluator, error) {
	var cfg Config
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, nil, fmt.Errorf("configuration: %w", err)
	}
	var extra interface{}
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, nil, fmt.Errorf("expected exactly one YAML document")
	}
	if err := cfg.validate(); err != nil {
		return nil, nil, err
	}
	lists, err := compileLists(cfg.Lists)
	if err != nil {
		return nil, nil, err
	}
	// Stable sorting preserves YAML order when priorities are equal.
	sort.SliceStable(cfg.Rules, func(i, j int) bool { return cfg.Rules[i].Priority < cfg.Rules[j].Priority })
	seen := map[string]bool{}
	parsed := make([]ExpressionEvaluator, 0, len(cfg.Rules))
	for _, rule := range cfg.Rules {
		if rule.Name != "" {
			if seen[rule.Name] {
				return nil, nil, fmt.Errorf("rule %q: duplicate rule name", rule.Name)
			}
			seen[rule.Name] = true
		}
		if rule.Rule == "" {
			return nil, nil, fmt.Errorf("rule %q: rule expression must not be empty", rule.Name)
		}
		evaluator, err := NewExpressionEvaluatorWithLists(rule.Rule, lists)
		if err != nil {
			return nil, nil, fmt.Errorf("rule %q: %w", rule.Name, err)
		}
		parsed = append(parsed, *evaluator)
	}
	return &cfg, parsed, nil
}

func (c *Config) validate() error {
	s := &c.Server
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("server.port must be between 1 and 65535")
	}
	if s.DbPath == "" {
		return fmt.Errorf("server.dbPath is required")
	}
	if _, err := ParseNormMode(s.NormalizationMode); err != nil {
		return fmt.Errorf("server.normalizationMode: %w", err)
	}
	if s.DefaultAction != "" && !validDefaultActions[s.DefaultAction] {
		return fmt.Errorf("server.defaultAction must be allow or block")
	}
	switch strings.ToLower(s.LogLevel) {
	case "", "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("server.logLevel must be debug, info, warn or error")
	}
	if s.CallerToken != "" {
		if len(s.CallerToken) < 16 {
			return fmt.Errorf("server.callerToken must be at least 16 characters; a short shared secret is not an authentication boundary")
		}
		if s.CallerTokenHeader == "" {
			return fmt.Errorf("server.callerTokenHeader is required when server.callerToken is set")
		}
	}
	for _, p := range s.TrustedProxies {
		if _, _, err := net.ParseCIDR(p); err != nil {
			return fmt.Errorf("server.trustedProxies: invalid CIDR %q: %w", p, err)
		}
	}
	for name := range c.Lists {
		if !listNamePattern.MatchString(name) {
			return fmt.Errorf("list %q: names use lowercase letters, digits and underscores", name)
		}
	}
	if len(c.Lists) > maxNamedLists {
		return fmt.Errorf("configuration defines more than %d lists", maxNamedLists)
	}
	for _, rule := range c.Rules {
		if !validActions[rule.Action] {
			return fmt.Errorf("rule %q: action must be block or skip", rule.Name)
		}
		if rule.Priority < 0 {
			return fmt.Errorf("rule %q: priority must not be negative", rule.Name)
		}
	}
	return nil
}

// compileLists validates and precompiles every named list once.
func compileLists(lists map[string]ListConfig) (listsByName, error) {
	out := listsByName{}
	for name, lc := range lists {
		if !listNamePattern.MatchString(name) {
			return nil, fmt.Errorf("list %q: names use lowercase letters, digits and underscores", name)
		}
		var kind valueType
		switch strings.ToLower(lc.Type) {
		case "string":
			kind = typeString
		case "ip":
			kind = typeIP
		case "integer":
			kind = typeNumber
		default:
			return nil, fmt.Errorf("list %q: type must be string, ip or integer", name)
		}
		if len(lc.Values) > maxListEntries {
			return nil, fmt.Errorf("list %q: exceeds %d entries", name, maxListEntries)
		}
		if len(lc.Values) == 0 {
			return nil, fmt.Errorf("list %q: must contain at least one value", name)
		}
		var set *compiledSet
		var err error
		switch kind {
		case typeString:
			set, err = compileStringSet(lc.Values)
		case typeNumber:
			set, err = compileNumberSet(lc.Values)
		case typeIP:
			set, err = compileIPSet(lc.Values)
		}
		if err != nil {
			return nil, fmt.Errorf("list %q: %w", name, err)
		}
		out[name] = &compiledList{name: name, kind: kind, set: set}
	}
	return out, nil
}

// normMode resolves the configured normalization mode.
func (s *ServerConfig) normMode() NormMode {
	mode, err := ParseNormMode(s.NormalizationMode)
	if err != nil {
		return NormRFC3986
	}
	return mode
}

// defaultActionBlocked reports whether unmatched requests are blocked.
func (s *ServerConfig) defaultActionBlocked() bool {
	return s.DefaultAction == "block"
}

// trustedProxyNetworks parses server.trustedProxies.
func (s *ServerConfig) trustedProxyNetworks() ([]*net.IPNet, error) {
	if len(s.TrustedProxies) == 0 {
		return nil, nil
	}
	nets := make([]*net.IPNet, 0, len(s.TrustedProxies))
	for _, p := range s.TrustedProxies {
		_, subnet, err := net.ParseCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", p, err)
		}
		nets = append(nets, subnet)
	}
	return nets, nil
}

// checkCaller authenticates the ForwardAuth caller when a token is
// configured. Missing, repeated or mismatched credentials are rejected.
func (s *ServerConfig) checkCaller(header http.Header) error {
	if s.CallerToken == "" {
		return nil
	}
	name := s.CallerTokenHeader
	if name == "" {
		name = "X-Waf-Caller-Token"
	}
	values := header.Values(name)
	if len(values) != 1 {
		return fmt.Errorf("expected exactly one %s credential", name)
	}
	got := []byte(values[0])
	want := []byte(s.CallerToken)
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return fmt.Errorf("caller token mismatch")
	}
	return nil
}
