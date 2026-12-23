package main

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// errGeoNotConfigured marks a request processed without a GeoIP database.
var errGeoNotConfigured = errors.New("geoip database not configured")

// Server evaluates rules against forwarded request metadata. Compiled rules
// are immutable and safe for concurrent evaluation.
type Server struct {
	geo         *GeoIP
	rules       []Rule
	parsedRules []ExpressionEvaluator
	logger      *zap.Logger
	config      *Config
	opts        RequestOptions
	unknownCode string // GeoIP fallback code ("XX") when GeoIP is optional
	// ruleUsesASN reports whether any compiled rule references an ASN
	// field; when false the ASN database read is skipped per request.
	ruleUsesASN bool
}

// NewServer builds a server from validated configuration.
func NewServer(cfg *Config, parsed []ExpressionEvaluator, geo *GeoIP, logger *zap.Logger) (*Server, error) {
	proxies, err := cfg.Server.trustedProxyNetworks()
	if err != nil {
		return nil, err
	}
	unknown := "XX"
	if cfg.Server.RequireGeoIP {
		// With strict GeoIP the fallback code is never used: lookups that
		// fail or return nothing are denied before rules run.
		unknown = ""
	}
	ruleUsesASN := false
	for i := range parsed {
		if parsed[i].usesASNField() {
			ruleUsesASN = true
			break
		}
	}
	return &Server{
		geo:         geo,
		rules:       cfg.Rules,
		parsedRules: parsed,
		logger:      logger,
		config:      cfg,
		opts: RequestOptions{
			Norm:            cfg.Server.normMode(),
			TrustedProxies:  proxies,
			MaxHeaderValues: maxURILength,
		},
		unknownCode: unknown,
		ruleUsesASN: ruleUsesASN,
	}, nil
}

func (s *Server) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")

	// Optional authentication of the ForwardAuth caller. The WAF endpoint
	// has no other provenance check: it must stay on a private network.
	if err := s.config.Server.checkCaller(r.Header); err != nil {
		s.logger.Warn("Rejected unauthenticated caller", zap.Error(err))
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	ctx, ip, err := requestContextWithOptions(r, s.opts)
	if err != nil {
		s.logger.Warn("Invalid auth metadata", zap.Error(err), zap.String("remote_addr", r.RemoteAddr))
		http.Error(w, "Invalid forwarded request metadata", http.StatusBadRequest)
		return
	}
	requestID := uuid.New().String()
	method := ctx.Variables[HttpRequestMethod]
	proto := ctx.Variables[Proto]
	host := ctx.Variables[HttpHost]
	// Decision logs carry the path only: query strings can hold
	// credentials and must never reach the logs. Rules still evaluate
	// against the complete URI (ctx.Variables above).
	path := ctx.Variables[HttpRequestUriPath]
	clientIP := ctx.Variables[IpSrc]

	// One lookup per database; country and continent share one record.
	// The ASN read is skipped entirely when no compiled rule references an
	// ASN field. A nil database (unit tests) is treated as a failed lookup
	// so the fail-closed paths stay exercisable.
	var geoData GeoData
	if s.geo != nil {
		geoData = s.geo.Lookup(ip, s.ruleUsesASN)
	} else {
		geoData.CountryErr = errGeoNotConfigured
	}
	if geoData.CountryErr != nil {
		s.logger.Error("Failed to get country data", zap.Error(geoData.CountryErr), zap.String("ip", clientIP))
	}
	if geoData.ASNErr != nil && s.geo != nil && s.geo.HasASNDatabase() {
		s.logger.Warn("Failed to get ASN data", zap.Error(geoData.ASNErr), zap.String("ip", clientIP))
	}
	if s.config.Server.RequireGeoIP && (geoData.CountryErr != nil || geoData.Country == "" || geoData.Continent == "") {
		http.Error(w, requestID, http.StatusForbidden)
		s.logger.Info("Failed to get critical GeoIP data, denying request as a fail safe.",
			s.requestFields(requestID, method, proto, host, path, clientIP, "undefined", geoData.CountryErr)...)
		return
	}
	if s.geo != nil {
		s.geo.SetVariables(ctx, geoData, s.unknownCode)
	}

	for i := range s.rules {
		result, err := s.parsedRules[i].Evaluate(ctx)
		if err != nil {
			// Fail closed: an evaluation error must never allow a request.
			s.logger.Error("Rule evaluation error", zap.Error(err),
				zap.String("rule", s.rules[i].Name), zap.String("uuid", requestID))
			http.Error(w, requestID, http.StatusForbidden)
			return
		}
		if result {
			s.applyAction(w, requestID, s.rules[i], method, proto, host, path, clientIP)
			return
		}
		s.logger.Debug("Rule did not match", s.requestFields(requestID, method, proto, host, path, clientIP, s.rules[i].Name, nil)...)
	}

	// No rule matched: apply the configured default action.
	if s.config.Server.defaultActionBlocked() {
		s.logger.Info("No rules matched; default action blocks request",
			s.requestFields(requestID, method, proto, host, path, clientIP, "default-deny", nil)...)
		http.Error(w, requestID, http.StatusForbidden)
		return
	}
	s.logger.Info("No rules matched, allowing request",
		s.requestFields(requestID, method, proto, host, path, clientIP, "none", nil)...)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) applyAction(w http.ResponseWriter, requestID string, rule Rule, method, proto, host, path, clientIP string) {
	fields := s.requestFields(requestID, method, proto, host, path, clientIP, rule.Name, nil)
	fields = append(fields, zap.String("action", rule.Action))
	switch rule.Action {
	case "skip":
		w.WriteHeader(http.StatusOK)
		s.logger.Info("Allowed request", fields...)
	default:
		// Configuration validation rejects anything but block/skip, but the
		// default branch stays fail-closed regardless.
		http.Error(w, requestID, http.StatusForbidden)
		s.logger.Info("Blocked request", fields...)
	}
}

// requestFields builds the structured log fields for one decision. It never
// includes the query string, header values, cookies or credentials: the
// path field carries the request target without its query.
func (s *Server) requestFields(requestID, method, proto, host, path, clientIP, rule string, err error) []zap.Field {
	fields := []zap.Field{
		zap.String("uuid", requestID),
		zap.String("method", method),
		zap.String("proto", proto),
		zap.String("host", host),
		zap.String("path", path),
		zap.String("ip", clientIP),
		zap.String("rule", rule),
	}
	if err != nil {
		fields = append(fields, zap.Error(err))
	}
	return fields
}

// getCountryByIP resolves the ISO country code for one IP. It is retained
// as the compatibility helper used by the security contract tests.
func (s *Server) getCountryByIP(ip net.IP) (string, error) {
	if s.geo == nil {
		return "", errGeoNotConfigured
	}
	data := s.geo.Lookup(ip, false)
	if data.CountryErr != nil {
		return "", data.CountryErr
	}
	return data.Country, nil
}

// newHTTPServer builds the listening server with bounded timeouts.
func (s *Server) newHTTPServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handler)
	return &http.Server{
		Addr:              net.JoinHostPort(s.config.Server.Host, strconv.Itoa(s.config.Server.Port)),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}
