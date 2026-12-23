package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// RequestOptions configures how forwarded metadata is interpreted.
type RequestOptions struct {
	Norm            NormMode
	TrustedProxies  []*net.IPNet
	MaxHeaderValues int // bound on individual forwarded header values
}

// DefaultRequestOptions matches the historical behavior: RFC 3986
// normalization and client IP taken as the first X-Forwarded-For entry.
func DefaultRequestOptions() RequestOptions {
	return RequestOptions{Norm: NormRFC3986, MaxHeaderValues: maxURILength}
}

// requestContext consumes metadata supplied by the trusted Traefik instance
// with default options. It is retained for tests and simple deployments.
func requestContext(r *http.Request) (*Context, net.IP, error) {
	return requestContextWithOptions(r, DefaultRequestOptions())
}

// requestContextWithOptions validates forwarded metadata, resolves the
// client IP and builds the rule evaluation context.
//
// The auth endpoint must remain private: header validation cannot establish
// provenance. Syntactically valid forwarded headers are not proof of origin;
// see the trust-boundary documentation in README.md.
func requestContextWithOptions(r *http.Request, opts RequestOptions) (*Context, net.IP, error) {
	const (
		hdrXFF    = "X-Forwarded-For"
		hdrMethod = "X-Forwarded-Method"
		hdrProto  = "X-Forwarded-Proto"
		hdrHost   = "X-Forwarded-Host"
		hdrURI    = "X-Forwarded-Uri"
	)
	metadata := map[string]string{}
	for _, name := range []string{hdrXFF, hdrMethod, hdrProto, hdrHost, hdrURI} {
		values := r.Header.Values(name)
		if len(values) != 1 || values[0] == "" {
			return nil, nil, fmt.Errorf("one nonempty %s header is required", name)
		}
		if opts.MaxHeaderValues > 0 && len(values[0]) > opts.MaxHeaderValues {
			return nil, nil, fmt.Errorf("%s exceeds %d bytes", name, opts.MaxHeaderValues)
		}
		metadata[name] = values[0]
	}
	clientIP, err := resolveClientIP(metadata[hdrXFF], opts.TrustedProxies)
	if err != nil {
		return nil, nil, err
	}
	method := metadata[hdrMethod]
	for _, c := range []byte(method) {
		if !asciiLetter(c) && !digit(c) && !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return nil, nil, fmt.Errorf("invalid forwarded method")
		}
	}
	scheme := metadata[hdrProto]
	if scheme != "http" && scheme != "https" {
		return nil, nil, fmt.Errorf("forwarded protocol must be http or https")
	}
	host := metadata[hdrHost]
	authority, err := url.Parse(scheme + "://" + host)
	if err != nil || authority.Host != host || authority.User != nil || strings.ContainsAny(host, "/?# \t\r\n\\") {
		return nil, nil, fmt.Errorf("invalid forwarded host")
	}
	// Only http.host uses the case-preserving hostname. Keep the original
	// authority for http.request.full_uri and the forwarded header.
	hostname := strings.TrimSuffix(authority.Hostname(), ".")
	if hostname == "" || strings.HasSuffix(hostname, ".") {
		return nil, nil, fmt.Errorf("invalid forwarded host")
	}
	if port := authority.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return nil, nil, fmt.Errorf("invalid forwarded port")
		}
	}
	rawURI := metadata[hdrURI]
	uri, path, query, rawPath, err := normalizeRequestURI(rawURI, opts.Norm)
	if err != nil {
		return nil, nil, err
	}

	// Ambiguous authentication credentials are rejected rather than guessed.
	authValues := r.Header.Values("X-Custom-Auth")
	if len(authValues) > 1 {
		return nil, nil, fmt.Errorf("ambiguous X-Custom-Auth credential")
	}

	ctx := NewContext()
	// Cloudflare's http.request.method is uppercase; normalize the
	// evaluation field (the origin request is never modified).
	ctx.Variables[HttpRequestMethod] = asciiUpper(method)
	ctx.Variables[Proto] = scheme
	ctx.Variables[HttpRequestScheme] = scheme
	ctx.Variables[Ssl] = map[bool]string{true: "true", false: "false"}[scheme == "https"]
	ctx.Variables[HttpHost] = hostname
	ctx.Variables[HttpRequestUri] = uri
	ctx.Variables[HttpRequestUriPath] = path
	ctx.Variables[HttpRequestUriQuery] = query
	ctx.Variables[HttpRequestUriPathExtension] = pathExtension(path)
	ctx.Variables[HttpRequestFullUri] = scheme + "://" + host + uri
	ctx.Variables[RawHttpRequestUri] = rawURI
	ctx.Variables[RawHttpRequestUriPath] = rawPath
	ctx.Variables[RawHttpRequestUriQuery] = query
	ctx.Variables[IpSrc] = clientIP.String()
	if len(authValues) == 1 {
		ctx.Variables[AuthHeader] = authValues[0]
	}
	if ua := r.Header.Values("User-Agent"); len(ua) > 0 {
		// Repeated User-Agent headers remain available in the header array;
		// the scalar field reports the first value.
		ctx.Variables[UserAgent] = ua[0]
	}
	if referer := r.Header.Values("Referer"); len(referer) == 1 {
		ctx.Variables[HttpRequestReferer] = referer[0]
	}

	// Query arguments: no decoding, original case, every occurrence kept in
	// wire order (Cloudflare http.request.uri.args.names/.values).
	args, argNames, argValues := parseQueryArgs(query)
	ctx.Args = args
	ctx.ArgNames = argNames
	ctx.ArgValues = argValues

	// Cookies: multiple Cookie headers are joined per RFC 6265 §5.4. Names
	// are URL-decoded and equivalent decoded names merge; every value is
	// kept in request order (Cloudflare Map<Array<String>>). The scalar
	// http.cookie field reports the joined raw header string.
	cookieHeaders := r.Header.Values("Cookie")
	if len(cookieHeaders) > 0 {
		cookies, order := parseCookies(cookieHeaders)
		ctx.Cookies = cookies
		ctx.CookieOrder = order
		ctx.Variables[HttpCookie] = strings.Join(cookieHeaders, "; ")
	}

	// Build the header name/value arrays from one ordered sequence so names
	// and values stay aligned: one name per value, per-name order preserved,
	// comma-containing values never split. net/http does not expose the
	// original header-name order or wire casing; names keep Go's canonical
	// casing in deterministic sorted order. See README for the documented
	// limitation.
	type headerGroup struct {
		name   string
		values []string
	}
	groups := make([]headerGroup, 0, len(r.Header))
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		ctx.Headers[lower] = append([]string(nil), values...)
		groups = append(groups, headerGroup{name: name, values: values})
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].name < groups[j].name })
	for _, g := range groups {
		for range g.values {
			ctx.HeaderNames = append(ctx.HeaderNames, g.name)
		}
		ctx.HeaderValues = append(ctx.HeaderValues, g.values...)
	}
	return ctx, clientIP, nil
}

// resolveClientIP implements explicit client-IP resolution.
//
// Without trustedProxies the first X-Forwarded-For entry is used, which is
// only correct when the sole proxy at the edge replaces (not appends to) the
// header. With trustedProxies configured, the chain is walked from the right
// and the first address that is not a trusted proxy is reported as the
// client; if the whole chain is trusted, the leftmost entry is used.
func resolveClientIP(xff string, trusted []*net.IPNet) (net.IP, error) {
	parts := strings.Split(xff, ",")
	ips := make([]net.IP, 0, len(parts))
	for _, part := range parts {
		ip := net.ParseIP(strings.TrimSpace(part))
		if ip == nil {
			return nil, fmt.Errorf("invalid IP in X-Forwarded-For")
		}
		ips = append(ips, ip)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("empty X-Forwarded-For")
	}
	if len(trusted) == 0 {
		return ips[0], nil
	}
	for i := len(ips) - 1; i >= 0; i-- {
		if !ipInTrusted(ips[i], trusted) {
			return ips[i], nil
		}
	}
	return ips[0], nil
}

func ipInTrusted(ip net.IP, trusted []*net.IPNet) bool {
	for _, subnet := range trusted {
		if subnet.Contains(ip) {
			return true
		}
	}
	return false
}

// pathExtension implements http.request.uri.path.extension: the lowercased
// substring after the last dot of the final path segment, or "" when the
// segment has no dot, starts with a dot (hidden file) or ends with a dot.
func pathExtension(path string) string {
	slash := strings.LastIndexByte(path, '/')
	segment := path[slash+1:]
	dot := strings.LastIndexByte(segment, '.')
	if dot <= 0 {
		return ""
	}
	return asciiLower(segment[dot+1:])
}

// parseQueryArgs splits a raw query string into a per-key map plus the
// ordered name and value arrays covering EVERY occurrence in wire order
// (Cloudflare http.request.uri.args.names/.values). Names and values keep
// their raw encoding; duplicates are preserved.
func parseQueryArgs(query string) (map[string][]string, []string, []string) {
	args := map[string][]string{}
	var names, values []string
	if query == "" {
		return args, names, values
	}
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		args[name] = append(args[name], value)
		names = append(names, name)
		values = append(values, value)
	}
	return args, names, values
}

// parseCookies parses Cookie header values into a name-keyed map of ALL
// values per name, plus the first-seen decoded-name order. Names are
// URL-decoded (Cloudflare); names that fail to decode keep their raw form.
// Equivalent decoded names merge their value arrays in request order.
// Values are never decoded or altered.
func parseCookies(values []string) (map[string][]string, []string) {
	cookies := map[string][]string{}
	var order []string
	cookieString := strings.Join(values, "; ")
	for _, part := range strings.Split(cookieString, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, _ := strings.Cut(part, "=")
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if decoded, err := url.PathUnescape(name); err == nil {
			name = decoded
		}
		if _, ok := cookies[name]; !ok {
			order = append(order, name)
		}
		cookies[name] = append(cookies[name], value)
	}
	return cookies, order
}
