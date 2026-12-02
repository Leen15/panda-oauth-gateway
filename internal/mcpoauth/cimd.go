package mcpoauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	cimdMaxBytes   = 64 << 10
	cimdMaxAge     = 5 * time.Minute
	cimdCacheLimit = 128
)

var cimdHostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

var cimdBlockedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

type cachedCIMD struct {
	client  client
	expires time.Time
}

type cimdFetcher struct {
	lookup func(context.Context, string) ([]net.IPAddr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
	roots  *x509.CertPool

	mu    sync.Mutex
	cache map[string]cachedCIMD
}

func newCIMDFetcher() *cimdFetcher {
	return &cimdFetcher{
		lookup: net.DefaultResolver.LookupIPAddr,
		dial:   (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		cache:  make(map[string]cachedCIMD),
	}
}

// CIMD client identifiers are HTTPS document URLs, not registration IDs.
// Constraining metadata fetches to ordinary public DNS names and port 443
// significantly reduces SSRF exposure.
func parseCIMDURL(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > 2048 || strings.TrimSpace(raw) != raw {
		return nil, errors.New("invalid CIMD client ID length")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" ||
		parsed.User != nil || parsed.Fragment != "" || parsed.RawFragment != "" ||
		parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Host == "" || parsed.Path == "" || parsed.Path == "/" ||
		parsed.RawPath != "" || strings.Contains(parsed.EscapedPath(), "%") {
		return nil, errors.New("invalid CIMD URL")
	}
	if parsed.Port() != "" && parsed.Port() != "443" {
		return nil, errors.New("unsupported CIMD HTTPS port")
	}
	host := parsed.Hostname()
	if host == "" || strings.ToLower(host) != host || len(host) > 253 ||
		net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return nil, errors.New("CIMD requires a public DNS hostname")
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".test", ".example", ".invalid", ".onion"} {
		if strings.HasSuffix(host, suffix) {
			return nil, errors.New("CIMD hostname is not publicly resolvable")
		}
	}
	for _, label := range strings.Split(host, ".") {
		if !cimdHostLabel.MatchString(label) {
			return nil, errors.New("invalid CIMD DNS label")
		}
	}
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == "." || segment == ".." || segment == "" {
			// Initial empty segment represents the leading slash; a trailing
			// slash is permitted, but repeated inner slashes are not.
			if segment == "." || segment == ".." || strings.Contains(parsed.Path, "//") {
				return nil, errors.New("noncanonical CIMD path")
			}
		}
	}
	return parsed, nil
}

func publicCIMDAddress(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" {
		return false
	}
	for _, prefix := range cimdBlockedNetworks {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func (f *cimdFetcher) fetch(ctx context.Context, id string) (client, error) {
	parsed, err := parseCIMDURL(id)
	if err != nil {
		return client{}, err
	}
	f.mu.Lock()
	cached, found := f.cache[id]
	f.mu.Unlock()
	if found && time.Now().Before(cached.expires) {
		return cached.client, nil
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addresses, err := f.lookup(ctx, parsed.Hostname())
	if err != nil || len(addresses) == 0 {
		return client{}, errors.New("CIMD DNS lookup failed")
	}
	// Reject mixed answers before dialing and pin all attempts to the vetted
	// results of this lookup.
	for _, address := range addresses {
		if !publicCIMDAddress(address.IP) || address.Zone != "" {
			return client{}, errors.New("CIMD DNS resolved to a nonpublic address")
		}
	}
	expected := net.JoinHostPort(parsed.Hostname(), "443")
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		ForceAttemptHTTP2: false, TLSHandshakeTimeout: 3 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second,
		TLSClientConfig:       &tls.Config{RootCAs: f.roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != expected {
				return nil, errors.New("unexpected CIMD dial target")
			}
			var dialErr error
			for _, ip := range addresses {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				attemptCtx, cancel := context.WithTimeout(ctx, time.Second)
				conn, err := f.dial(attemptCtx, network, net.JoinHostPort(ip.IP.String(), "443"))
				cancel()
				if err == nil {
					return conn, nil
				}
				dialErr = err
			}
			return nil, fmt.Errorf("no vetted CIMD address reachable: %w", dialErr)
		},
	}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{
		Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return client{}, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := httpClient.Do(request)
	if err != nil {
		return client{}, fmt.Errorf("CIMD retrieval failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		return client{}, errors.New("CIMD server returned an invalid status or encoding")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return client{}, errors.New("CIMD content type must be application/json")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, cimdMaxBytes+1))
	if err != nil || len(body) > cimdMaxBytes {
		return client{}, errors.New("CIMD metadata exceeds size limit")
	}
	item, err := validateCIMDDocument(id, body)
	if err != nil {
		return client{}, err
	}
	if age := cimdCacheAge(response.Header.Get("Cache-Control")); age > 0 {
		f.mu.Lock()
		for key, value := range f.cache {
			if !time.Now().Before(value.expires) || len(f.cache) >= cimdCacheLimit {
				delete(f.cache, key)
			}
		}
		f.cache[id] = cachedCIMD{client: item, expires: time.Now().Add(age)}
		f.mu.Unlock()
	}
	return item, nil
}

func cimdCacheAge(header string) time.Duration {
	for _, directive := range strings.Split(strings.ToLower(header), ",") {
		directive = strings.TrimSpace(directive)
		if directive == "no-store" || directive == "no-cache" || directive == "private" {
			return 0
		}
	}
	for _, directive := range strings.Split(strings.ToLower(header), ",") {
		if strings.HasPrefix(strings.TrimSpace(directive), "max-age=") {
			seconds, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(directive), "max-age=")), `"`), 10, 64)
			if err != nil || seconds <= 0 {
				return 0
			}
			duration := time.Duration(seconds) * time.Second
			if seconds > int64(cimdMaxAge/time.Second) || duration > cimdMaxAge {
				return cimdMaxAge
			}
			return duration
		}
	}
	return 0
}

func validateCIMDDocument(id string, body []byte) (client, error) {
	if !utf8.Valid(body) {
		return client{}, errors.New("invalid CIMD UTF-8")
	}
	decoderKeys := json.NewDecoder(bytes.NewReader(body))
	first, err := decoderKeys.Token()
	if err != nil || first != json.Delim('{') {
		return client{}, errors.New("CIMD metadata must be a JSON object")
	}
	seenKeys := make(map[string]bool)
	for decoderKeys.More() {
		token, err := decoderKeys.Token()
		if err != nil {
			return client{}, errors.New("invalid CIMD key")
		}
		key, ok := token.(string)
		if !ok || seenKeys[key] {
			return client{}, errors.New("duplicate or invalid CIMD key")
		}
		seenKeys[key] = true
		var skip json.RawMessage
		if err := decoderKeys.Decode(&skip); err != nil {
			return client{}, errors.New("invalid CIMD value")
		}
	}
	if _, err := decoderKeys.Token(); err != nil {
		return client{}, errors.New("invalid CIMD closing delimiter")
	}
	var extraValue any
	if err := decoderKeys.Decode(&extraValue); !errors.Is(err, io.EOF) {
		return client{}, errors.New("unexpected trailing CIMD JSON")
	}
	var metadata struct {
		ClientID      string          `json:"client_id"`
		ClientName    string          `json:"client_name"`
		RedirectURIs  []string        `json:"redirect_uris"`
		TokenMethod   string          `json:"token_endpoint_auth_method"`
		TokenMethods  json.RawMessage `json:"token_endpoint_auth_methods_supported"`
		GrantTypes    json.RawMessage `json:"grant_types"`
		ResponseTypes []string        `json:"response_types"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&metadata); err != nil {
		return client{}, errors.New("invalid CIMD JSON")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return client{}, errors.New("multiple CIMD JSON values")
	}
	// Decode each element separately because unmarshalling null into a string
	// would otherwise silently accept it as an empty method.
	var supportsNone bool
	if metadata.TokenMethods != nil {
		var methods []json.RawMessage
		if len(metadata.TokenMethods) == 0 || metadata.TokenMethods[0] != '[' || json.Unmarshal(metadata.TokenMethods, &methods) != nil {
			return client{}, errors.New("CIMD token_endpoint_auth_methods_supported must be an array of strings")
		}
		for _, raw := range methods {
			var method string
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &method) != nil {
				return client{}, errors.New("CIMD token_endpoint_auth_methods_supported must be an array of strings")
			}
			supportsNone = supportsNone || method == "none"
		}
	}
	if metadata.TokenMethod != "" && metadata.TokenMethod != "none" && !supportsNone {
		return client{}, errors.New("CIMD client does not support public token endpoint authentication (none)")
	}
	// Additional advertised grants do not enable token endpoint support.
	if metadata.GrantTypes != nil {
		var grants []json.RawMessage
		if len(metadata.GrantTypes) == 0 || metadata.GrantTypes[0] != '[' || json.Unmarshal(metadata.GrantTypes, &grants) != nil {
			return client{}, errors.New("CIMD grant_types must be an array of strings")
		}
		hasAuthorizationCode := len(grants) == 0
		for _, raw := range grants {
			var grantType string
			if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &grantType) != nil {
				return client{}, errors.New("CIMD grant_types must be an array of strings")
			}
			hasAuthorizationCode = hasAuthorizationCode || grantType == "authorization_code"
		}
		if !hasAuthorizationCode {
			return client{}, errors.New("CIMD grant_types must include authorization_code")
		}
	}
	if metadata.ClientID != id || metadata.ClientName == "" ||
		len(metadata.ClientName) > 120 || strings.TrimSpace(metadata.ClientName) != metadata.ClientName ||
		len(metadata.RedirectURIs) == 0 || len(metadata.RedirectURIs) > 10 ||
		!limited(metadata.ResponseTypes, "code") {
		return client{}, errors.New("invalid or unsupported CIMD client metadata")
	}
	seen := map[string]bool{}
	for _, redirect := range metadata.RedirectURIs {
		if !validRedirect(redirect) || seen[redirect] {
			return client{}, errors.New("invalid or duplicate CIMD redirect URI")
		}
		seen[redirect] = true
	}
	return client{ID: id, Name: metadata.ClientName, RedirectURIs: metadata.RedirectURIs}, nil
}

func (s *Server) resolveClient(w http.ResponseWriter, r *http.Request, id string) (client, bool) {
	if strings.HasPrefix(id, "https://") {
		var item client
		_, err := parseCIMDURL(id)
		logID := id
		if err != nil {
			// Invalid URLs can contain credentials or query strings. Only log
			// client identifiers that passed the public CIMD URL validation.
			logID = ""
		} else if s.cimd == nil {
			err = errors.New("CIMD resolution is unavailable")
		} else if !s.allowedCIMDDomain(id) {
			err = errors.New("CIMD client domain is not allowed")
		} else {
			item, err = s.cimd.fetch(r.Context(), id)
		}
		if err != nil {
			reason := err.Error()
			var retrievalErr *url.Error
			if errors.As(err, &retrievalErr) {
				// Transport errors may quote attacker-controlled response bytes.
				reason = "CIMD retrieval failed"
				if retrievalErr.Timeout() {
					reason += ": timeout"
				}
			}
			slog.WarnContext(r.Context(), "oauth_cimd_client_rejected", "request_id", w.Header().Get("X-Request-ID"),
				"client_id", logID, "reason", reason)
			return client{}, false
		}
		return item, true
	}
	return s.loadClient(r, id)
}

func knownCIMDClient(id string) bool {
	_, err := parseCIMDURL(id)
	return err == nil
}

func (s *Server) allowedCIMDDomain(id string) bool {
	parsed, err := parseCIMDURL(id)
	if err != nil {
		return false
	}
	if len(s.allowedClientDomains) == 0 {
		return true
	}
	host := parsed.Hostname()
	for _, allowed := range s.allowedClientDomains {
		if strings.HasPrefix(allowed, "*.") {
			if strings.HasSuffix(host, strings.TrimPrefix(allowed, "*")) && host != strings.TrimPrefix(allowed, "*.") {
				return true
			}
		} else if host == allowed {
			return true
		}
	}
	return false
}
