package mcpoauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/browser"
	"github.com/Leen15/panda-oauth-gateway/internal/config"
	"github.com/Leen15/panda-oauth-gateway/internal/policy"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
)

const (
	scope     = "mcp:tools"
	prefix    = "panda:mcp:"
	codeTTL   = 2 * time.Minute
	accessTTL = 15 * time.Minute
	flowTTL   = 10 * time.Minute
)

// RateLimiter atomically limits requests across all gateway replicas.
// An unavailable limiter must fail closed rather than allowing unmetered OAuth.
type RateLimiter interface {
	Allow(ctx context.Context, key string, limit int, ttl time.Duration) (bool, error)
}

type Store interface {
	browser.StateStore
	CreateRegistration(context.Context, string, []byte, time.Duration, int) (bool, error)
	RenewRegistration(context.Context, string, time.Duration) error
}

type Config struct {
	Issuer               string
	Routes               []routing.Route
	Store                Store
	Families             tokenstate.Families
	Provider             browser.IdentityProvider
	AllowedClientDomains []string
	DCRDisabled          bool
	DCRMaxRegistrations  int
	RefreshReplayGrace   time.Duration
	RefreshIdleTTL       time.Duration
	SharedSecret         string
}
type Server struct {
	issuer               *url.URL
	routes               []routing.Route
	store                Store
	families             tokenstate.Families
	provider             browser.IdentityProvider
	secure               bool
	cimd                 *cimdFetcher
	allowedClientDomains []string
	dcrDisabled          bool
	dcrMaxRegistrations  int
	refreshReplayGrace   time.Duration
	refreshIdleTTL       time.Duration
	refreshMACKey        []byte
	limiter              RateLimiter
}

type grant struct {
	ClientID    string `json:"client_id"`
	RedirectURI string `json:"redirect_uri"`
	Resource    string `json:"resource"`
	Email       string `json:"email"`
	Subject     string `json:"subject"`
	Name        string `json:"name,omitempty"`
	Challenge   string `json:"challenge"`
	FamilyID    string `json:"family_id,omitempty"`
}
type client struct {
	ID           string   `json:"client_id"`
	Name         string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
}

func New(cfg Config) (*Server, error) {
	if cfg.Provider == nil || cfg.Store == nil || cfg.Families == nil {
		return nil, errors.New("OAuth requires a verified identity provider and shared state store")
	}
	limiter, ok := cfg.Store.(RateLimiter)
	if !ok {
		return nil, errors.New("OAuth requires an atomic shared rate limiter")
	}
	if err := routing.Validate(cfg.Routes); err != nil {
		return nil, err
	}
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" || issuer.Path != "" || (issuer.Scheme != "https" && issuer.Scheme != "http") {
		return nil, errors.New("OAuth issuer must be a bare HTTP(S) origin")
	}
	if issuer.Scheme == "http" {
		h := issuer.Hostname()
		if h != "localhost" && h != "127.0.0.1" && h != "::1" && !strings.HasSuffix(h, ".localhost") {
			return nil, errors.New("HTTP OAuth is only available for loopback development")
		}
		for _, route := range cfg.Routes {
			if route.Mode == "mcp" && route.Host != "localhost" && route.Host != "127.0.0.1" && !strings.HasSuffix(route.Host, ".localhost") {
				return nil, errors.New("HTTP OAuth resources must use localhost hostnames")
			}
		}
	}
	for _, pattern := range cfg.AllowedClientDomains {
		// An exact DNS name and an explicit *.subdomain wildcard have
		// different authorization scopes. Never implicitly expand either.
		domain := pattern
		if strings.HasPrefix(pattern, "*.") {
			domain = strings.TrimPrefix(pattern, "*.")
		}
		if domain == "" || len(domain) > 253 || strings.ToLower(domain) != domain ||
			!strings.Contains(domain, ".") || strings.ContainsAny(domain, "*:/@?# \t\r\n") ||
			net.ParseIP(domain) != nil {
			return nil, errors.New("invalid allowed MCP client domain")
		}
		for _, label := range strings.Split(domain, ".") {
			if !cimdHostLabel.MatchString(label) {
				return nil, errors.New("invalid allowed MCP client DNS label")
			}
		}
	}
	if cfg.DCRMaxRegistrations == 0 {
		cfg.DCRMaxRegistrations = config.DefaultDCRMaxRegistrations
	}
	if cfg.DCRMaxRegistrations < 0 {
		return nil, errors.New("OAuth requires a positive dynamic registration limit")
	}
	refreshMACKey, err := deriveRefreshMACKey(cfg.SharedSecret)
	if err != nil {
		return nil, err
	}
	if cfg.RefreshIdleTTL == 0 {
		cfg.RefreshIdleTTL = config.DefaultMCPRefreshIdleTTL
	}
	if cfg.RefreshIdleTTL < time.Millisecond {
		return nil, errors.New("MCP refresh idle TTL must be at least 1ms")
	}
	return &Server{
		issuer: issuer, routes: cfg.Routes, store: cfg.Store, families: cfg.Families,
		provider: cfg.Provider, secure: issuer.Scheme == "https", cimd: newCIMDFetcher(),
		allowedClientDomains: append([]string(nil), cfg.AllowedClientDomains...),
		dcrDisabled:          cfg.DCRDisabled, dcrMaxRegistrations: cfg.DCRMaxRegistrations,
		refreshReplayGrace: cfg.RefreshReplayGrace, limiter: limiter,
		refreshIdleTTL: cfg.RefreshIdleTTL.Truncate(time.Millisecond),
		refreshMACKey:  refreshMACKey,
	}, nil
}
func (s *Server) OnIssuer(r *http.Request) bool { return r.Host == s.issuer.Host }
func (s *Server) issuerURL(path string) string  { return s.issuer.String() + path }
func (s *Server) resource(route routing.Route) string {
	host := route.Host
	if port := s.issuer.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	}
	return s.issuer.Scheme + "://" + host + route.PathPrefix
}
func (s *Server) findResource(value string) (routing.Route, bool) {
	var alias routing.Route
	aliases := 0
	for _, route := range s.routes {
		if route.Mode != "mcp" {
			continue
		}
		resource := s.resource(route)
		if resource == value {
			return route, true
		}
		if route.PathPrefix != "/" && strings.TrimSuffix(resource, "/") == strings.TrimSuffix(value, "/") {
			alias = route
			aliases++
		}
	}
	return alias, aliases == 1
}
func (s *Server) Metadata(w http.ResponseWriter, r *http.Request) {
	if !s.OnIssuer(r) {
		http.NotFound(w, r)
		return
	}
	metadata := map[string]any{
		"issuer": s.issuer.String(), "authorization_endpoint": s.issuerURL("/oauth/authorize"), "token_endpoint": s.issuerURL("/oauth/token"),
		"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported": []string{"none"}, "code_challenge_methods_supported": []string{"S256"},
		"scopes_supported": []string{scope}, "client_id_metadata_document_supported": true,
		"authorization_response_iss_parameter_supported": true,
	}
	if !s.dcrDisabled {
		metadata["registration_endpoint"] = s.issuerURL("/oauth/register")
	}
	writeJSON(w, http.StatusOK, metadata)
}

const resourceMetadataPath = "/.well-known/oauth-protected-resource"

func (s *Server) HasResourceMetadata(r *http.Request) bool {
	_, ok := s.metadataRoute(r)
	return ok
}

func (s *Server) metadataRoute(r *http.Request) (routing.Route, bool) {
	hostname := r.Host
	if host, _, err := net.SplitHostPort(hostname); err == nil {
		hostname = host
	}
	rest := strings.TrimPrefix(r.URL.Path, resourceMetadataPath)
	if rest == r.URL.Path || rest != "" && !strings.HasPrefix(rest, "/") {
		return routing.Route{}, false
	}
	var candidate routing.Route
	matches := 0
	for _, route := range s.routes {
		if route.Mode != "mcp" || route.Host != hostname {
			continue
		}
		if rest == route.PathPrefix {
			return route, true
		}
		if rest == "" || strings.TrimSuffix(rest, "/") == strings.TrimSuffix(route.PathPrefix, "/") {
			candidate = route
			matches++
		}
	}
	return candidate, matches == 1
}

func (s *Server) ResourceMetadata(w http.ResponseWriter, r *http.Request) {
	found, ok := s.metadataRoute(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"resource": s.resource(found), "authorization_servers": []string{s.issuer.String()},
		"bearer_methods_supported": []string{"header"}, "scopes_supported": []string{scope},
	})
}
func (s *Server) Challenge(w http.ResponseWriter, route routing.Route) {
	metadata := s.issuer.Scheme + "://" + route.Host
	if port := s.issuer.Port(); port != "" {
		metadata = s.issuer.Scheme + "://" + net.JoinHostPort(route.Host, port)
	}
	metadata += resourceMetadataPath + route.PathPrefix
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata=%q, scope=%q`, metadata, scope))
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
}
func (s *Server) Authenticate(r *http.Request, route routing.Route) (policy.Principal, error) {
	if route.Mode != "mcp" {
		return policy.Principal{}, errors.New("wrong resource mode")
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return policy.Principal{}, errors.New("missing bearer")
	}
	token := strings.TrimPrefix(header, "Bearer ")
	if !secret(token) {
		return policy.Principal{}, errors.New("invalid bearer")
	}
	payload, err := s.families.ReadAccess(r.Context(), fingerprint(token))
	if err != nil || len(payload) == 0 {
		return policy.Principal{}, errors.New("invalid bearer")
	}
	var value grant
	if json.Unmarshal(payload, &value) != nil || value.Email == "" || value.ClientID == "" ||
		value.FamilyID == "" || value.Subject == "" || value.Resource != s.resource(route) {
		return policy.Principal{}, errors.New("wrong audience or legacy token")
	}
	if (knownCIMDClient(value.ClientID) && !s.allowedCIMDDomain(value.ClientID)) ||
		(s.dcrDisabled && strings.HasPrefix(value.ClientID, "panda_")) {
		return policy.Principal{}, errors.New("OAuth client is no longer permitted")
	}
	active, err := s.families.FamilyActive(r.Context(), value.FamilyID)
	if err != nil || !active {
		return policy.Principal{}, errors.New("OAuth family is unavailable or revoked")
	}
	return policy.Principal{Subject: value.Subject, Email: value.Email, Kind: "mcp", ClientID: value.ClientID, Name: value.Name}, nil
}
func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
func oauthError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("WWW-Authenticate", `Bearer error="`+code+`"`)
	writeJSON(w, status, map[string]string{"error": code})
}
func random() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}
func secret(value string) bool {
	if len(value) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32
}
func equal(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
func fingerprint(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}
func (s *Server) setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	if s.secure {
		name = "__Host-panda-mcp-" + name
	} else {
		name = "panda-dev-mcp-" + name
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: s.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(ttl.Seconds())})
}
func (s *Server) getCookie(r *http.Request, name string) string {
	if s.secure {
		name = "__Host-panda-mcp-" + name
	} else {
		name = "panda-dev-mcp-" + name
	}
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}
func (s *Server) clearCookie(w http.ResponseWriter, name string) {
	s.setCookie(w, name, "", -time.Second)
}
func (s *Server) put(ctx context.Context, key string, record any, ttl time.Duration) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return s.store.Put(ctx, prefix+key, data, ttl)
}
func (s *Server) read(ctx context.Context, key string, out any, consume bool) bool {
	var value []byte
	var err error
	if consume {
		value, err = s.store.Take(ctx, prefix+key)
	} else {
		value, err = s.store.Read(ctx, prefix+key)
	}
	return err == nil && len(value) > 0 && json.Unmarshal(value, out) == nil
}
