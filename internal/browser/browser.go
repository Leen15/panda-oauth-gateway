package browser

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
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/clientip"
	"github.com/Leen15/panda-oauth-gateway/internal/policy"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

const (
	flowTTL   = 10 * time.Minute
	stateTTL  = 5 * time.Minute
	ticketTTL = 45 * time.Second
	keyPrefix = "panda:browser:"
)

var ErrUnauthenticated = errors.New("browser session is missing or invalid")

type Config struct {
	SessionTTL time.Duration
	PublicURL  string
	Routes     []routing.Route
	Provider   IdentityProvider
	Store      Store
	Limiter    interface {
		Allow(context.Context, string, int, time.Duration) (bool, error)
	}
}

type Browser struct {
	sessionTTL time.Duration
	origin     *url.URL
	routes     []routing.Route
	idp        IdentityProvider
	store      Store
	secure     bool
	limitLogin func(context.Context, string, int, time.Duration) (bool, error)
}

type loginState struct {
	Nonce     string `json:"nonce"`
	Verifier  string `json:"verifier"`
	Flow      string `json:"flow"`
	ReturnURL string `json:"return_url"`
}

type loginTicket struct {
	AuthKey   string   `json:"auth_key"`
	Identity  Identity `json:"identity"`
	Flow      string   `json:"flow"`
	ReturnURL string   `json:"return_url"`
}

type session struct {
	LogoutOnly bool     `json:"logout_only,omitempty"`
	Identity   Identity `json:"identity"`
	Host       string   `json:"host"`
}

func New(cfg Config) (*Browser, error) {
	if cfg.Provider == nil || cfg.Store == nil {
		return nil, errors.New("identity provider and shared store are required")
	}
	if err := routing.Validate(cfg.Routes); err != nil {
		return nil, err
	}
	origin, err := url.Parse(cfg.PublicURL)
	if err != nil || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || origin.Path != "" {
		return nil, errors.New("public URL must be a bare HTTP(S) origin")
	}
	if origin.Scheme != "https" && origin.Scheme != "http" {
		return nil, errors.New("public URL must use HTTP(S)")
	}
	secure := origin.Scheme == "https"
	if !secure {
		if !localHostname(origin.Hostname()) {
			return nil, errors.New("insecure OIDC is only allowed on loopback hostnames")
		}
		for _, route := range cfg.Routes {
			if !localHostname(route.Host) {
				return nil, errors.New("insecure OIDC cannot protect non-loopback hosts")
			}
		}
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 8 * time.Hour
	}
	if cfg.SessionTTL < 5*time.Minute || cfg.SessionTTL > 90*24*time.Hour {
		return nil, errors.New("browser session TTL must be between 5m and 2160h")
	}
	b := &Browser{sessionTTL: cfg.SessionTTL, origin: origin, routes: cfg.Routes, idp: cfg.Provider, store: cfg.Store, secure: secure}
	if cfg.Limiter != nil {
		b.limitLogin = cfg.Limiter.Allow
	}
	return b, nil
}

func localHostname(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "127.0.0.1" || host == "::1"
}

func (b *Browser) AuthHost() string { return b.origin.Hostname() }

func (b *Browser) OnAuthOrigin(r *http.Request) bool { return b.isAuthHost(r.Host) }

func (b *Browser) Authenticate(r *http.Request, route routing.Route) (policy.Principal, error) {
	return b.AuthenticateAndRenew(nil, r, route)
}

// AuthenticateAndRenew reissues the host cookie only after atomic store renewal.
func (b *Browser) AuthenticateAndRenew(w http.ResponseWriter, r *http.Request, route routing.Route) (policy.Principal, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if route.Mode != "browser" {
		return policy.Principal{}, ErrUnauthenticated
	}
	cookie, err := r.Cookie(b.cookieName("session"))
	if err != nil || !validSecret(cookie.Value) {
		return policy.Principal{}, ErrUnauthenticated
	}
	payload, err := b.store.Read(r.Context(), sessionKey(cookie.Value))
	if err != nil || len(payload) == 0 {
		return policy.Principal{}, ErrUnauthenticated
	}
	var saved session
	if json.Unmarshal(payload, &saved) != nil || saved.Identity.Subject == "" || saved.Identity.Email == "" ||
		saved.LogoutOnly || saved.Host != route.Host || saved.Host != hostname(r.Host) {
		return policy.Principal{}, ErrUnauthenticated
	}
	if w != nil {
		if err := b.renew(w, r, "session", cookie.Value, saved, b.sessionTTL); err != nil {
			return policy.Principal{}, err
		}
	}
	return policy.Principal{Subject: saved.Identity.Subject, Email: saved.Identity.Email, Name: saved.Identity.Name, Kind: "browser"}, nil
}

// Begin runs on the protected application's own host. It creates a host-only
// binding cookie before handing the browser to the central Google callback.
func (b *Browser) Begin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !routing.SafePath(r.URL.Path) || invalidEscapes(r.URL.EscapedPath()) {
		http.Error(w, "invalid login request", http.StatusBadRequest)
		return
	}
	if _, ok := b.allowedReturn(b.returnURL(r)); !ok {
		http.Error(w, "unknown login target", http.StatusBadRequest)
		return
	}
	flow, err := randomSecret()
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	b.setCookie(w, "flow", flow, flowTTL)
	redirect := *b.origin
	redirect.Path = "/auth/login"
	query := url.Values{}
	query.Set("return_to", b.returnURL(r))
	query.Set("flow", flow)
	redirect.RawQuery = query.Encode()
	noStore(w)
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (b *Browser) Start(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !b.isAuthHost(r.Host) {
		http.NotFound(w, r)
		return
	}
	target := r.URL.Query().Get("return_to")
	flow := r.URL.Query().Get("flow")
	if !validSecret(flow) {
		http.Error(w, "invalid login flow", http.StatusBadRequest)
		return
	}
	if _, ok := b.allowedReturn(target); !ok {
		http.Error(w, "invalid login target", http.StatusBadRequest)
		return
	}
	if b.limitLogin != nil {
		key := "browser-login:" + time.Now().UTC().Format("200601021504") + ":" + clientip.FromRequest(r).String()
		allowed, err := b.limitLogin(r.Context(), key, 60, 2*time.Minute)
		if err != nil {
			http.Error(w, "login unavailable", http.StatusServiceUnavailable)
			return
		}
		if !allowed {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many login requests", http.StatusTooManyRequests)
			return
		}
	}
	state, err := randomSecret()
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	nonce, err := randomSecret()
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	verifier, err := randomSecret()
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}

	payload, err := json.Marshal(loginState{Nonce: nonce, Verifier: verifier, Flow: flow, ReturnURL: target})
	if err != nil || b.store.Put(r.Context(), keyPrefix+"state:"+state, payload, stateTTL) != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	b.setCookie(w, "state", state, stateTTL)
	noStore(w)
	http.Redirect(w, r, b.idp.AuthCodeURL(state, nonce, verifier), http.StatusFound)
}

func (b *Browser) Callback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !b.isAuthHost(r.Host) {
		http.NotFound(w, r)
		return
	}
	noStore(w)
	cookie, err := r.Cookie(b.cookieName("state"))
	if err != nil || !validSecret(cookie.Value) {
		http.Error(w, "invalid login state", http.StatusUnauthorized)
		return
	}
	b.clearCookie(w, "state")
	state := r.URL.Query().Get("state")
	if !equalSecret(cookie.Value, state) || r.URL.Query().Get("error") != "" || r.URL.Query().Get("code") == "" {
		http.Error(w, "invalid login callback", http.StatusUnauthorized)
		return
	}
	payload, err := b.store.Take(r.Context(), keyPrefix+"state:"+state)
	if err != nil || len(payload) == 0 {
		http.Error(w, "expired login state", http.StatusUnauthorized)
		return
	}
	var saved loginState
	if json.Unmarshal(payload, &saved) != nil || !validSecret(saved.Flow) || !validSecret(saved.Nonce) {
		http.Error(w, "invalid login state", http.StatusUnauthorized)
		return
	}
	target, ok := b.allowedReturn(saved.ReturnURL)
	if !ok {
		http.Error(w, "invalid login target", http.StatusUnauthorized)
		return
	}
	exchangeCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	identity, err := b.idp.Exchange(exchangeCtx, r.URL.Query().Get("code"), saved.Verifier, saved.Nonce)
	if err != nil || identity.Subject == "" || identity.Email == "" {
		slog.InfoContext(r.Context(), "browser_google_denied", "request_id", w.Header().Get("X-Request-ID"))
		http.Error(w, "identity verification failed", http.StatusUnauthorized)
		return
	}
	route, ok := routing.Match(b.routes, target.Hostname(), target.Path)
	if !b.logoutTarget(target) && (!ok || policy.Allow(route, policy.Principal{Email: identity.Email, Kind: "browser"}) != nil) {
		slog.InfoContext(r.Context(), "browser_google_denied", "request_id", w.Header().Get("X-Request-ID"),
			"subject", identity.Subject, "email", identity.Email)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	authID, err := randomSecret()
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	authData, err := json.Marshal(session{LogoutOnly: true, Identity: identity, Host: b.origin.Hostname()})
	if err != nil || b.store.CreateBrowserSession(r.Context(), sessionKey(authID), userIndex(identity.Subject), authData, b.authTTL(), "") != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	b.setCookie(w, "logout", authID, b.authTTL())
	if b.logoutTarget(target) {
		http.Redirect(w, r, b.origin.String()+"/logout", http.StatusFound)
		return
	}
	ticketID, err := randomSecret()
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	ticket, err := json.Marshal(loginTicket{AuthKey: sessionKey(authID), Identity: identity, Flow: saved.Flow, ReturnURL: saved.ReturnURL})
	if err != nil || b.store.Put(r.Context(), keyPrefix+"ticket:"+ticketID, ticket, ticketTTL) != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	consume := &url.URL{Scheme: target.Scheme, Host: target.Host, Path: "/.panda/consume"}
	q := url.Values{}
	q.Set("ticket", ticketID)
	consume.RawQuery = q.Encode()
	http.Redirect(w, r, consume.String(), http.StatusFound)
}

func (b *Browser) Consume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	noStore(w)
	ticketID := r.URL.Query().Get("ticket")
	if !validSecret(ticketID) {
		http.Error(w, "invalid login ticket", http.StatusUnauthorized)
		return
	}
	binding, err := r.Cookie(b.cookieName("flow"))
	if err != nil || !validSecret(binding.Value) {
		http.Error(w, "missing browser binding", http.StatusUnauthorized)
		return
	}
	payload, err := b.store.Take(r.Context(), keyPrefix+"ticket:"+ticketID)
	if err != nil || len(payload) == 0 {
		http.Error(w, "expired login ticket", http.StatusUnauthorized)
		return
	}
	var ticket loginTicket
	if json.Unmarshal(payload, &ticket) != nil || !equalSecret(ticket.Flow, binding.Value) || ticket.AuthKey == "" || ticket.Identity.Subject == "" {
		http.Error(w, "invalid browser binding", http.StatusUnauthorized)
		return
	}
	target, ok := b.allowedReturn(ticket.ReturnURL)
	if !ok || target.Host != r.Host {
		http.Error(w, "login destination mismatch", http.StatusUnauthorized)
		return
	}
	route, ok := routing.Match(b.routes, target.Hostname(), target.Path)
	if !ok || policy.Allow(route, policy.Principal{Email: ticket.Identity.Email, Kind: "browser"}) != nil {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	sessionID, err := randomSecret()
	if err != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	data, err := json.Marshal(session{Identity: ticket.Identity, Host: target.Hostname()})
	if err != nil || b.store.CreateBrowserSession(r.Context(), sessionKey(sessionID), userIndex(ticket.Identity.Subject), data, b.sessionTTL, ticket.AuthKey) != nil {
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	b.clearCookie(w, "flow")
	b.setCookie(w, "session", sessionID, b.sessionTTL)
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// Logout uses only a verified, host-bound credential, never request identity hints.
func (b *Browser) Logout(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if !b.isAuthHost(r.Host) {
		http.NotFound(w, r)
		return
	}
	noStore(w)
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost && r.Header.Get("Origin") != b.origin.String() {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	cookie, err := r.Cookie(b.cookieName("logout"))
	var saved session
	if err == nil && validSecret(cookie.Value) {
		var payload []byte
		payload, err = b.store.Read(r.Context(), sessionKey(cookie.Value))
		if err != nil {
			http.Error(w, "logout unavailable", http.StatusServiceUnavailable)
			return
		}
		if json.Unmarshal(payload, &saved) != nil || !saved.LogoutOnly || saved.Host != b.origin.Hostname() || saved.Identity.Subject == "" {
			err = ErrUnauthenticated
		}
	}
	if err != nil || cookie == nil || !validSecret(cookie.Value) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			b.Begin(w, r)
			return
		}
		b.clearCookie(w, "logout")
		http.Error(w, "sign in before logging out everywhere", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		if err := b.renew(w, r, "logout", cookie.Value, saved, b.authTTL()); err != nil {
			http.Error(w, "logout unavailable", http.StatusServiceUnavailable)
			return
		}
		b.logoutPage(w, r, false)
		return
	}
	revoked, err := b.store.RevokeBrowserSessions(r.Context(), sessionKey(cookie.Value), userIndex(saved.Identity.Subject))
	if err != nil {
		http.Error(w, "logout unavailable", http.StatusServiceUnavailable)
		return
	}
	b.clearCookie(w, "logout")
	if !revoked {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	b.logoutPage(w, r, true)
}

func fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
func sessionKey(id string) string         { return keyPrefix + "session:" + fingerprint(id) }
func userIndex(subject string) string     { return keyPrefix + "user:" + fingerprint(subject) }
func (b *Browser) authTTL() time.Duration { return max(8*time.Hour, b.sessionTTL) }
func (b *Browser) logoutTarget(target *url.URL) bool {
	return target.Scheme == b.origin.Scheme && target.Host == b.origin.Host && target.Path == "/logout" && target.RawQuery == ""
}
func (b *Browser) renew(w http.ResponseWriter, r *http.Request, kind, id string, saved session, ttl time.Duration) error {
	interval := min(24*time.Hour, ttl/2)
	result, err := b.store.RenewBrowserSession(r.Context(), sessionKey(id), userIndex(saved.Identity.Subject), ttl, interval)
	if err != nil {
		return err
	}
	if result < 0 {
		return ErrUnauthenticated
	}
	if result == 1 {
		b.setCookie(w, kind, id, ttl)
	}
	return nil
}

func (b *Browser) allowedReturn(raw string) (*url.URL, bool) {
	target, err := url.Parse(raw)
	if err != nil || target == nil || target.Scheme != b.origin.Scheme || target.Host == "" ||
		target.User != nil || target.Fragment != "" || target.RawFragment != "" ||
		!routing.SafePath(target.Path) || invalidEscapes(target.EscapedPath()) {
		return nil, false
	}
	if b.secure && target.Port() != "" {
		return nil, false
	}
	if !b.secure && target.Port() != b.origin.Port() {
		return nil, false
	}
	if b.logoutTarget(target) {
		return target, true
	}
	route, ok := routing.Match(b.routes, target.Hostname(), target.Path)
	return target, ok && route.Mode == "browser"
}

func (b *Browser) returnURL(r *http.Request) string {
	return b.origin.Scheme + "://" + r.Host + r.URL.RequestURI()
}

func (b *Browser) isAuthHost(requestHost string) bool {
	return requestHost == b.origin.Host
}

func hostname(host string) string {
	if value, _, err := net.SplitHostPort(host); err == nil {
		return value
	}
	return host
}

func (b *Browser) cookieName(kind string) string {
	if b.secure {
		return "__Host-panda-" + kind
	}
	return "panda-dev-" + kind
}

func (b *Browser) setCookie(w http.ResponseWriter, kind, value string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: b.cookieName(kind), Value: value, Path: "/", Secure: b.secure,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(ttl.Seconds()),
		Expires: time.Now().Add(ttl),
	})
}

func (b *Browser) clearCookie(w http.ResponseWriter, kind string) {
	http.SetCookie(w, &http.Cookie{
		Name: b.cookieName(kind), Path: "/", Secure: b.secure,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1,
		Expires: time.Unix(0, 0),
	})
}

func randomSecret() (string, error) {
	var data [32]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data[:]), nil
}

func validSecret(value string) bool {
	if len(value) != 43 {
		return false
	}
	data, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(data) == 32
}

func equalSecret(a, b string) bool {
	if !validSecret(a) || !validSecret(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func invalidEscapes(path string) bool {
	lower := strings.ToLower(path)
	return strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%25")
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

// PublicLoginURL helps operators register exactly one Google redirect URI.
func (b *Browser) PublicLoginURL() string {
	return fmt.Sprintf("%s/auth/callback", strings.TrimSuffix(b.origin.String(), "/"))
}
