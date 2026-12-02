package browser_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/Leen15/panda-oauth-gateway/internal/config"
	"github.com/Leen15/panda-oauth-gateway/internal/storage"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/browser"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"github.com/Leen15/panda-oauth-gateway/internal/server"
)

type memoryStore struct {
	sync.Mutex
	values  map[string][]byte
	ttls    map[string]time.Duration
	indexes map[string]map[string]bool
}

func newMemoryStore() *memoryStore {
	return &memoryStore{values: map[string][]byte{}, ttls: map[string]time.Duration{}, indexes: map[string]map[string]bool{}}
}
func (m *memoryStore) Put(_ context.Context, key string, value []byte, ttl time.Duration) error {
	m.Lock()
	defer m.Unlock()
	if _, exists := m.values[key]; exists {
		return errors.New("duplicate key")
	}
	m.values[key] = append([]byte(nil), value...)
	m.ttls[key] = ttl
	return nil
}
func (m *memoryStore) Take(_ context.Context, key string) ([]byte, error) {
	m.Lock()
	defer m.Unlock()
	value := m.values[key]
	delete(m.values, key)
	return value, nil
}
func (m *memoryStore) Read(_ context.Context, key string) ([]byte, error) {
	m.Lock()
	defer m.Unlock()
	return append([]byte(nil), m.values[key]...), nil
}
func (m *memoryStore) Remove(_ context.Context, key string) error {
	m.Lock()
	defer m.Unlock()
	delete(m.values, key)
	return nil
}

func sessionKey(id string) string {
	return fmt.Sprintf("panda:browser:session:%x", sha256.Sum256([]byte(id)))
}
func (m *memoryStore) CreateBrowserSession(_ context.Context, key, index string, value []byte, ttl time.Duration, parent string) error {
	m.Lock()
	defer m.Unlock()
	if parent != "" && (len(m.values[parent]) == 0 || !m.indexes[index][parent]) {
		return errors.New("revoked parent")
	}
	if m.indexes[index] == nil {
		m.indexes[index] = map[string]bool{}
	}
	if len(m.indexes[index]) >= 1024 {
		return errors.New("index full")
	}
	if len(m.values[key]) > 0 {
		return errors.New("duplicate key")
	}
	m.values[key] = append([]byte(nil), value...)
	m.ttls[key] = ttl
	m.indexes[index][key] = true
	return nil
}
func (m *memoryStore) RenewBrowserSession(_ context.Context, key, index string, ttl, interval time.Duration) (int, error) {
	m.Lock()
	defer m.Unlock()
	if len(m.values[key]) == 0 || m.ttls[key] <= 0 || !m.indexes[index][key] {
		return -1, nil
	}
	if m.ttls[key] >= ttl-interval {
		return 0, nil
	}
	m.ttls[key] = ttl
	return 1, nil
}
func (m *memoryStore) RevokeBrowserSessions(_ context.Context, key, index string) (bool, error) {
	m.Lock()
	defer m.Unlock()
	if len(m.values[key]) == 0 || !m.indexes[index][key] {
		return false, nil
	}
	for member := range m.indexes[index] {
		delete(m.values, member)
		delete(m.ttls, member)
	}
	delete(m.indexes, index)
	return true, nil
}

type fakeProvider struct {
	identity browser.Identity
	err      error
}

func (f fakeProvider) AuthCodeURL(state, nonce, verifier string) string {
	query := url.Values{}
	query.Set("state", state)
	query.Set("nonce", nonce)
	query.Set("code_challenge", verifier[:5])
	return "https://accounts.google.test/oauth?" + query.Encode()
}
func (f fakeProvider) Exchange(_ context.Context, _, verifier, nonce string) (browser.Identity, error) {
	if verifier == "" || nonce == "" || f.err != nil {
		return browser.Identity{}, errors.New("invalid ID token")
	}
	return f.identity, nil
}

type fakePinger struct{}

func (fakePinger) Ping(context.Context) error { return nil }

func setup(t *testing.T, identity browser.Identity, ttl ...time.Duration) (http.Handler, *memoryStore) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Auth-Request-Email") != "" {
			t.Error("untrusted header reached upstream")
		}
		w.Header().Set("X-Upstream", "reached")
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(upstream.Close)
	return setupWithUpstream(t, identity, upstream.URL, ttl...)
}

func setupWithUpstream(t *testing.T, identity browser.Identity, upstreamURL string, ttl ...time.Duration) (http.Handler, *memoryStore) {
	t.Helper()
	store := newMemoryStore()
	return setupWithStore(t, identity, upstreamURL, store, ttl...), store
}

func setupWithStore(t *testing.T, identity browser.Identity, upstreamURL string, store browser.Store, ttl ...time.Duration) http.Handler {
	t.Helper()
	routes := []routing.Route{
		{Host: "app.example.test", PathPrefix: "/", Upstream: upstreamURL, Mode: "browser", AllowedEmails: []string{"owner@example.test"}},
		{Host: "other.example.test", PathPrefix: "/private", Upstream: upstreamURL, Mode: "browser", AllowedEmails: []string{"owner@example.test"}},
		{Host: "mcp.example.test", PathPrefix: "/mcp", Upstream: upstreamURL, Mode: "mcp", AllowedEmails: []string{"owner@example.test"}},
	}
	var sessionTTL time.Duration
	if len(ttl) > 0 {
		sessionTTL = ttl[0]
	}
	auth, err := browser.New(browser.Config{
		PublicURL: "https://authenticate.example.test", Routes: routes, Store: store,
		Provider: fakeProvider{identity: identity}, SessionTTL: sessionTTL,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := server.NewHandlerWithOptions(fakePinger{}, server.Options{
		Routes: routes, Browser: auth, PublicScheme: "https",
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}
func makeRequest(handler http.Handler, host, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, "https://"+host+path, nil)
	request.Host = host
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, request)
	return rec
}
func cookieBySuffix(t *testing.T, rec *httptest.ResponseRecorder, suffix string) *http.Cookie {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if strings.HasSuffix(cookie.Name, suffix) && cookie.MaxAge >= 0 {
			return cookie
		}
	}
	t.Fatalf("cookie %s not present", suffix)
	return nil
}
func TestCrossDomainBrowserLoginAndLogout(t *testing.T) {
	handler, _ := setup(t, browser.Identity{Email: "owner@example.test", Subject: "google-sub"})
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/private?x=1", nil)
	request.Header.Set("Accept", "text/html")
	request.Header.Set("X-Auth-Request-Email", "owner@example.test")
	start := httptest.NewRecorder()
	handler.ServeHTTP(start, request)
	if start.Code != http.StatusFound {
		t.Fatalf("expected login redirect, got %d", start.Code)
	}
	flow := cookieBySuffix(t, start, "-flow")
	if !flow.Secure || !flow.HttpOnly || flow.Path != "/" {
		t.Fatal("invalid flow cookie attributes")
	}

	loginURL, err := url.Parse(start.Result().Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	login := makeRequest(handler, "authenticate.example.test", loginURL.RequestURI())
	if login.Code != http.StatusFound {
		t.Fatalf("login failed: %d", login.Code)
	}
	stateCookie := cookieBySuffix(t, login, "-state")
	googleURL, err := url.Parse(login.Result().Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := googleURL.Query().Get("state")
	if state == "" || googleURL.Query().Get("code_challenge") == "" || googleURL.Query().Get("nonce") == "" {
		t.Fatal("missing OIDC state, nonce, or PKCE challenge")
	}
	callback := makeRequest(handler, "authenticate.example.test", "/auth/callback?state="+url.QueryEscape(state)+"&code=good", stateCookie)
	if callback.Code != http.StatusFound {
		t.Fatalf("callback failed: %d, %s", callback.Code, callback.Body.String())
	}
	consumeURL, err := url.Parse(callback.Result().Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if consumeURL.Host != "app.example.test" {
		t.Fatalf("redirected to unsafe host: %s", consumeURL.Host)
	}
	consume := makeRequest(handler, "app.example.test", consumeURL.RequestURI(), flow)
	if consume.Code != http.StatusFound {
		t.Fatalf("ticket consume failed: %d", consume.Code)
	}
	if consume.Result().Header.Get("Location") != "https://app.example.test/private?x=1" {
		t.Fatal("original destination was lost")
	}
	session := cookieBySuffix(t, consume, "-session")
	if !session.Secure || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode {
		t.Fatal("unsafe session cookie")
	}

	authenticated := makeRequest(handler, "app.example.test", "/private?x=1", session)
	if authenticated.Code != http.StatusAccepted || authenticated.Result().Header.Get("X-Upstream") != "reached" {
		t.Fatalf("authenticated request not proxied: %d", authenticated.Code)
	}
	// A stolen opaque cookie from one protected host must not authorize another.
	crossHost := makeRequest(handler, "other.example.test", "/private", session)
	if crossHost.Code != http.StatusUnauthorized {
		t.Fatalf("session replay on a different host was accepted: %d", crossHost.Code)
	}
	reused := makeRequest(handler, "app.example.test", consumeURL.RequestURI(), flow)
	if reused.Code == http.StatusFound {
		t.Fatal("one-time ticket was reused")
	}
	replayedState := makeRequest(handler, "authenticate.example.test", "/auth/callback?state="+state+"&code=good", stateCookie)
	if replayedState.Code == http.StatusFound {
		t.Fatal("OIDC state was reused")
	}

	logoutReq := httptest.NewRequest(http.MethodPost, "https://authenticate.example.test/logout", nil)
	logoutReq.Header.Set("Origin", "https://authenticate.example.test")
	logoutReq.AddCookie(cookieBySuffix(t, callback, "-logout"))
	logout := httptest.NewRecorder()
	handler.ServeHTTP(logout, logoutReq)
	if logout.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", logout.Code)
	}
	after := makeRequest(handler, "app.example.test", "/private", session)
	if after.Code != http.StatusUnauthorized {
		t.Fatalf("revoked cookie accepted: %d", after.Code)
	}
}

func TestSpoofedIdentityAndMCPStillDenied(t *testing.T) {
	handler, _ := setup(t, browser.Identity{Email: "owner@example.test", Subject: "sub"})
	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/private", nil)
	request.Header.Set("X-Auth-Request-Email", "owner@example.test")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, request)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("spoofed identity accepted: %d", rec.Code)
	}
	mcp := makeRequest(handler, "mcp.example.test", "/mcp/default")
	if mcp.Code != http.StatusUnauthorized {
		t.Fatalf("MCP was exposed: %d", mcp.Code)
	}
}

func TestInvalidReturnAndCSRFRejected(t *testing.T) {
	handler, _ := setup(t, browser.Identity{Email: "owner@example.test", Subject: "sub"})
	navigation := httptest.NewRequest(http.MethodGet, "https://app.example.test/private", nil)
	navigation.Header.Set("Accept", "text/html")
	begin := httptest.NewRecorder()
	handler.ServeHTTP(begin, navigation)
	flow := cookieBySuffix(t, begin, "-flow")
	start := makeRequest(handler, "authenticate.example.test",
		"/auth/login?return_to=https%3A%2F%2Fevil.example%2F&flow="+flow.Value)
	if start.Code != http.StatusBadRequest {
		t.Fatalf("unsafe redirect accepted: %d", start.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "https://authenticate.example.test/logout", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CSRF accepted: %d", rec.Code)
	}
}

func TestUnverifiedOrUnauthorizedIdentityDenied(t *testing.T) {
	handler, _ := setup(t, browser.Identity{Email: "intruder@example.test", Subject: "sub"})
	req := httptest.NewRequest(http.MethodGet, "https://app.example.test/private", nil)
	req.Header.Set("Accept", "text/html")
	start := httptest.NewRecorder()
	handler.ServeHTTP(start, req)
	flow := cookieBySuffix(t, start, "-flow")
	loginURL, _ := url.Parse(start.Result().Header.Get("Location"))
	login := makeRequest(handler, "authenticate.example.test", loginURL.RequestURI())
	stateCookie := cookieBySuffix(t, login, "-state")
	googleURL, _ := url.Parse(login.Result().Header.Get("Location"))
	state := googleURL.Query().Get("state")
	callback := makeRequest(handler, "authenticate.example.test", "/auth/callback?state="+state+"&code=good", stateCookie)
	if callback.Code != http.StatusForbidden {
		t.Fatalf("unlisted email got %d", callback.Code)
	}
	_ = flow
}

func TestInsecureHTTPRestrictedToLoopback(t *testing.T) {
	route := routing.Route{Host: "public.example.test", PathPrefix: "/", Upstream: "http://localhost:9000", Mode: "browser", AllowedEmails: []string{"a@example.test"}}
	_, err := browser.New(browser.Config{
		PublicURL: "http://localhost:8080", Routes: []routing.Route{route}, Store: newMemoryStore(),
		Provider: fakeProvider{identity: browser.Identity{Email: "a@example.test", Subject: "sub"}},
	})
	if err == nil {
		t.Fatal("HTTP accepted non-loopback protected hostname")
	}
}

// These tests exercise handlers with a fake IdP and storage; no Google calls.
func login(t *testing.T, handler http.Handler, host string) (*http.Cookie, *http.Cookie) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "https://"+host+"/private", nil)
	request.Header.Set("Accept", "text/html")
	start := httptest.NewRecorder()
	handler.ServeHTTP(start, request)
	flow := cookieBySuffix(t, start, "-flow")
	target, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	auth := makeRequest(handler, "authenticate.example.test", target.RequestURI())
	state := cookieBySuffix(t, auth, "-state")
	callback := makeRequest(handler, "authenticate.example.test", "/auth/callback?state="+url.QueryEscape(state.Value)+"&code=good", state)
	authCookie := cookieBySuffix(t, callback, "-logout")
	consumeURL, err := url.Parse(callback.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	consumed := makeRequest(handler, host, consumeURL.RequestURI(), flow)
	return cookieBySuffix(t, consumed, "-session"), authCookie
}
func postLogout(handler http.Handler, origin string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "https://authenticate.example.test/logout", strings.NewReader(""))
	request.Header.Set("Origin", origin)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	result := httptest.NewRecorder()
	handler.ServeHTTP(result, request)
	return result
}
func TestCentralLogout(t *testing.T) {
	handler, store := setupWithUpstream(t, browser.Identity{Email: "owner@example.test", Subject: "sub"}, "http://127.0.0.1:0")
	first, authCookie := login(t, handler, "app.example.test")
	second, secondAuth := login(t, handler, "other.example.test")
	page := makeRequest(handler, "authenticate.example.test", "/logout", authCookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `<form method="post" action="/logout">`) || !strings.Contains(page.Body.String(), ">Log out everywhere</button>") {
		t.Fatalf("missing central form: %d %s", page.Code, page.Body.String())
	}
	for key, want := range map[string]string{
		"Cache-Control": "no-store", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY",
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
	} {
		if page.Header().Get(key) != want {
			t.Errorf("missing %s", key)
		}
	}
	for _, origin := range []string{"", "https://evil.example", "https://app.example.test"} {
		result := postLogout(handler, origin, authCookie)
		if result.Code != http.StatusForbidden || len(store.values[sessionKey(first.Value)]) == 0 {
			t.Fatal("foreign origin revoked session")
		}
	}
	result := postLogout(handler, "https://authenticate.example.test", authCookie)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "All your browser gateway sessions have ended.") {
		t.Fatal("logout failed", result.Code)
	}
	for _, cookie := range []*http.Cookie{first, second, authCookie, secondAuth} {
		if len(store.values[sessionKey(cookie.Value)]) != 0 {
			t.Fatal("credential survived logout")
		}
	}
	expired := false
	for _, cookie := range result.Result().Cookies() {
		if cookie.Name == authCookie.Name && cookie.MaxAge == -1 && cookie.Domain == "" {
			expired = true
		}
	}
	if !expired {
		t.Fatal("logout identity cookie not expired")
	}
	if postLogout(handler, "https://authenticate.example.test").Code != http.StatusUnauthorized {
		t.Fatal("unauthenticated POST accepted")
	}
	if postLogout(handler, "https://authenticate.example.test", authCookie).Code != http.StatusUnauthorized {
		t.Fatal("revoked POST accepted")
	}
	for _, host := range []string{"app.example.test", "other.example.test", "unknown.example.test", "mcp.example.test"} {
		page := makeRequest(handler, host, "/.panda/logout")
		if strings.Contains(page.Body.String(), "Log out everywhere") {
			t.Fatal("legacy logout exposed")
		}
	}
}
func TestConfiguredSessionTTLAndSlidingRenewal(t *testing.T) {
	for _, ttl := range []time.Duration{5 * time.Minute, 8 * time.Hour, 720 * time.Hour, 2160 * time.Hour} {
		t.Run(ttl.String(), func(t *testing.T) {
			handler, store := setupWithUpstream(t, browser.Identity{Email: "owner@example.test", Subject: "sub"}, "http://127.0.0.1:0", ttl)
			cookie, authCookie := login(t, handler, "app.example.test")
			key := sessionKey(cookie.Value)
			if store.ttls[key] != ttl || cookie.MaxAge != int(ttl.Seconds()) || cookie.Expires.Before(time.Now().Add(ttl-time.Second)) {
				t.Fatal("wrong initial lifetime")
			}
			interval := min(24*time.Hour, ttl/2)
			store.ttls[key] = ttl - interval
			before := makeRequest(handler, "app.example.test", "/private", cookie)
			if len(before.Result().Cookies()) != 0 || store.ttls[key] != ttl-interval {
				t.Fatal("early renewal")
			}
			store.ttls[key] -= time.Second
			renewed := makeRequest(handler, "app.example.test", "/private", cookie)
			next := cookieBySuffix(t, renewed, "-session")
			if store.ttls[key] != ttl || next.Value != cookie.Value || next.MaxAge != cookie.MaxAge || next.Expires.Before(time.Now().Add(ttl-time.Second)) {
				t.Fatal("renewal failed")
			}
			if makeRequest(handler, "other.example.test", "/private", authCookie).Code != http.StatusUnauthorized {
				t.Fatal("logout credential granted access")
			}
			if postLogout(handler, "https://authenticate.example.test", authCookie).Code != http.StatusOK {
				t.Fatal("logout failed")
			}
			after := makeRequest(handler, "app.example.test", "/private", cookie)
			if after.Code != http.StatusUnauthorized || len(after.Result().Cookies()) != 0 || len(store.values[key]) != 0 {
				t.Fatal("revoked session resurrected")
			}
		})
	}
}
func TestLogoutLoginWhenIdentityMissing(t *testing.T) {
	handler, _ := setupWithUpstream(t, browser.Identity{Email: "owner@example.test", Subject: "sub"}, "http://127.0.0.1:0")
	begin := makeRequest(handler, "authenticate.example.test", "/logout")
	if begin.Code != http.StatusFound {
		t.Fatal("missing identity must start login")
	}
	target, _ := url.Parse(begin.Header().Get("Location"))
	auth := makeRequest(handler, "authenticate.example.test", target.RequestURI())
	state := cookieBySuffix(t, auth, "-state")
	callback := makeRequest(handler, "authenticate.example.test", "/auth/callback?state="+url.QueryEscape(state.Value)+"&code=good", state)
	if callback.Code != http.StatusFound || callback.Header().Get("Location") != "https://authenticate.example.test/logout" {
		t.Fatal("logout login return failed")
	}
	cookie := cookieBySuffix(t, callback, "-logout")
	if makeRequest(handler, "authenticate.example.test", "/logout", cookie).Code != http.StatusOK {
		t.Fatal("logout page unavailable after login")
	}
}

func TestValkeyBrowserCentralLogout(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("set VALKEY_TEST_ADDR for disposable Valkey integration")
	}
	store, err := storage.NewStore(config.ValkeyConfig{Mode: "direct", Addr: address, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	subject := fmt.Sprintf("browser-integration-%d", time.Now().UnixNano())
	handler := setupWithStore(t, browser.Identity{Email: "owner@example.test", Subject: subject}, "http://127.0.0.1:0", store)
	first, authCookie := login(t, handler, "app.example.test")
	second, otherAuth := login(t, handler, "other.example.test")
	if postLogout(handler, "https://evil.example", authCookie).Code != http.StatusForbidden {
		t.Fatal("foreign origin accepted")
	}
	if makeRequest(handler, "authenticate.example.test", "/logout", authCookie).Code != http.StatusOK {
		t.Fatal("missing logout page")
	}
	if postLogout(handler, "https://authenticate.example.test", authCookie).Code != http.StatusOK {
		t.Fatal("central logout failed")
	}
	for _, cookie := range []*http.Cookie{first, second, authCookie, otherAuth} {
		value, err := store.Read(context.Background(), sessionKey(cookie.Value))
		if err != nil || len(value) != 0 {
			t.Fatalf("revoked credential still exists: %v", err)
		}
	}
	if makeRequest(handler, "app.example.test", "/private", first).Code != http.StatusUnauthorized || makeRequest(handler, "other.example.test", "/private", second).Code != http.StatusUnauthorized {
		t.Fatal("revoked session accepted")
	}
}

func TestLogoutRevokesPendingTicket(t *testing.T) {
	handler, _ := setupWithUpstream(t, browser.Identity{Email: "owner@example.test", Subject: "sub"}, "http://127.0.0.1:0")
	req := httptest.NewRequest(http.MethodGet, "https://app.example.test/private", nil)
	req.Header.Set("Accept", "text/html")
	begin := httptest.NewRecorder()
	handler.ServeHTTP(begin, req)
	flow := cookieBySuffix(t, begin, "-flow")
	target, _ := url.Parse(begin.Header().Get("Location"))
	auth := makeRequest(handler, "authenticate.example.test", target.RequestURI())
	state := cookieBySuffix(t, auth, "-state")
	callback := makeRequest(handler, "authenticate.example.test", "/auth/callback?state="+url.QueryEscape(state.Value)+"&code=good", state)
	cookie := cookieBySuffix(t, callback, "-logout")
	if postLogout(handler, "https://authenticate.example.test", cookie).Code != http.StatusOK {
		t.Fatal("logout failed")
	}
	consumeURL, _ := url.Parse(callback.Header().Get("Location"))
	result := makeRequest(handler, "app.example.test", consumeURL.RequestURI(), flow)
	if result.Code != http.StatusServiceUnavailable {
		t.Fatal("pending ticket created session after revocation", result.Code)
	}
}

func TestExpiredSessionCannotRenew(t *testing.T) {
	handler, store := setupWithUpstream(t, browser.Identity{Email: "owner@example.test", Subject: "sub"}, "http://127.0.0.1:0")
	cookie, _ := login(t, handler, "app.example.test")
	store.ttls[sessionKey(cookie.Value)] = 0
	result := makeRequest(handler, "app.example.test", "/private", cookie)
	if result.Code != http.StatusUnauthorized || len(result.Result().Cookies()) != 0 || store.ttls[sessionKey(cookie.Value)] != 0 {
		t.Fatal("expired session renewed")
	}
}
func TestLogoutCookieSlidingRenewal(t *testing.T) {
	handler, store := setupWithUpstream(t, browser.Identity{Email: "owner@example.test", Subject: "sub"}, "http://127.0.0.1:0", 5*time.Minute)
	routeCookie, cookie := login(t, handler, "app.example.test")
	if cookie.MaxAge != int((8 * time.Hour).Seconds()) {
		t.Fatal("wrong auth identity TTL")
	}
	key := sessionKey(cookie.Value)
	store.ttls[key] = 4 * time.Hour
	page := makeRequest(handler, "authenticate.example.test", "/logout", cookie)
	if page.Code != http.StatusOK || len(page.Result().Cookies()) != 0 {
		t.Fatal("early auth identity renewal")
	}
	store.ttls[key] -= time.Second
	page = makeRequest(handler, "authenticate.example.test", "/logout", cookie)
	renewed := cookieBySuffix(t, page, "-logout")
	if renewed.Value != cookie.Value || store.ttls[key] != 8*time.Hour {
		t.Fatal("auth identity not renewed")
	}
	forged := *cookie
	forged.Name = routeCookie.Name
	if makeRequest(handler, "app.example.test", "/private", &forged).Code != http.StatusUnauthorized {
		t.Fatal("logout identity granted access")
	}
}
