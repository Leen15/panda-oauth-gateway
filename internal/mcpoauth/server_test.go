package mcpoauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/browser"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate/testutil"
)

type memoryState struct {
	sync.Mutex
	data   map[string][]byte
	counts map[string]int
}

func newMemoryState() *memoryState {
	return &memoryState{data: make(map[string][]byte), counts: make(map[string]int)}
}
func (m *memoryState) Allow(_ context.Context, key string, limit int, _ time.Duration) (bool, error) {
	m.Lock()
	defer m.Unlock()
	m.counts[key]++
	return m.counts[key] <= limit, nil
}
func (m *memoryState) Put(_ context.Context, key string, value []byte, _ time.Duration) error {
	m.Lock()
	defer m.Unlock()
	if _, exists := m.data[key]; exists {
		return errors.New("already exists")
	}
	m.data[key] = append([]byte(nil), value...)
	return nil
}
func (m *memoryState) Take(_ context.Context, key string) ([]byte, error) {
	m.Lock()
	defer m.Unlock()
	value := append([]byte(nil), m.data[key]...)
	delete(m.data, key)
	return value, nil
}
func (m *memoryState) Read(_ context.Context, key string) ([]byte, error) {
	m.Lock()
	defer m.Unlock()
	return append([]byte(nil), m.data[key]...), nil
}
func (m *memoryState) Remove(_ context.Context, key string) error {
	m.Lock()
	defer m.Unlock()
	delete(m.data, key)
	return nil
}

type mockGoogle struct{}

func (mockGoogle) AuthCodeURL(state, nonce, verifier string) string {
	return "https://accounts.google.test/authorize?state=" + url.QueryEscape(state)
}
func (mockGoogle) Exchange(_ context.Context, code, verifier, nonce string) (browser.Identity, error) {
	if code != "good" || verifier == "" || nonce == "" {
		return browser.Identity{}, errors.New("invalid Google code")
	}
	return browser.Identity{Subject: "google-sub", Email: "owner@example.test"}, nil
}

// Shared across fixtures that exercise MCP OAuth in this package.
const testRefreshSharedSecret = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="

func testServer(t *testing.T) *Server {
	t.Helper()
	s, err := New(Config{
		Issuer:       "https://authenticate.example.test",
		SharedSecret: testRefreshSharedSecret,
		Store:        newMemoryState(),
		Families:     testutil.New(),
		Provider:     mockGoogle{},
		Routes: []routing.Route{
			{Host: "mcp.example.test", PathPrefix: "/mcp/default/", Upstream: "http://localhost:8888", Mode: "mcp", AllowedEmails: []string{"owner@example.test"}},
			{Host: "app.example.test", PathPrefix: "/mcp", Upstream: "http://localhost:9090", Mode: "mcp", AllowedEmails: []string{"owner@example.test"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func call(t *testing.T, handler http.HandlerFunc, method, address string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, address, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, address, nil)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func cookie(t *testing.T, rec *httptest.ResponseRecorder, suffix string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if strings.HasSuffix(c.Name, suffix) {
			return c
		}
	}
	t.Fatalf("cookie ending with %s missing", suffix)
	return nil
}

func registeredClient(t *testing.T, s *Server) string {
	t.Helper()
	req := httptest.NewRequest("POST", "https://authenticate.example.test/oauth/register", strings.NewReader(`{"client_name":"Claude Development","client_uri":"https://example.test/client","scope":"mcp:tools","redirect_uris":["http://localhost:4567/callback"],"token_endpoint_auth_method":"none"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Register(rec, req)
	if rec.Code != 201 {
		t.Fatalf("DCR returned %d: %s", rec.Code, rec.Body.String())
	}
	var item struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &item); err != nil {
		t.Fatal(err)
	}
	return item.ClientID
}

func TestMetadataAndUnknownResources(t *testing.T) {
	s := testServer(t)
	metadata := call(t, s.Metadata, "GET", "https://authenticate.example.test/.well-known/oauth-authorization-server", nil)
	if metadata.Code != 200 || !strings.Contains(metadata.Body.String(), "registration_endpoint") {
		t.Fatal("missing AS metadata")
	}
	var fields map[string]any
	if err := json.Unmarshal(metadata.Body.Bytes(), &fields); err != nil || fields["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("missing RFC 9207 support: %s (%v)", metadata.Body.String(), err)
	}
	prm := call(t, s.ResourceMetadata, "GET", "https://mcp.example.test/.well-known/oauth-protected-resource/mcp/default/", nil)
	if prm.Code != 200 || !strings.Contains(prm.Body.String(), "https://mcp.example.test/mcp/default/") {
		t.Fatal("missing protected resource metadata")
	}
	unknown := call(t, s.ResourceMetadata, "GET", "https://unknown.example.test/.well-known/oauth-protected-resource/mcp/default/", nil)
	if unknown.Code != 404 {
		t.Fatalf("unknown resource returned %d", unknown.Code)
	}
}

func TestOAuthCodeConsentRefreshAndAudience(t *testing.T) {
	s := testServer(t)
	id := registeredClient(t, s)
	verifier := strings.Repeat("a", 43)
	resource := "https://mcp.example.test/mcp/default/"
	redirectURI := "http://localhost:4567/callback"
	query := url.Values{
		"client_id": {id}, "response_type": {"code"}, "redirect_uri": {redirectURI},
		"resource": {resource}, "scope": {scope}, "state": {"client-state-123"},
		"code_challenge": {pkceChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
	query.Set("code_challenge_method", "plain")
	invalid := call(t, s.Authorize, http.MethodGet, s.issuerURL("/oauth/authorize?")+query.Encode(), nil)
	if invalid.Code != http.StatusBadRequest || invalid.Header().Get("Location") != "" || !strings.Contains(invalid.Body.String(), "invalid_request") {
		t.Fatalf("invalid authorization redirected or returned a different error: %d %v %s", invalid.Code, invalid.Header(), invalid.Body.String())
	}
	query.Set("code_challenge_method", "S256")
	start := call(t, s.Authorize, "GET", "https://authenticate.example.test/oauth/authorize?"+query.Encode(), nil)
	if start.Code != 302 {
		t.Fatalf("authorize %d: %s", start.Code, start.Body.String())
	}
	google, err := url.Parse(start.Result().Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := google.Query().Get("state")
	callback := call(t, s.Callback, "GET", "https://authenticate.example.test/auth/callback?state="+url.QueryEscape(state)+"&code=good", nil, cookie(t, start, "-state"))
	if callback.Code != 302 {
		t.Fatalf("Google callback %d", callback.Code)
	}
	consentCookie := cookie(t, callback, "-consent")
	flowCookie := cookie(t, start, "-flow")
	consent := call(t, s.Consent, "GET", callback.Result().Header.Get("Location"), nil, consentCookie, flowCookie)
	if consent.Code != 200 || consent.Header().Get("Referrer-Policy") != "same-origin" ||
		!strings.Contains(consent.Body.String(), "Claude Development") {
		t.Fatal("consent missing")
	}
	for name, want := range map[string]string{
		"Content-Type":            "text/html; charset=utf-8",
		"Cache-Control":           "no-store",
		"Referrer-Policy":         "same-origin",
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' http://localhost:4567; frame-ancestors 'none'",
	} {
		if got := consent.Header().Get(name); got != want {
			t.Errorf("consent header %s = %q, want %q", name, got, want)
		}
	}
	if !strings.Contains(consent.Body.String(), "<!--email_off-->owner@example.test<!--/email_off-->") {
		t.Error("consent account missing Cloudflare markers")
	}
	form := url.Values{"request": {consentCookie.Value}, "approve": {"yes"}}
	consentReq := httptest.NewRequest("POST", "https://authenticate.example.test/oauth/consent", strings.NewReader(form.Encode()))
	consentReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	consentReq.Header.Set("Origin", "https://authenticate.example.test")
	consentReq.AddCookie(consentCookie)
	consentReq.AddCookie(flowCookie)
	approved := httptest.NewRecorder()
	s.Consent(approved, consentReq)
	if approved.Code != 302 || approved.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("consent POST %d: %s", approved.Code, approved.Body.String())
	}
	dest, err := url.Parse(approved.Result().Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if dest.Host != "localhost:4567" || dest.Query().Get("state") != "client-state-123" || dest.Query().Get("iss") != s.issuer.String() {
		t.Fatal("unsafe return redirect")
	}
	code := dest.Query().Get("code")
	tokenForm := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {id}, "redirect_uri": {redirectURI},
		"code": {code}, "code_verifier": {verifier}, "resource": {resource},
	}
	token := call(t, s.Token, "POST", "https://authenticate.example.test/oauth/token", tokenForm)
	if token.Code != 200 {
		t.Fatalf("token exchange %d: %s", token.Code, token.Body.String())
	}
	var credentials struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	if err := json.Unmarshal(token.Body.Bytes(), &credentials); err != nil {
		t.Fatal(err)
	}
	if _, generation, ok := s.verifyRefreshToken(credentials.Refresh); !secret(credentials.Access) || !ok || generation != 1 {
		t.Fatal("invalid issued credentials")
	}
	mcpRequest := httptest.NewRequest("POST", resource, nil)
	mcpRequest.Header.Set("Authorization", "Bearer "+credentials.Access)
	principal, err := s.Authenticate(mcpRequest, s.routes[0])
	if err != nil || principal.Email != "owner@example.test" {
		t.Fatalf("valid token rejected: %v", err)
	}
	if _, err := s.Authenticate(mcpRequest, s.routes[1]); err == nil {
		t.Fatal("cross-resource replay succeeded")
	}
	if replay := call(t, s.Token, "POST", "https://authenticate.example.test/oauth/token", tokenForm); replay.Code == 200 {
		t.Fatal("authorization code replay succeeded")
	}
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {credentials.Refresh}, "resource": {resource}}
	if result := call(t, s.Token, "POST", "https://authenticate.example.test/oauth/token", refreshForm); result.Code != 200 {
		t.Fatalf("refresh failed: %d", result.Code)
	}
	if replay := call(t, s.Token, "POST", "https://authenticate.example.test/oauth/token", refreshForm); replay.Code == 200 {
		t.Fatal("refresh replay succeeded")
	}
}

func (m *memoryState) CreateRegistration(_ context.Context, key string, value []byte, _ time.Duration, limit int) (bool, error) {
	m.Lock()
	defer m.Unlock()
	if m.counts["registrations"] >= limit {
		return false, nil
	}
	if _, exists := m.data[key]; exists {
		return false, errors.New("already exists")
	}
	m.data[key] = append([]byte(nil), value...)
	m.counts["registrations"]++
	return true, nil
}

func (*memoryState) RenewRegistration(context.Context, string, time.Duration) error { return nil }
