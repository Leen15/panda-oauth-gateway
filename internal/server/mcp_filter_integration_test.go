package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/Leen15/panda-oauth-gateway/internal/mcpoauth"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate/testutil"
)

type integrationStore struct {
	sync.Mutex
	values  map[string][]byte
	counts  map[string]int
	indexes map[string]map[string]bool
}

const testMCPSharedSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func (m *integrationStore) Allow(_ context.Context, key string, limit int, _ time.Duration) (bool, error) {
	m.Lock()
	defer m.Unlock()
	if m.counts == nil {
		m.counts = make(map[string]int)
	}
	m.counts[key]++
	return m.counts[key] <= limit, nil
}

func (m *integrationStore) Put(_ context.Context, key string, value []byte, _ time.Duration) error {
	m.Lock()
	defer m.Unlock()
	if _, found := m.values[key]; found {
		return errors.New("duplicate key")
	}
	m.values[key] = append([]byte(nil), value...)
	return nil
}
func (m *integrationStore) Take(_ context.Context, key string) ([]byte, error) {
	m.Lock()
	defer m.Unlock()
	value := append([]byte(nil), m.values[key]...)
	delete(m.values, key)
	return value, nil
}
func (m *integrationStore) Read(_ context.Context, key string) ([]byte, error) {
	m.Lock()
	defer m.Unlock()
	return append([]byte(nil), m.values[key]...), nil
}
func (m *integrationStore) Remove(_ context.Context, key string) error {
	m.Lock()
	defer m.Unlock()
	delete(m.values, key)
	return nil
}
func (m *integrationStore) Ping(context.Context) error { return nil }

func (m *integrationStore) CreateBrowserSession(_ context.Context, key, index string, value []byte, _ time.Duration, parent string) error {
	m.Lock()
	defer m.Unlock()
	if parent != "" && (len(m.values[parent]) == 0 || !m.indexes[index][parent]) {
		return errors.New("revoked parent")
	}
	if m.indexes == nil {
		m.indexes = map[string]map[string]bool{}
	}
	if m.indexes[index] == nil {
		m.indexes[index] = map[string]bool{}
	}
	if len(m.values[key]) != 0 {
		return errors.New("duplicate session")
	}
	m.values[key] = append([]byte(nil), value...)
	m.indexes[index][key] = true
	return nil
}
func (m *integrationStore) RenewBrowserSession(_ context.Context, key, index string, _, _ time.Duration) (int, error) {
	m.Lock()
	defer m.Unlock()
	if len(m.values[key]) == 0 || !m.indexes[index][key] {
		return -1, nil
	}
	return 0, nil
}
func (m *integrationStore) RevokeBrowserSessions(_ context.Context, key, index string) (bool, error) {
	m.Lock()
	defer m.Unlock()
	if len(m.values[key]) == 0 || !m.indexes[index][key] {
		return false, nil
	}
	for member := range m.indexes[index] {
		delete(m.values, member)
	}
	delete(m.indexes, index)
	return true, nil
}

type integrationGoogle struct{}

func (integrationGoogle) AuthCodeURL(state, _, _ string) string {
	return "https://accounts.google.test/authorize?state=" + url.QueryEscape(state)
}
func (integrationGoogle) Exchange(_ context.Context, code, verifier, nonce string) (browser.Identity, error) {
	if code != "good" || verifier == "" || nonce == "" {
		return browser.Identity{}, errors.New("invalid fake Google exchange")
	}
	return browser.Identity{Subject: "google-user", Email: "owner@example.test"}, nil
}

func integrationRequest(handler http.Handler, method, address, body, contentType string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, address, strings.NewReader(body))
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	for _, value := range cookies {
		if value != nil {
			request.AddCookie(value)
		}
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}
func integrationCookie(rec *httptest.ResponseRecorder, suffix string) *http.Cookie {
	for _, value := range rec.Result().Cookies() {
		if strings.HasSuffix(value.Name, suffix) && value.MaxAge >= 0 {
			return value
		}
	}
	return nil
}

func TestMCPAuthenticationAndToolEnforcement(t *testing.T) {
	calls := 0
	observedJWT := ""
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "" {
			t.Error("gateway bearer token leaked upstream")
		}
		if r.Header.Get("X-Gateway-Identity") != "" {
			t.Error("unexpected default identity header")
		}
		observedJWT = r.Header.Get("X-Pomerium-Jwt-Assertion")
		if observedJWT == "" || observedJWT == "forged-identity" {
			t.Error("ES256 identity JWT was not generated for MCP request")
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer upstream.Close()
	resource := "https://mcp.example.test/mcp/default/"
	route := routing.Route{
		Host: "mcp.example.test", PathPrefix: "/mcp/default/",
		Mode: "mcp", Upstream: upstream.URL,
		AllowedEmails:    []string{"owner@example.test"},
		MCPDeniedTools:   []string{"delete_all_records", "purge_data"},
		IdentityAudience: "mcp.example.test", IdentityIssuer: "mcp.example.test",
		IdentityHeader: "X-Pomerium-Jwt-Assertion", IdentityAlgorithm: "ES256",
	}
	store := &integrationStore{values: map[string][]byte{}}
	provider := integrationGoogle{}
	families := testutil.New()
	browserAuth, err := browser.New(browser.Config{
		PublicURL: "https://authenticate.example.test",
		Routes:    []routing.Route{route}, Provider: provider, Store: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	mcpAuth, err := mcpoauth.New(mcpoauth.Config{
		SharedSecret: testMCPSharedSecret,
		Issuer:       "https://authenticate.example.test",
		Routes:       []routing.Route{route}, Provider: provider, Store: store, Families: families,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandlerWithOptions(store, Options{
		Routes: []routing.Route{route}, Browser: browserAuth,
		MCP: mcpAuth, PublicScheme: "https", IdentityES256: compatibilitySigner(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	unauthenticated := integrationRequest(handler, "POST", resource,
		`{"jsonrpc":"2.0","method":"tools/list"}`, "application/json")
	if unauthenticated.Code != 401 || calls != 0 {
		t.Fatalf("unauthenticated MCP request reached backend: %d, calls %d", unauthenticated.Code, calls)
	}

	registered := integrationRequest(handler, "POST", "https://authenticate.example.test/oauth/register",
		`{"client_name":"Integration Test","redirect_uris":["http://localhost:48080/callback"],"token_endpoint_auth_method":"none"}`,
		"application/json")
	if registered.Code != 201 {
		t.Fatalf("DCR %d: %s", registered.Code, registered.Body.String())
	}
	var client struct {
		ID string `json:"client_id"`
	}
	if err := json.Unmarshal(registered.Body.Bytes(), &client); err != nil {
		t.Fatal(err)
	}
	verifier := strings.Repeat("a", 43)
	digest := sha256.Sum256([]byte(verifier))
	authorize := url.Values{
		"client_id": {client.ID}, "response_type": {"code"},
		"redirect_uri": {"http://localhost:48080/callback"},
		"resource":     {resource}, "scope": {"mcp:tools"},
		"state":                 {"client-state-12345"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"},
	}
	begin := integrationRequest(handler, "GET",
		"https://authenticate.example.test/oauth/authorize?"+authorize.Encode(), "", "")
	if begin.Code != 302 {
		t.Fatalf("authorize %d: %s", begin.Code, begin.Body.String())
	}
	googleURL, err := url.Parse(begin.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	stateCookie := integrationCookie(begin, "-state")
	callback := integrationRequest(handler, "GET",
		"https://authenticate.example.test/auth/callback?state="+url.QueryEscape(googleURL.Query().Get("state"))+"&code=good",
		"", "", stateCookie)
	if callback.Code != 302 {
		t.Fatalf("callback %d: %s", callback.Code, callback.Body.String())
	}
	consentCookie := integrationCookie(callback, "-consent")
	flowCookie := integrationCookie(begin, "-flow")
	if consentCookie == nil || flowCookie == nil {
		t.Fatal("missing OAuth flow cookies")
	}
	consent := integrationRequest(handler, "GET", callback.Header().Get("Location"), "", "",
		consentCookie, flowCookie)
	if consent.Code != 200 {
		t.Fatalf("consent GET %d", consent.Code)
	}
	approval := url.Values{"request": {consentCookie.Value}, "approve": {"yes"}}
	request := httptest.NewRequest("POST", "https://authenticate.example.test/oauth/consent",
		strings.NewReader(approval.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://authenticate.example.test")
	request.AddCookie(consentCookie)
	request.AddCookie(flowCookie)
	approved := httptest.NewRecorder()
	handler.ServeHTTP(approved, request)
	if approved.Code != 302 {
		t.Fatalf("consent POST %d: %s", approved.Code, approved.Body.String())
	}
	redirect, err := url.Parse(approved.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {client.ID},
		"redirect_uri": {"http://localhost:48080/callback"},
		"code":         {redirect.Query().Get("code")}, "code_verifier": {verifier},
		"resource": {resource},
	}
	result := integrationRequest(handler, "POST", "https://authenticate.example.test/oauth/token",
		form.Encode(), "application/x-www-form-urlencoded")
	if result.Code != 200 {
		t.Fatalf("token %d: %s", result.Code, result.Body.String())
	}
	var credentials struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal(result.Body.Bytes(), &credentials); err != nil || credentials.Token == "" {
		t.Fatal("missing OAuth bearer token")
	}
	protected := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", resource, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+credentials.Token)
		req.Header.Set("X-Pomerium-Jwt-Assertion", "forged-identity")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	denied := protected(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"purge_data"}}`)
	if denied.Code != 403 || calls != 0 {
		t.Fatalf("blocked tool reached upstream: status=%d calls=%d", denied.Code, calls)
	}
	safe := protected(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"recall","arguments":{}}}`)
	if safe.Code != 202 || calls != 1 {
		t.Fatalf("allowed tool not proxied: status=%d calls=%d", safe.Code, calls)
	}
	parts := strings.Split(observedJWT, ".")
	if len(parts) != 3 {
		t.Fatal("missing signed identity JWT on MCP")
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		Algorithm string `json:"alg"`
	}
	if json.Unmarshal(rawHeader, &header) != nil || header.Algorithm != "ES256" {
		t.Fatal("incompatible MCP identity algorithm")
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Issuer   string `json:"iss"`
		Audience string `json:"aud"`
		Email    string `json:"email"`
	}
	if json.Unmarshal(rawClaims, &claims) != nil || claims.Issuer != "mcp.example.test" ||
		claims.Audience != "mcp.example.test" || claims.Email != "owner@example.test" {
		t.Fatalf("incorrect MCP identity claims: %+v", claims)
	}
	batch := protected(`[{"jsonrpc":"2.0","method":"tools/list"},{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete_all_records"}}]`)
	if batch.Code != 403 || calls != 1 {
		t.Fatalf("mixed batch was forwarded: status=%d calls=%d", batch.Code, calls)
	}
}

func (m *integrationStore) CreateRegistration(ctx context.Context, key string, value []byte, ttl time.Duration, _ int) (bool, error) {
	err := m.Put(ctx, key, value, ttl)
	return err == nil, err
}

func (*integrationStore) RenewRegistration(context.Context, string, time.Duration) error { return nil }
