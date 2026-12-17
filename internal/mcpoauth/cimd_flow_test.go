package mcpoauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCIMDAuthorizationCodeAndRefresh(t *testing.T) {
	var fetches atomic.Int32
	fetcher := cimdTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(testCIMDJSON))
	})
	server := testServer(t)
	server.cimd = fetcher
	metadata := call(t, server.Metadata, http.MethodGet, "https://authenticate.example.test/.well-known/oauth-authorization-server", nil)
	if metadata.Code != http.StatusOK || !strings.Contains(metadata.Body.String(), `"client_id_metadata_document_supported":true`) ||
		!strings.Contains(metadata.Body.String(), "registration_endpoint") {
		t.Fatalf("CIMD/DCR discovery incorrect: %s", metadata.Body.String())
	}
	verifier := strings.Repeat("a", 43)
	resource := "https://mcp.example.test/mcp/default/"
	query := url.Values{
		"client_id": {testCIMDID}, "response_type": {"code"}, "redirect_uri": {testCIMDRedirect},
		"resource": {resource}, "scope": {scope}, "state": {"cimd-state-12345"},
		"code_challenge": {pkceChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
	start := call(t, server.Authorize, http.MethodGet, "https://authenticate.example.test/oauth/authorize?"+query.Encode(), nil)
	if start.Code != http.StatusFound {
		t.Fatalf("CIMD authorize %d: %s", start.Code, start.Body.String())
	}
	google, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	callback := call(t, server.Callback, http.MethodGet,
		"https://authenticate.example.test/auth/callback?state="+url.QueryEscape(google.Query().Get("state"))+"&code=good",
		nil, cookie(t, start, "-state"))
	if callback.Code != http.StatusFound {
		t.Fatalf("callback failed: %d", callback.Code)
	}
	consentCookie := cookie(t, callback, "-consent")
	flowCookie := cookie(t, start, "-flow")
	consent := call(t, server.Consent, http.MethodGet, callback.Header().Get("Location"), nil, consentCookie, flowCookie)
	if consent.Code != http.StatusOK || !strings.Contains(consent.Body.String(), "Remote MCP Client") ||
		!strings.Contains(consent.Body.String(), testCIMDRedirect) {
		t.Fatalf("consent missing name or redirect: %d %s", consent.Code, consent.Body.String())
	}
	approval := url.Values{"request": {consentCookie.Value}, "approve": {"yes"}}
	request := httptest.NewRequest(http.MethodPost, "https://authenticate.example.test/oauth/consent",
		strings.NewReader(approval.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://authenticate.example.test")
	request.AddCookie(consentCookie)
	request.AddCookie(flowCookie)
	approved := httptest.NewRecorder()
	server.Consent(approved, request)
	if approved.Code != http.StatusFound {
		t.Fatalf("CIMD approval failed: %d %s", approved.Code, approved.Body.String())
	}
	redirected, err := url.Parse(approved.Header().Get("Location"))
	if err != nil || redirected.Host != "127.0.0.1:4567" || redirected.Query().Get("state") != "cimd-state-12345" {
		t.Fatalf("unsafe CIMD callback: %s %v", approved.Header().Get("Location"), err)
	}
	code := redirected.Query().Get("code")
	if !secret(code) {
		t.Fatal("missing authorization code")
	}
	beforeToken := fetches.Load()
	// An assertion cannot replace the verifier even with a valid bound code.
	assertionOnly := call(t, server.Token, http.MethodPost, "https://authenticate.example.test/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "client_id": {testCIMDID},
		"code": {code}, "redirect_uri": {testCIMDRedirect}, "resource": {resource},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {"synthetic.invalid.assertion"},
	})
	if assertionOnly.Code != http.StatusBadRequest || !strings.Contains(assertionOnly.Body.String(), `"invalid_grant"`) {
		t.Fatalf("assertion replaced PKCE: %d %s", assertionOnly.Code, assertionOnly.Body.String())
	}
	token := call(t, server.Token, http.MethodPost, "https://authenticate.example.test/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "client_id": {testCIMDID},
		"code": {code}, "code_verifier": {verifier},
		"redirect_uri": {testCIMDRedirect}, "resource": {resource},
	})
	if token.Code != http.StatusOK {
		t.Fatalf("CIMD code exchange failed: %d %s", token.Code, token.Body.String())
	}
	var issued struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	if err := json.Unmarshal(token.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	_, generation, validRefresh := server.verifyRefreshToken(issued.Refresh)
	if !secret(issued.Access) || !validRefresh || generation != 1 {
		t.Fatalf("invalid CIMD tokens: %+v err=%v", issued, err)
	}
	assertionRefresh := call(t, server.Token, http.MethodPost, "https://authenticate.example.test/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "client_id": {testCIMDID}, "resource": {resource},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {"synthetic.invalid.assertion"},
	})
	if assertionRefresh.Code != http.StatusBadRequest || !strings.Contains(assertionRefresh.Body.String(), `"invalid_grant"`) {
		t.Fatalf("assertion replaced refresh token: %d %s", assertionRefresh.Code, assertionRefresh.Body.String())
	}
	refresh := call(t, server.Token, http.MethodPost, "https://authenticate.example.test/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "client_id": {testCIMDID},
		"refresh_token": {issued.Refresh}, "resource": {resource},
	})
	if refresh.Code != http.StatusOK {
		t.Fatalf("CIMD refresh failed: %d %s", refresh.Code, refresh.Body.String())
	}
	if fetches.Load() != beforeToken {
		t.Fatal("token endpoint fetched client-controlled CIMD URL unnecessarily")
	}
}

func TestCIMDDeniesUnregisteredRedirectBeforeGoogle(t *testing.T) {
	fetcher := cimdTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(testCIMDJSON))
	})
	server := testServer(t)
	server.cimd = fetcher
	query := url.Values{
		"client_id": {testCIMDID}, "response_type": {"code"},
		"redirect_uri": {"http://localhost:9999/evil"},
	}
	result := call(t, server.Authorize, http.MethodGet, "https://authenticate.example.test/oauth/authorize?"+query.Encode(), nil)
	if result.Code != http.StatusBadRequest {
		t.Fatalf("CIMD unregistered redirect accepted: %d %s", result.Code, result.Body.String())
	}
}

func TestCIMDChangedRedirectDeniedAtConsent(t *testing.T) {
	var metadata atomic.Value
	metadata.Store(testCIMDJSON)
	fetcher := cimdTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(metadata.Load().(string)))
	})
	server := testServer(t)
	server.cimd = fetcher
	verifier := strings.Repeat("b", 43)
	query := url.Values{
		"client_id": {testCIMDID}, "response_type": {"code"},
		"redirect_uri": {testCIMDRedirect}, "resource": {"https://mcp.example.test/mcp/default/"},
		"state": {"state-123456"}, "code_challenge": {pkceChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	start := call(t, server.Authorize, http.MethodGet, "https://authenticate.example.test/oauth/authorize?"+query.Encode(), nil)
	if start.Code != http.StatusFound {
		t.Fatal("initial CIMD authorization failed")
	}
	google, _ := url.Parse(start.Header().Get("Location"))
	callback := call(t, server.Callback, http.MethodGet,
		"https://authenticate.example.test/auth/callback?state="+url.QueryEscape(google.Query().Get("state"))+"&code=good",
		nil, cookie(t, start, "-state"))
	if callback.Code != http.StatusFound {
		t.Fatalf("callback failure %d", callback.Code)
	}
	metadata.Store(strings.Replace(testCIMDJSON, testCIMDRedirect, "http://localhost:7777/callback", 1))
	result := call(t, server.Consent, http.MethodGet, callback.Header().Get("Location"), nil,
		cookie(t, callback, "-consent"), cookie(t, start, "-flow"))
	if result.Code != http.StatusBadRequest {
		t.Fatalf("revoked metadata redirect not rejected: %d %s", result.Code, result.Body.String())
	}
}

func TestTokenRejectsUnsupportedGrantTypes(t *testing.T) {
	for _, grantType := range []string{"urn:ietf:params:oauth:grant-type:jwt-bearer", "client_credentials", "password", ""} {
		t.Run(grantType, func(t *testing.T) {
			server := testServer(t)
			form := url.Values{
				"client_id":  {"https://claude.ai/oauth/mcp-oauth-client-metadata"},
				"grant_type": {grantType},
			}
			response := call(t, server.Token, http.MethodPost, "https://authenticate.example.test/oauth/token", form)
			var body struct {
				Error        string `json:"error"`
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusBadRequest || body.Error != "unsupported_grant_type" || body.AccessToken != "" || body.RefreshToken != "" {
				t.Fatalf("unsupported grant accepted or wrong error: status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}
