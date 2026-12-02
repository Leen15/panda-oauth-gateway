package mcpoauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDCRGlobalLimitAcrossClientIPs(t *testing.T) {
	s := testServer(t)
	s.dcrMaxRegistrations = 1
	registeredClient(t, s)
	req := httptest.NewRequest(http.MethodPost, s.issuerURL("/oauth/register"), strings.NewReader(
		`{"client_name":"Second client","redirect_uris":["https://client.example.test/callback"]}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.99:1234"
	rec := httptest.NewRecorder()
	s.Register(rec, req)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusTooManyRequests || body["error"] != "temporarily_unavailable" || body["client_id"] != nil {
		t.Fatalf("unexpected registration response: %d %s (%v)", rec.Code, rec.Body.String(), err)
	}
}

func TestDCRSharedProxyLeasePool(t *testing.T) {
	s := testServer(t)
	payload := `{"client_name":"Client","redirect_uris":["http://localhost:48400/callback"],"token_endpoint_auth_method":"none"}`
	for i := 0; i < 21; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://authenticate.example.test/oauth/register", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "192.0.2.99:1234"
		rec := httptest.NewRecorder()
		s.Register(rec, req)
		if i < 20 && rec.Code != http.StatusCreated {
			t.Fatalf("registration %d failed: %d %s", i, rec.Code, rec.Body.String())
		}
		if i == 20 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("rate limit not enforced: %d", rec.Code)
		}
	}
}

func TestAllowedClientDomainAndDCRSwitch(t *testing.T) {
	s := testServer(t)
	s.allowedClientDomains = []string{"chatgpt.com", "*.claude.ai"}
	for _, id := range []string{"https://chatgpt.com/client.json", "https://oauth.claude.ai/client.json", "https://client.oauth.claude.ai/client.json"} {
		if !s.allowedCIMDDomain(id) {
			t.Fatalf("allowed client domain rejected: %s", id)
		}
	}
	for _, id := range []string{
		"https://oauth.chatgpt.com/client.json", "https://claude.ai/client.json",
		"https://evilclaude.ai/client.json", "https://evilchatgpt.com/client.json",
		"https://example.org/client.json", "http://chatgpt.com/client.json",
	} {
		if s.allowedCIMDDomain(id) {
			t.Fatalf("disallowed client domain accepted: %s", id)
		}
	}
	s.dcrDisabled = true
	metadata := call(t, s.Metadata, "GET", s.issuerURL("/.well-known/oauth-authorization-server"), nil)
	if strings.Contains(metadata.Body.String(), "registration_endpoint") {
		t.Fatal("metadata advertises DCR while registration is disabled")
	}
	req := httptest.NewRequest(http.MethodPost, "https://authenticate.example.test/oauth/register", strings.NewReader(`{"client_name":"Client"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Register(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DCR remained enabled: %d", rec.Code)
	}
}

func TestCIMDLoopbackRedirectPort(t *testing.T) {
	item := client{ID: "https://client.example.com/metadata.json", RedirectURIs: []string{"http://127.0.0.1/callback?fixed=1"}}
	if !permittedRedirect(item, "http://127.0.0.1:49152/callback?fixed=1") {
		t.Fatal("CIMD loopback redirect with an ephemeral port was rejected")
	}
	for _, redirect := range []string{
		"http://localhost:49152/callback?fixed=1", "http://127.0.0.1:49152/other?fixed=1",
		"http://127.0.0.1:49152/callback?fixed=2", "http://127.0.0.1:0/callback?fixed=1",
		"https://127.0.0.1:49152/callback?fixed=1",
	} {
		if permittedRedirect(item, redirect) {
			t.Fatalf("unregistered redirect accepted: %s", redirect)
		}
	}
	item.ID = "panda_registered"
	if permittedRedirect(item, "http://127.0.0.1:49152/callback?fixed=1") {
		t.Fatal("DCR accepted a different port")
	}
}
