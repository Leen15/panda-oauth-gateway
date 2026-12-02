package mcpoauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const strictConsentCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"

func TestConsentRedirectOrigin(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"http://localhost:49152/callback?fixed=1", "http://localhost:49152"},
		{"https://client.example.test/callback?next=https://other.example.test", "https://client.example.test"},
		{"https://Client.example.test:8443/callback", "https://Client.example.test:8443"},
		{"http://[::1]:49152/callback", "http://[::1]:49152"},
		{"https://client.example.test/callback?x=;form-action *", "https://client.example.test"},
		{"https://client.example.test;form-action/callback", ""},
		{"https://client.example.test,evil.example.test/callback", ""},
		{"https://client.example.test'unsafe-inline'/callback", ""},
		{"https://client.example.test\"/callback", ""},
		{"https://client.example.test /callback", ""},
		{"https://client.example.test\t/callback", ""},
		{"https://client.example.test\r\nX-Injected: yes/callback", ""},
		{"https://client.example.test%3B/callback", ""},
		{"https://*.example.test/callback", ""},
		{"https://user:password@client.example.test/callback", ""},
		{"javascript:alert(1)", ""},
		{"ftp://client.example.test/callback", ""},
		{"//client.example.test/callback", ""},
		{"https:///callback", ""},
		{"https://client.example.test:/callback", ""},
		{"https://client.example.test:65536/callback", ""},
		{"https://client.example.test:0/callback", ""},
		{"https://[::1%25eth0]/callback", ""},
		{"https://[not-an-ip]/callback", ""},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			if got := consentRedirectOrigin(tc.raw); got != tc.want {
				t.Errorf("origin = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestConsentCSPRedirectOrigin(t *testing.T) {
	for _, redirect := range []string{"http://localhost:49152/callback?fixed=1", "https://client.example.test:8443/callback?fixed=1"} {
		for _, decision := range []string{"yes", "no"} {
			t.Run(redirect+"/"+decision, func(t *testing.T) {
				s := testServer(t)
				id := "panda_" + strings.Repeat("a", 43)
				requestID, flow := strings.Repeat("b", 43), strings.Repeat("c", 43)
				for key, value := range map[string]any{
					"client:" + id:         client{ID: id, Name: "CSP test client", RedirectURIs: []string{redirect}},
					"consent:" + requestID: approval{Grant: grant{ClientID: id, RedirectURI: redirect, Resource: "https://mcp.example.test/mcp/default/", Email: "owner@example.test"}, Flow: flow, State: "client-state-123"},
				} {
					if err := s.put(context.Background(), key, value, flowTTL); err != nil {
						t.Fatal(err)
					}
				}
				cookies := []*http.Cookie{{Name: "__Host-panda-mcp-consent", Value: requestID}, {Name: "__Host-panda-mcp-flow", Value: flow}}
				get := call(t, s.Consent, http.MethodGet, s.issuerURL("/oauth/consent?request="+requestID), nil, cookies...)
				want := strings.Replace(strictConsentCSP, "form-action 'self'", "form-action 'self' "+consentRedirectOrigin(redirect), 1)
				if get.Code != http.StatusOK || get.Header().Get("Content-Security-Policy") != want {
					t.Fatalf("GET status=%d CSP=%q", get.Code, get.Header().Get("Content-Security-Policy"))
				}
				form := url.Values{"request": {requestID}, "approve": {decision}}
				post := httptest.NewRequest(http.MethodPost, s.issuerURL("/oauth/consent"), strings.NewReader(form.Encode()))
				post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				post.Header.Set("Origin", s.issuer.String())
				for _, cookie := range cookies {
					post.AddCookie(cookie)
				}
				result := httptest.NewRecorder()
				s.Consent(result, post)
				if result.Code != http.StatusFound || result.Header().Get("Content-Security-Policy") != strictConsentCSP {
					t.Fatalf("POST status=%d CSP=%q", result.Code, result.Header().Get("Content-Security-Policy"))
				}
				dest, err := url.Parse(result.Header().Get("Location"))
				if err != nil {
					t.Fatal(err)
				}
				q := dest.Query()
				if q.Get("iss") != s.issuer.String() || q.Get("state") != "client-state-123" || q.Get("fixed") != "1" {
					t.Fatalf("incorrect authorization response parameters: %v", q)
				}
				if decision == "no" && (q.Get("error") != "access_denied" || q.Has("code")) {
					t.Fatalf("incorrect consent denial: %v", q)
				}
			})
		}
	}
}

func TestConsentCSPErrorsRemainStrict(t *testing.T) {
	s := testServer(t)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		result := call(t, s.Consent, method, s.issuerURL("/oauth/consent"), nil)
		if result.Code < 400 || result.Header().Get("Content-Security-Policy") != strictConsentCSP {
			t.Fatalf("%s status=%d CSP=%q", method, result.Code, result.Header().Get("Content-Security-Policy"))
		}
	}
}
