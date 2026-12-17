package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/browser"
	"github.com/Leen15/panda-oauth-gateway/internal/mcpoauth"
	"github.com/Leen15/panda-oauth-gateway/internal/policy"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate/testutil"
)

func TestInternalEndpointsAreScopedToTheirHosts(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	routes := []routing.Route{
		{Host: "app.example.test", PathPrefix: "/", Mode: "browser", Upstream: upstream.URL, AllowedEmails: []string{"owner@example.test"}},
		{Host: "app.example.test", PathPrefix: "/mcp", Mode: "mcp", Upstream: upstream.URL, AllowedEmails: []string{"owner@example.test"}},
	}
	store := &integrationStore{values: make(map[string][]byte)}
	oauth, err := mcpoauth.New(mcpoauth.Config{
		SharedSecret: testMCPSharedSecret,
		Issuer:       "https://auth.example.test", Routes: routes, Store: store, Families: testutil.New(), Provider: integrationGoogle{},
	})
	if err != nil {
		t.Fatal(err)
	}
	login, err := browser.New(browser.Config{
		PublicURL: "https://auth.example.test", Routes: routes, Provider: integrationGoogle{}, Store: store, Limiter: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandlerWithOptions(store, Options{
		Routes: routes, MCP: oauth, PublicScheme: "https",
		Authenticator: fakeAuthenticator{principal: policy.Principal{Email: "owner@example.test", Kind: "browser"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		method, address string
		status          int
	}{
		{"GET", "http://localhost:8080/readyz", http.StatusOK},
		{"GET", "https://app.example.test/readyz", http.StatusNoContent},
		{"GET", "https://app.example.test/auth/login", http.StatusNoContent},
		{"POST", "https://app.example.test/oauth/token", http.StatusNoContent},
		{"GET", "https://app.example.test/.well-known/oauth-authorization-server", http.StatusNoContent},
		{"GET", "https://app.example.test/.well-known/oauth-protected-resource/mcp", http.StatusOK},
		{"GET", "https://app.example.test/.well-known/oauth-protected-resource/other", http.StatusNoContent},
		{"GET", "https://auth.example.test/.well-known/oauth-authorization-server", http.StatusOK},
		{"GET", "https://auth.example.test/oauth/token", http.StatusMethodNotAllowed},
		{"GET", "https://app.example.test/.panda/unknown", http.StatusNotFound},
		{"POST", "https://app.example.test/MCP", http.StatusNotFound},
		{"POST", "https://app.example.test/mcp", http.StatusUnauthorized},
	} {
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, httptest.NewRequest(item.method, item.address, nil))
		if result.Code != item.status {
			t.Errorf("%s %s: got %d, want %d", item.method, item.address, result.Code, item.status)
		}
	}
	withLogin, err := NewHandlerWithOptions(store, Options{Routes: routes, MCP: oauth, Browser: login, PublicScheme: "https"})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/oauth/token", "/oauth/register", "/oauth/consent", "/logout", "/mcp", "/upload"} {
		for _, host := range []string{"auth.example.test", "app.example.test"} {
			t.Run(host+path, func(t *testing.T) {
				recorded := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				before := time.Now()
				withLogin.ServeHTTP(recorded, httptest.NewRequest(http.MethodPost, "https://"+host+path, nil))
				want := host == "auth.example.test" && path != "/mcp" && path != "/upload"
				if want && (recorded.deadline.Before(before.Add(authBodyReadTimeout)) || recorded.deadline.After(time.Now().Add(authBodyReadTimeout))) {
					t.Errorf("expected a %s read deadline, got %v", authBodyReadTimeout, recorded.deadline)
				}
				if !want && !recorded.deadline.IsZero() {
					t.Errorf("unexpected read deadline %v", recorded.deadline)
				}
			})
		}
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (r *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	r.deadline = deadline
	return nil
}
