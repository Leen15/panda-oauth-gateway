package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Leen15/panda-oauth-gateway/internal/identity"
	"github.com/Leen15/panda-oauth-gateway/internal/policy"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

func signingIdentity(t *testing.T) *identity.Signer {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := identity.New("https://auth.example.test", pem.EncodeToMemory(&pem.Block{
		Type: "PRIVATE KEY", Bytes: der,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestDownstreamIdentityJWTIsSignedAndAudienceBound(t *testing.T) {
	tokens := make(chan string, 4)
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Pomerium-Jwt-Assertion") != "" ||
			r.Header.Get("X-Auth-Request-Email") != "" {
			t.Error("spoofed identity headers reached downstream")
		}
		tokens <- r.Header.Get("X-Gateway-Identity")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer back.Close()

	routes := []routing.Route{
		{
			Host: "app.example.test", PathPrefix: "/",
			Upstream: back.URL, Mode: "browser",
			AllowedEmails:    []string{"owner@example.test"},
			IdentityAudience: "urn:example:app",
		},
		{
			Host: "reports.example.test", PathPrefix: "/",
			Upstream: back.URL, Mode: "browser",
			AllowedEmails:    []string{"owner@example.test"},
			IdentityAudience: "urn:example:reports",
		},
		{
			Host: "static.example.test", PathPrefix: "/",
			Upstream: back.URL, Mode: "browser",
			AllowedEmails: []string{"owner@example.test"},
		},
	}
	signer := signingIdentity(t)
	handler, err := NewHandlerWithOptions(fakeStorage{}, Options{
		Routes: routes, PublicScheme: "https", Identity: signer,
		StripIdentityHeaders: []string{"X-Pomerium-Jwt-Assertion"},
		Authenticator: fakeAuthenticator{principal: policy.Principal{
			Subject: "google-stable-123", Email: "owner@example.test", Kind: "browser",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewRecorder()
	handler.ServeHTTP(jwks, httptest.NewRequest(http.MethodGet,
		"https://auth.example.test/.well-known/jwks.json", nil))
	if jwks.Code != http.StatusOK {
		t.Fatalf("JWKS returned %d", jwks.Code)
	}
	var document struct {
		Keys []struct {
			X         string `json:"x"`
			KeyID     string `json:"kid"`
			Algorithm string `json:"alg"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwks.Body.Bytes(), &document); err != nil || len(document.Keys) != 1 {
		t.Fatalf("invalid JWKS: %v", err)
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(document.Keys[0].X)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ host, audience string }{
		{"app.example.test", "urn:example:app"},
		{"reports.example.test", "urn:example:reports"},
		{"static.example.test", ""},
	} {
		request := httptest.NewRequest(http.MethodGet, "https://"+item.host+"/dashboard", nil)
		request.Header.Set("X-Gateway-Identity", "forged-token")
		request.Header.Set("X-Pomerium-Jwt-Assertion", "forged-legacy-token")
		request.Header.Set("X-Auth-Request-Email", "attacker@example.test")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("%s returned %d: %s", item.host, recorder.Code, recorder.Body.String())
		}
		token := <-tokens
		if item.audience == "" {
			if token != "" {
				t.Fatal("JWT leaked to route without identity_audience")
			}
			continue
		}
		if token == "" || token == "forged-token" {
			t.Fatalf("route %s lacked gateway-issued JWT", item.host)
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			t.Fatalf("malformed JWT: %q", token)
		}
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || !ed25519.Verify(ed25519.PublicKey(publicKey),
			[]byte(parts[0]+"."+parts[1]), signature) {
			t.Fatalf("signature invalid for %s: %v", item.host, err)
		}
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var claims identity.Claims
		if err := json.Unmarshal(raw, &claims); err != nil {
			t.Fatal(err)
		}
		if claims.Audience != item.audience || claims.Issuer != "https://auth.example.test" ||
			claims.Subject != "google-stable-123" || claims.Email != "owner@example.test" ||
			claims.ExpiresAt-claims.IssuedAt != 120 {
			t.Fatalf("incorrect claims on route %s: %+v", item.host, claims)
		}
	}

	unknownHost := httptest.NewRecorder()
	handler.ServeHTTP(unknownHost, httptest.NewRequest(http.MethodGet,
		"https://app.example.test/.well-known/jwks.json", nil))
	if unknownHost.Code != http.StatusNoContent {
		t.Fatalf("non-issuer JWKS path should reach the application: %d", unknownHost.Code)
	}
}

func TestIdentityRouteFailsClosedWithoutSigningKey(t *testing.T) {
	route := routing.Route{
		Host: "app.example.test", PathPrefix: "/", Upstream: "http://localhost:8081",
		Mode: "browser", AllowedEmails: []string{"owner@example.test"},
		IdentityAudience: "urn:example:app",
	}
	if _, err := NewHandlerWithOptions(fakeStorage{}, Options{
		Routes: []routing.Route{route}, PublicScheme: "https",
	}); err == nil {
		t.Fatal("route requiring identity signing key started without signer")
	}

	calls := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	route.Upstream = upstream.URL
	handler, err := NewHandlerWithOptions(fakeStorage{}, Options{
		Routes: []routing.Route{route}, PublicScheme: "https",
		Identity: signingIdentity(t),
		Authenticator: fakeAuthenticator{principal: policy.Principal{
			Email: "owner@example.test", Kind: "browser",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet,
		"https://app.example.test/", nil))
	if recorder.Code != http.StatusServiceUnavailable || calls != 0 {
		t.Fatalf("missing verified subject did not fail closed: code=%d calls=%d", recorder.Code, calls)
	}
}
