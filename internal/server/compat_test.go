package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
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

func compatibilitySigner(t *testing.T) *identity.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := identity.New("https://authenticate.example.test", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestPublicHealthExactPathAndMethodOnly(t *testing.T) {
	hits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.WriteHeader(http.StatusNoContent) }))
	defer upstream.Close()
	routes := []routing.Route{{Host: "app.example.test", PathPrefix: "/api/health", Upstream: upstream.URL, Mode: "public_health"}}
	handler, err := NewHandlerWithOptions(fakeStorage{}, Options{Routes: routes, PublicScheme: "https"})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		method, path string
		expected     int
	}{
		{"GET", "/api/health", 204},
		{"HEAD", "/api/health", 204},
		{"POST", "/api/health", 405},
		{"GET", "/api/health/secret", 404},
		{"GET", "/api/health?leak=true", 400},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(item.method, "https://app.example.test"+item.path, nil))
		if rec.Code != item.expected {
			t.Fatalf("%s %s got %d expected %d", item.method, item.path, rec.Code, item.expected)
		}
	}
	if hits != 2 {
		t.Fatalf("public route proxied unexpected requests: %d", hits)
	}
}

func TestConfigurablePomeriumHeaderIsReissued(t *testing.T) {
	observed := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Gateway-Identity") != "" {
			t.Error("unexpected default identity header")
		}
		observed <- r.Header.Get("X-Pomerium-Jwt-Assertion")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	route := routing.Route{
		Host: "app.example.test", PathPrefix: "/", Upstream: upstream.URL, Mode: "browser",
		AllowedEmails: []string{"owner@example.test"}, IdentityAudience: "app.example.test",
		IdentityIssuer: "app.example.test", IdentityHeader: "X-Pomerium-Jwt-Assertion", IdentityAlgorithm: "ES256",
	}
	handler, err := NewHandlerWithOptions(fakeStorage{}, Options{
		Routes: []routing.Route{route, {
			Host: "other.example.test", PathPrefix: "/", Upstream: upstream.URL, Mode: "browser",
			AllowedEmails: []string{"owner@example.test"},
		}}, PublicScheme: "https", IdentityES256: compatibilitySigner(t),
		IdentityES256JWKSPath: "/.well-known/pomerium/jwks.json",
		Authenticator:         fakeAuthenticator{principal: policy.Principal{Kind: "browser", Subject: "google-sub", Email: "owner@example.test"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "https://app.example.test/dashboard", nil)
	req.Header.Set("X-Pomerium-Jwt-Assertion", "spoofed-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("proxy returned %d", rec.Code)
	}
	token := <-observed
	if token == "spoofed-token" || token == "" {
		t.Fatal("signed header was not injected")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("invalid JWT compact form")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(raw, &header) != nil || header.Alg != "ES256" {
		t.Fatal("missing ES256 algorithm")
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims identity.Claims
	if json.Unmarshal(claimsBytes, &claims) != nil || claims.Issuer != "app.example.test" || claims.Audience != "app.example.test" {
		t.Fatalf("unexpected JWT claims: %+v", claims)
	}
	jwks := httptest.NewRecorder()
	handler.ServeHTTP(jwks, httptest.NewRequest("GET", "https://authenticate.example.test/.well-known/pomerium/jwks.json", nil))
	if jwks.Code != http.StatusOK || !strings.Contains(jwks.Body.String(), `"ES256"`) {
		t.Fatalf("missing Pomerium-compatible JWKS: %d %s", jwks.Code, jwks.Body.String())
	}

	other := httptest.NewRequest("GET", "https://other.example.test/dashboard", nil)
	other.Header.Set("X-Pomerium-Jwt-Assertion", "spoofed-token")
	otherResponse := httptest.NewRecorder()
	handler.ServeHTTP(otherResponse, other)
	if otherResponse.Code != http.StatusNoContent {
		t.Fatalf("second route returned %d", otherResponse.Code)
	}
	if value := <-observed; value != "" {
		t.Fatal("a configured assertion header leaked through another route")
	}
}

func TestES256JWKSPathIsOptInAndIssuerScoped(t *testing.T) {
	options := Options{PublicScheme: "https", IdentityES256: compatibilitySigner(t)}
	for _, invalid := range []string{"/.well-known/jwks.json", "/.well-known/{alias}/jwks.json", "/.well-known/oauth-protected-resource/jwks.json", "/oauth/token"} {
		options.IdentityES256JWKSPath = invalid
		if _, err := NewHandlerWithOptions(fakeStorage{}, options); err == nil {
			t.Errorf("accepted invalid JWKS path %q", invalid)
		}
	}
	const alias = "/.well-known/custom/jwks.json"
	for _, path := range []string{"", alias} {
		options.IdentityES256JWKSPath = path
		handler, err := NewHandlerWithOptions(fakeStorage{}, options)
		if err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"authenticate.example.test", "other.example.test"} {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest("GET", "https://"+host+alias, nil))
			wantJWKS := host == "authenticate.example.test" && path == alias
			if (rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), `"ES256"`)) != wantJWKS {
				t.Fatalf("host %s alias %q returned %d: %s", host, path, rec.Code, rec.Body.String())
			}
		}
	}
}
