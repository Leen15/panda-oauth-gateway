package browser

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func TestGoogleExchangeVerifiesRS256WithRemoteJWKS(t *testing.T) {
	const issuer = "https://accounts.google.com"
	const clientID = "test-client"
	const nonce = "test-nonce"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	claims, err := json.Marshal(map[string]any{
		"iss": issuer, "aud": clientID, "sub": "google-user", "exp": time.Now().Add(time.Minute).Unix(),
		"nonce": nonce, "email": "User@example.test", "email_verified": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	unsigned := encode([]byte(`{"alg":"RS256","kid":"test-key"}`)) + "." + encode(claims)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("code_verifier") != "test-verifier" {
			http.Error(w, "invalid token request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": "test-token", "token_type": "Bearer", "id_token": unsigned + "." + encode(signature),
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "kid": "test-key", "n": encode(key.N.Bytes()), "e": encode(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	endpoints := httptest.NewServer(mux)
	defer endpoints.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	provider := GoogleProvider{
		oauth: oauth2.Config{ClientID: clientID, Endpoint: oauth2.Endpoint{
			TokenURL: endpoints.URL + "/token", AuthStyle: oauth2.AuthStyleInHeader,
		}},
		verifier: oidc.NewVerifier(issuer, oidc.NewRemoteKeySet(ctx, endpoints.URL+"/jwks"), &oidc.Config{ClientID: clientID}),
	}
	identity, err := provider.Exchange(ctx, "test-code", "test-verifier", nonce)
	if err != nil || identity.Subject != "google-user" || identity.Email != "user@example.test" {
		t.Fatalf("unexpected identity: %+v, %v", identity, err)
	}
}
