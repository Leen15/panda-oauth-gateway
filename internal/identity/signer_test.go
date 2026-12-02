package identity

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
	"time"
)

func testKeyPEM(t *testing.T) []byte {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestSignerIssueAndJWKSVerify(t *testing.T) {
	pemKey := testKeyPEM(t)
	signer, err := New("https://auth.example.test", pemKey)
	if err != nil {
		t.Fatal(err)
	}
	sameKey, err := New("https://auth.example.test", pemKey)
	if err != nil || sameKey.KeyID() != signer.KeyID() {
		t.Fatal("same signing key produced different key IDs")
	}
	now := time.Unix(1800000000, 0)
	token, err := signer.Issue("stable-google-sub", "owner@example.test", "urn:example:app", now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid compact JWT: %d segments", len(parts))
	}
	headerData, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header keyHeader
	if err := json.Unmarshal(headerData, &header); err != nil ||
		header.Type != "JWT" || header.Algorithm != "EdDSA" ||
		header.KeyID != signer.KeyID() {
		t.Fatalf("invalid JWT header: %+v error=%v", header, err)
	}

	recorder := httptest.NewRecorder()
	signer.JWKS(recorder, httptest.NewRequest(http.MethodGet, "https://auth.example.test/.well-known/jwks.json", nil))
	if recorder.Code != 200 {
		t.Fatalf("JWKS returned %d", recorder.Code)
	}
	if strings.Contains(recorder.Body.String(), `"d"`) ||
		strings.Contains(recorder.Body.String(), "PRIVATE KEY") {
		t.Fatal("JWKS exposed private key material")
	}
	if recorder.Header().Get("Content-Type") != "application/json" {
		t.Fatal("missing JWKS JSON content type")
	}
	var document struct {
		Keys []publicKey `json:"keys"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Keys) != 1 || document.Keys[0].KeyType != "OKP" ||
		document.Keys[0].Curve != "Ed25519" || document.Keys[0].Algorithm != "EdDSA" ||
		document.Keys[0].Usage != "sig" || document.Keys[0].KeyID != header.KeyID {
		t.Fatalf("invalid JWKS: %+v", document)
	}
	public, err := base64.RawURLEncoding.DecodeString(document.Keys[0].X)
	if err != nil || len(public) != ed25519.PublicKeySize {
		t.Fatal("invalid JWKS public key")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(ed25519.PublicKey(public), []byte(parts[0]+"."+parts[1]), signature) {
		t.Fatal("JWT signature did not verify using JWKS")
	}
	if ed25519.Verify(ed25519.PublicKey(public), []byte(parts[0]+"."+parts[1]+"tampered"), signature) {
		t.Fatal("modified JWT passed verification")
	}
	claimsData, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims Claims
	if err := json.Unmarshal(claimsData, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Issuer != "https://auth.example.test" || claims.Subject != "stable-google-sub" ||
		claims.Audience != "urn:example:app" || claims.Email != "owner@example.test" ||
		!claims.EmailVerified || claims.ExpiresAt-claims.IssuedAt != int64(TokenTTL.Seconds()) ||
		claims.IssuedAt != now.Unix() || claims.NotBefore != now.Unix() {
		t.Fatalf("incorrect signed claims: %+v", claims)
	}
}

func TestInvalidSigningConfigurations(t *testing.T) {
	valid := testKeyPEM(t)
	for _, issuer := range []string{
		"", "http://public.example.test", "https://auth.example.test/callback",
		"https://user:pass@auth.example.test", "https://auth.example.test?x=1",
		"file:///tmp/jwks", "auth.example.test",
	} {
		if _, err := New(issuer, valid); err == nil {
			t.Fatalf("unsafe identity issuer accepted: %q", issuer)
		}
	}
	for _, key := range [][]byte{
		nil, []byte("not a PEM key"), append(append([]byte{}, valid...), valid...),
		[]byte("-----BEGIN PRIVATE KEY-----\nbad\n-----END PRIVATE KEY-----"),
	} {
		if _, err := New("https://auth.example.test", key); err == nil {
			t.Fatal("invalid identity key accepted")
		}
	}
}

func TestClaimsAndHostFailClosed(t *testing.T) {
	signer, err := New("http://localhost:8080", testKeyPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct{ subject, email, audience string }{
		{"", "owner@example.test", "urn:app"},
		{"sub", "", "urn:app"},
		{"sub", "owner@example.test", ""},
		{" sub", "owner@example.test", "urn:app"},
		{"sub", "owner@example.test", "wrong audience"},
	} {
		if _, err := signer.Issue(candidate.subject, candidate.email, candidate.audience, time.Now()); err == nil {
			t.Fatalf("accepted invalid identity fields: %+v", candidate)
		}
	}
	recorder := httptest.NewRecorder()
	signer.JWKS(recorder, httptest.NewRequest(http.MethodGet, "http://attacker.localhost:8080/.well-known/jwks.json", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("JWKS unexpectedly served on wrong origin: %d", recorder.Code)
	}
}
