package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestES256CompatibilitySignatureAndJWKS(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := New("https://authenticate.example.test", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	if signer.Algorithm() != "ES256" {
		t.Fatal("expected ES256 signer")
	}
	now := time.Unix(1800000000, 0)
	token, err := signer.IssueWithIssuer("google-sub", "owner@example.test", "app.example.test", "app.example.test", now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("invalid compact JWT")
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header keyHeader
	if err := json.Unmarshal(rawHeader, &header); err != nil || header.Algorithm != "ES256" || header.KeyID != signer.KeyID() {
		t.Fatalf("unexpected header %+v: %v", header, err)
	}
	recorder := httptest.NewRecorder()
	signer.JWKS(recorder, httptest.NewRequest(http.MethodGet, "https://authenticate.example.test/.well-known/pomerium/jwks.json", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("JWKS status %d", recorder.Code)
	}
	var document struct {
		Keys []publicKey `json:"keys"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil || len(document.Keys) != 1 {
		t.Fatalf("invalid JWKS: %v", err)
	}
	key := document.Keys[0]
	if key.Algorithm != "ES256" || key.KeyType != "EC" || key.Curve != "P-256" || key.KeyID != signer.KeyID() {
		t.Fatalf("invalid ES256 key description: %+v", key)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(key.X)
	if err != nil {
		t.Fatal(err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(key.Y)
	if err != nil {
		t.Fatal(err)
	}
	if len(xBytes) != 32 || len(yBytes) != 32 {
		t.Fatal("bad P256 coordinate width")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != 64 {
		t.Fatalf("invalid signature: %v", err)
	}
	signingInput := parts[0] + "." + parts[1]
	hash := sha256.Sum256([]byte(signingInput))
	point := append([]byte{4}, xBytes...)
	point = append(point, yBytes...)
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.Verify(public, hash[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("ES256 signature did not verify from JWKS")
	}
	badHash := sha256.Sum256([]byte(signingInput + "tampered"))
	if ecdsa.Verify(public, badHash[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("tampered payload accepted")
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims Claims
	if err := json.Unmarshal(rawClaims, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Issuer != "app.example.test" || claims.Audience != "app.example.test" ||
		claims.Subject != "google-sub" || claims.Email != "owner@example.test" || !claims.EmailVerified ||
		claims.ExpiresAt-claims.IssuedAt != 120 {
		t.Fatalf("incompatible claims %+v", claims)
	}
	other := httptest.NewRecorder()
	signer.JWKS(other, httptest.NewRequest(http.MethodGet, "https://attacker.example.test/.well-known/pomerium/jwks.json", nil))
	if other.Code != http.StatusNotFound {
		t.Fatal("JWKS leaked onto unrelated host")
	}
}
