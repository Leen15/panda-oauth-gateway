package identity

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestDeriveSharedSigningKeysAcrossReplicas(t *testing.T) {
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		t.Fatal(err)
	}
	secret := base64.StdEncoding.EncodeToString(secretBytes)
	for _, algorithm := range []string{"EdDSA", "ES256"} {
		first, err := Derive("https://auth.example.test", secret, algorithm)
		if err != nil {
			t.Fatal(err)
		}
		second, err := Derive("https://auth.example.test", secret, algorithm)
		if err != nil {
			t.Fatal(err)
		}
		if first.KeyID() != second.KeyID() || first.Algorithm() != algorithm {
			t.Fatalf("unstable %s signing key", algorithm)
		}
		token, err := first.IssueWithIssuer("subject", "owner@example.test", "app.example.test", "app.example.test", time.Unix(1800000000, 0))
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			t.Fatal("invalid derived JWT")
		}
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		message := []byte(parts[0] + "." + parts[1])
		if algorithm == "EdDSA" {
			if !ed25519.Verify(second.edKey.Public().(ed25519.PublicKey), message, signature) {
				t.Fatal("derived EdDSA signature could not be verified by another replica")
			}
		} else {
			if len(signature) != 64 {
				t.Fatal("invalid ES256 signature length")
			}
			digest := sha256.Sum256(message)
			if !ecdsa.Verify(&second.ecKey.PublicKey, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
				t.Fatal("derived ES256 signature could not be verified by another replica")
			}
			if second.ecKey.Curve != elliptic.P256() {
				t.Fatal("derived ES256 signer is not P-256")
			}
		}
	}
	ed, _ := Derive("https://auth.example.test", secret, "EdDSA")
	ec, _ := Derive("https://auth.example.test", secret, "ES256")
	if ed.KeyID() == ec.KeyID() {
		t.Fatal("EdDSA and ES256 keys were not domain-separated")
	}
}

func TestDeriveRejectsInvalidSharedSecrets(t *testing.T) {
	for _, value := range []string{"", "not-base64", base64.StdEncoding.EncodeToString(make([]byte, 16))} {
		if _, err := Derive("https://auth.example.test", value, "ES256"); err == nil {
			t.Fatalf("accepted invalid shared secret: %q", value)
		}
	}
	secret := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := Derive("https://auth.example.test", secret, "none"); err == nil {
		t.Fatal("accepted unsupported identity algorithm")
	}
	if _, err := Derive("http://public.example.test", secret, "ES256"); err == nil {
		t.Fatal("accepted invalid issuer")
	}
}
