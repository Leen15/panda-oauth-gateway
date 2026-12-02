package identity

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
)

// Derive creates a stable signing key from a 256-bit shared secret.
// Domain separation ensures EdDSA and ES256 use different key material.
// All gateway replicas must receive the same stable shared secret.
func Derive(issuer, sharedSecret, algorithm string) (*Signer, error) {
	secret, err := base64.StdEncoding.Strict().DecodeString(sharedSecret)
	if err != nil || len(secret) != 32 {
		return nil, errors.New("identity shared secret must be a base64-encoded 32-byte key")
	}
	if algorithm != "EdDSA" && algorithm != "ES256" {
		return nil, errors.New("unsupported derived identity algorithm")
	}
	deriveBytes := func(counter byte) []byte {
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte("panda-oauth-gateway/identity/" + algorithm + "/v1"))
		_, _ = mac.Write([]byte{counter})
		return mac.Sum(nil)
	}
	var privateKey any
	switch algorithm {
	case "EdDSA":
		privateKey = ed25519.NewKeyFromSeed(deriveBytes(0))
	case "ES256":
		for counter := 0; counter < 256; counter++ {
			key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), deriveBytes(byte(counter)))
			if err != nil {
				continue
			}
			privateKey = key
			break
		}
		if privateKey == nil {
			return nil, errors.New("could not derive a valid ES256 signing scalar")
		}
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	return New(issuer, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
