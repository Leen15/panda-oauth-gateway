package identity

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	TokenTTL         = 2 * time.Minute
	jwksCacheSeconds = 60
)

type Signer struct {
	issuer    string
	host      string
	edKey     ed25519.PrivateKey
	ecKey     *ecdsa.PrivateKey
	keyID     string
	algorithm string
}

type Claims struct {
	Issuer        string `json:"iss"`
	Subject       string `json:"sub"`
	Audience      string `json:"aud"`
	IssuedAt      int64  `json:"iat"`
	NotBefore     int64  `json:"nbf"`
	ExpiresAt     int64  `json:"exp"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name,omitempty"`
}

type keyHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
	KeyID     string `json:"kid"`
}

type publicKey struct {
	KeyType   string `json:"kty"`
	Curve     string `json:"crv"`
	Algorithm string `json:"alg"`
	Usage     string `json:"use"`
	KeyID     string `json:"kid"`
	X         string `json:"x"`
	Y         string `json:"y,omitempty"`
}

func New(issuer string, keyPEM []byte) (*Signer, error) {
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Host == "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("identity issuer must be an absolute HTTP(S) origin")
	}
	if parsed.Scheme == "http" && !localHost(parsed.Hostname()) {
		return nil, errors.New("identity issuer must use HTTPS except for local development")
	}
	block, rest := pem.Decode(keyPEM)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 ||
		block.Type != "PRIVATE KEY" || len(block.Headers) != 0 {
		return nil, errors.New("identity signing key must be a single unencrypted PKCS#8 PEM block")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid identity PKCS#8 key: %w", err)
	}
	signer := &Signer{issuer: issuer, host: parsed.Host}
	var keyBytes []byte
	switch key := parsedKey.(type) {
	case ed25519.PrivateKey:
		if len(key) != ed25519.PrivateKeySize {
			return nil, errors.New("invalid Ed25519 key")
		}
		signer.edKey = append(ed25519.PrivateKey(nil), key...)
		signer.algorithm = "EdDSA"
		keyBytes = signer.edKey.Public().(ed25519.PublicKey)
	case *ecdsa.PrivateKey:
		if key.Curve != elliptic.P256() {
			return nil, errors.New("ES256 requires a P-256 key")
		}
		signer.ecKey = key
		signer.algorithm = "ES256"
		keyBytes, err = key.PublicKey.Bytes()
		if err != nil {
			return nil, fmt.Errorf("invalid ES256 public key: %w", err)
		}
	default:
		return nil, errors.New("identity key must be Ed25519 or ECDSA P-256")
	}
	digest := sha256.Sum256(keyBytes)
	signer.keyID = base64.RawURLEncoding.EncodeToString(digest[:16])
	return signer, nil
}

func localHost(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "127.0.0.1" || host == "::1"
}

func (signer *Signer) IssuerHost() string { return signer.host }
func (signer *Signer) KeyID() string      { return signer.keyID }
func (signer *Signer) Algorithm() string  { return signer.algorithm }

func (signer *Signer) Issue(subject, email, audience string, now time.Time) (string, error) {
	return signer.IssueWithIssuer(subject, email, audience, "", now)
}

// IssueWithIssuer supports trusted per-route legacy issuer claims.
func (signer *Signer) IssueWithIssuer(subject, email, audience, issuer string, now time.Time) (string, error) {
	return signer.IssuePrincipal(subject, email, "", audience, issuer, now)
}

func (signer *Signer) IssuePrincipal(subject, email, name, audience, issuer string, now time.Time) (string, error) {
	if signer == nil || subject == "" || len(subject) > 512 ||
		email == "" || len(email) > 320 || audience == "" || len(audience) > 255 ||
		strings.TrimSpace(subject) != subject || strings.TrimSpace(email) != email ||
		strings.TrimSpace(audience) != audience || strings.ContainsAny(audience, " \t\r\n") ||
		strings.ContainsAny(subject, "\r\n") {
		return "", errors.New("invalid downstream identity claims")
	}
	if issuer == "" {
		issuer = signer.issuer
	}
	if strings.TrimSpace(issuer) != issuer || strings.ContainsAny(issuer, " \t\r\n") {
		return "", errors.New("invalid downstream issuer")
	}
	if len(name) > 512 || strings.ContainsAny(name, "\r\n") {
		name = ""
	}
	claims := Claims{
		Issuer: issuer, Subject: subject, Audience: audience,
		IssuedAt: now.Unix(), NotBefore: now.Unix(), ExpiresAt: now.Add(TokenTTL).Unix(),
		Email: email, EmailVerified: true, Name: name,
	}
	header, err := json.Marshal(keyHeader{Algorithm: signer.algorithm, Type: "JWT", KeyID: signer.keyID})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	var signature []byte
	if signer.algorithm == "EdDSA" {
		signature = ed25519.Sign(signer.edKey, []byte(encoded))
	} else {
		digest := sha256.Sum256([]byte(encoded))
		r, s, err := ecdsa.Sign(rand.Reader, signer.ecKey, digest[:])
		if err != nil {
			return "", err
		}
		signature = make([]byte, 64)
		r.FillBytes(signature[:32])
		s.FillBytes(signature[32:])
	}
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (signer *Signer) JWKS(w http.ResponseWriter, r *http.Request) {
	if signer == nil || r.Host != signer.host {
		http.NotFound(w, r)
		return
	}
	key := publicKey{Algorithm: signer.algorithm, Usage: "sig", KeyID: signer.keyID}
	if signer.algorithm == "EdDSA" {
		key.KeyType = "OKP"
		key.Curve = "Ed25519"
		key.X = base64.RawURLEncoding.EncodeToString(signer.edKey.Public().(ed25519.PublicKey))
	} else {
		key.KeyType = "EC"
		key.Curve = "P-256"
		point, err := signer.ecKey.PublicKey.Bytes()
		if err != nil {
			http.Error(w, "identity key unavailable", http.StatusServiceUnavailable)
			return
		}
		key.X = base64.RawURLEncoding.EncodeToString(point[1:33])
		key.Y = base64.RawURLEncoding.EncodeToString(point[33:])
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", jwksCacheSeconds))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(struct {
		Keys []publicKey `json:"keys"`
	}{Keys: []publicKey{key}})
}
