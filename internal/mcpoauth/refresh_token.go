package mcpoauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"

	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
)

const refreshPayloadSize = 1 + 32 + 8 + 32

func deriveRefreshMACKey(sharedSecret string) ([]byte, error) {
	if sharedSecret == "" {
		return nil, errors.New("GATEWAY_SHARED_SECRET is required when MCP OAuth is enabled")
	}
	secret, err := base64.StdEncoding.Strict().DecodeString(sharedSecret)
	if err != nil || len(secret) != 32 {
		return nil, errors.New("MCP refresh requires a base64-encoded 32-byte GATEWAY_SHARED_SECRET")
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("panda-oauth-gateway/mcp-refresh/v1\x00"))
	return mac.Sum(nil), nil
}

func (s *Server) issueRefreshToken(familyID string, generation uint64) (string, error) {
	id, err := base64.RawURLEncoding.Strict().DecodeString(familyID)
	if err != nil || len(id) != 32 || generation == 0 || generation > tokenstate.MaxGeneration || len(s.refreshMACKey) == 0 {
		return "", errors.New("invalid sliding refresh token parameters")
	}
	var token [refreshPayloadSize + sha256.Size]byte
	token[0] = 1
	copy(token[1:33], id)
	binary.BigEndian.PutUint64(token[33:41], generation)
	if _, err := rand.Read(token[41:refreshPayloadSize]); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, s.refreshMACKey)
	_, _ = mac.Write(token[:refreshPayloadSize])
	copy(token[refreshPayloadSize:], mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString(token[:]), nil
}

func (s *Server) verifyRefreshToken(token string) (string, uint64, bool) {
	if len(token) != base64.RawURLEncoding.EncodedLen(refreshPayloadSize+sha256.Size) || len(s.refreshMACKey) == 0 {
		return "", 0, false
	}
	var decoded [refreshPayloadSize + sha256.Size]byte
	n, err := base64.RawURLEncoding.Strict().Decode(decoded[:], []byte(token))
	if err != nil || n != len(decoded) || decoded[0] != 1 {
		return "", 0, false
	}
	mac := hmac.New(sha256.New, s.refreshMACKey)
	_, _ = mac.Write(decoded[:refreshPayloadSize])
	if !hmac.Equal(mac.Sum(nil), decoded[refreshPayloadSize:]) {
		return "", 0, false
	}
	generation := binary.BigEndian.Uint64(decoded[33:41])
	if generation == 0 || generation > tokenstate.MaxGeneration {
		return "", 0, false
	}
	return base64.RawURLEncoding.EncodeToString(decoded[1:33]), generation, true
}
