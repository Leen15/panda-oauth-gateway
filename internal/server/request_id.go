package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

type requestIDKey struct{}

// injectRequestID overwrites any caller-provided ID. The generated ID is
// propagated to both the upstream service and the client for correlation.
func injectRequestID(request *http.Request) (*http.Request, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(nonce[:])
	request.Header.Set("X-Request-ID", id)
	return request.WithContext(context.WithValue(request.Context(), requestIDKey{}, id)), nil
}

func requestID(request *http.Request) string {
	id, _ := request.Context().Value(requestIDKey{}).(string)
	return id
}
