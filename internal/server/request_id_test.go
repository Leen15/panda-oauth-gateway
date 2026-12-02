package server

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

func TestRequestIDReplacesSpoofedHeaderAndIsForwarded(t *testing.T) {
	var upstreamID string
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		upstreamID = request.Header.Get("X-Request-ID")
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	handler, err := NewHandlerWithOptions(fakePinger{}, Options{
		PublicScheme: "https",
		Routes: []routing.Route{
			{Host: "health.example.test", PathPrefix: "/health", Upstream: upstream.URL, Mode: "public_health"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	for attempt := 0; attempt < 2; attempt++ {
		request := httptest.NewRequest(http.MethodGet, "https://health.example.test/health", nil)
		request.Header.Set("X-Request-ID", "spoofed-client-id")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("unexpected health status: %d", recorder.Code)
		}
		id := recorder.Header().Get("X-Request-ID")
		decoded, err := hex.DecodeString(id)
		if err != nil || len(decoded) != 16 || id == "spoofed-client-id" {
			t.Fatalf("invalid server-generated request ID: %q", id)
		}
		if upstreamID != id {
			t.Fatalf("upstream correlation ID %q differs from response %q", upstreamID, id)
		}
	}
}

func TestRequestIDOnDeniedAndMalformedRequests(t *testing.T) {
	handler := NewHandler(fakePinger{})
	for _, path := range []string{"/private", "/invalid//path", "/livez"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("X-Request-ID", "attacker-supplied")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		id := recorder.Header().Get("X-Request-ID")
		if len(id) != 32 || id == "attacker-supplied" {
			t.Fatalf("missing generated request ID on %s: %q", path, id)
		}
	}
}
