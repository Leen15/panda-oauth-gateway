package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

type publicTestStore struct{}

func (publicTestStore) Ping(context.Context) error { return nil }

func TestPublicRoute(t *testing.T) {
	var got *http.Request
	var body string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		got, body = r, string(data)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer upstream.Close()
	handler, err := NewHandlerWithOptions(publicTestStore{}, Options{PublicScheme: "https", Routes: []routing.Route{
		{Host: "app.example.test", PathPrefix: "/", Upstream: upstream.URL, Mode: "browser", AllowedEmails: []string{"user@example.test"}},
		{Host: "app.example.test", PathPrefix: "/api/hook", Upstream: upstream.URL, Mode: "public"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		method, path string
		status       int
	}{
		{"POST", "/api/hook", http.StatusAccepted},
		{"GET", "/api/hook/123?a=b", http.StatusAccepted},
		{"DELETE", "/api/hook/123", http.StatusAccepted},
		{"POST", "/api/hooks", http.StatusUnauthorized},
		{"POST", "/api", http.StatusUnauthorized},
		{"POST", "/API/hook", http.StatusUnauthorized},
		{"GET", "/", http.StatusUnauthorized},
		{"POST", "/api/hook/../admin", http.StatusBadRequest},
		{"POST", "/api/hook/%2e%2e/admin", http.StatusBadRequest},
		{"POST", "/api/hook/..%2fadmin", http.StatusBadRequest},
	} {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			got, body = nil, ""
			request := httptest.NewRequest(test.method, "http://app.example.test"+test.path, strings.NewReader("payload"))
			request.Header.Set("Authorization", "Bearer upstream-token")
			request.Header.Set("X-Forwarded-Email", "spoofed@example.test")
			request.Header.Set("Cookie", "__Host-panda-session=secret; app=1")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status %d, want %d", response.Code, test.status)
			}
			if test.status != http.StatusAccepted {
				if got != nil {
					t.Fatal("rejected request reached the upstream")
				}
				return
			}
			if got == nil || got.URL.RequestURI() != test.path || body != "payload" {
				t.Fatal("request was not forwarded unchanged")
			}
			if got.Header.Get("Authorization") != "Bearer upstream-token" {
				t.Fatal("upstream credentials were removed")
			}
			if got.Header.Get("X-Forwarded-Email") != "" || got.Header.Get("Cookie") != "app=1" {
				t.Fatal("identity header or gateway cookie reached the upstream")
			}
		})
	}
}
