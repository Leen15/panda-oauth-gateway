package mcpoauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate/testutil"
)

type failingRateLimiter struct{}

func (failingRateLimiter) Allow(context.Context, string, int, time.Duration) (bool, error) {
	return false, errors.New("Valkey unavailable")
}

func TestOAuthRateLimitsBothEndpoints(t *testing.T) {
	server := testServer(t)
	for _, endpoint := range []string{"authorize", "token"} {
		for attempt := 0; attempt < oauthClientLimitPerMinute+1; attempt++ {
			var request *http.Request
			if endpoint == "authorize" {
				request = httptest.NewRequest(http.MethodGet,
					"https://authenticate.example.test/oauth/authorize?client_id=invalid-client", nil)
			} else {
				form := url.Values{"client_id": {"invalid-client"}, "grant_type": {"authorization_code"}}
				request = httptest.NewRequest(http.MethodPost,
					"https://authenticate.example.test/oauth/token", strings.NewReader(form.Encode()))
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			request.RemoteAddr = "192.0.2.17:54321"
			request.Header.Set("X-Forwarded-For", "203.0.113."+string(rune('1'+attempt%9)))
			recorder := httptest.NewRecorder()
			if endpoint == "authorize" {
				server.Authorize(recorder, request)
			} else {
				server.Token(recorder, request)
			}
			if attempt == oauthClientLimitPerMinute {
				if recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") != "60" {
					t.Fatalf("%s did not reject request %d: HTTP %d", endpoint, attempt+1, recorder.Code)
				}
			} else if recorder.Code == http.StatusTooManyRequests || recorder.Code == http.StatusServiceUnavailable {
				t.Fatalf("%s prematurely limited request %d: HTTP %d", endpoint, attempt+1, recorder.Code)
			}
		}
	}
}

func TestOAuthGlobalPeerLimitAndClientIsolation(t *testing.T) {
	server := testServer(t)
	for index := 0; index < oauthGlobalLimitPerMinute; index++ {
		request := httptest.NewRequest(http.MethodGet, "https://authenticate.example.test/oauth/authorize", nil)
		request.RemoteAddr = "192.0.2.21:4567"
		recorder := httptest.NewRecorder()
		if !server.limitOAuth(recorder, request, "authorize", "client-"+strings.Repeat("a", index%5)+string(rune(index))) {
			t.Fatalf("global bucket rejected attempt %d", index)
		}
	}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://authenticate.example.test/oauth/authorize", nil)
	request.RemoteAddr = "192.0.2.21:9876"
	if server.limitOAuth(recorder, request, "authorize", "different-client") ||
		recorder.Code != http.StatusTooManyRequests {
		t.Fatal("global peer rate limit was bypassed using different client IDs")
	}
	other := httptest.NewRequest(http.MethodGet, "https://authenticate.example.test/oauth/authorize", nil)
	other.RemoteAddr = "192.0.2.22:9876"
	if !server.limitOAuth(httptest.NewRecorder(), other, "authorize", "different-client") {
		t.Fatal("a separate network peer was incorrectly blocked")
	}
}

func TestOAuthLimiterFailureFailsClosed(t *testing.T) {
	server := testServer(t)
	server.limiter = failingRateLimiter{}
	for _, method := range []string{"GET", "POST"} {
		address := "https://authenticate.example.test/oauth/authorize"
		var request *http.Request
		if method == http.MethodGet {
			request = httptest.NewRequest(method, address+"?client_id=client", nil)
		} else {
			form := url.Values{"client_id": {"client"}}
			request = httptest.NewRequest(method, "https://authenticate.example.test/oauth/token", strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		recorder := httptest.NewRecorder()
		if method == http.MethodGet {
			server.Authorize(recorder, request)
		} else {
			server.Token(recorder, request)
		}
		if recorder.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s did not fail closed: %d", method, recorder.Code)
		}
	}
}

func TestOAuthRequiresSharedLimiter(t *testing.T) {
	_, err := New(Config{
		SharedSecret: testRefreshSharedSecret,
		Issuer:       "https://authenticate.example.test", Store: unsupportedStore{},
		Families: testutil.New(), Provider: mockGoogle{},
		Routes: []routing.Route{
			{Host: "mcp.example.test", PathPrefix: "/mcp", Upstream: "http://localhost:8888", Mode: "mcp",
				AllowedEmails: []string{"owner@example.test"}},
		},
	})
	if err == nil {
		t.Fatal("OAuth unexpectedly started without a shared rate limiter")
	}
}

type unsupportedStore struct{}

func (unsupportedStore) Put(context.Context, string, []byte, time.Duration) error { return nil }
func (unsupportedStore) Take(context.Context, string) ([]byte, error)             { return nil, nil }
func (unsupportedStore) Read(context.Context, string) ([]byte, error)             { return nil, nil }
func (unsupportedStore) Remove(context.Context, string) error                     { return nil }

func (unsupportedStore) CreateRegistration(context.Context, string, []byte, time.Duration, int) (bool, error) {
	return false, nil
}
func (unsupportedStore) RenewRegistration(context.Context, string, time.Duration) error { return nil }
