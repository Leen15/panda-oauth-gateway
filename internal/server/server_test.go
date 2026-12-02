package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakePinger struct {
	err error
}

func (p fakePinger) Ping(context.Context) error {
	return p.err
}

func TestLiveness(t *testing.T) {
	recorder := httptest.NewRecorder()
	NewHandler(fakePinger{}).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/livez", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("liveness returned %d", recorder.Code)
	}
}

func TestReadiness(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status int
	}{
		{"available", nil, http.StatusOK},
		{"unavailable", errors.New("offline"), http.StatusServiceUnavailable},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			NewHandler(fakePinger{err: testCase.err}).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if recorder.Code != testCase.status {
				t.Fatalf("expected %d, got %d", testCase.status, recorder.Code)
			}
		})
	}
}

func TestProtectedPathsFailClosed(t *testing.T) {
	for _, path := range []string{"/", "/mcp/default/", "/oauth/token", "/private"} {
		recorder := httptest.NewRecorder()
		NewHandler(fakePinger{}).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusServiceUnavailable {
			t.Fatalf("path %s returned %d", path, recorder.Code)
		}
	}
}
