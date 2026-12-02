package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthcheckTarget(t *testing.T) {
	tests := []struct {
		listen string
		want   string
	}{
		{":8080", "http://127.0.0.1:8080/readyz"},
		{"0.0.0.0:9090", "http://127.0.0.1:9090/readyz"},
		{"[::]:9090", "http://[::1]:9090/readyz"},
		{"127.0.0.1:8080", "http://127.0.0.1:8080/readyz"},
		{"[::1]:8080", "http://[::1]:8080/readyz"},
	}
	for _, test := range tests {
		t.Run(test.listen, func(t *testing.T) {
			got, err := healthcheckTarget(test.listen)
			if err != nil || got != test.want {
				t.Fatalf("healthcheckTarget(%q) = %q, %v; want %q", test.listen, got, err, test.want)
			}
		})
	}
	for _, listen := range []string{"missing-port", "127.0.0.1:", ""} {
		if _, err := healthcheckTarget(listen); err == nil {
			t.Fatalf("expected invalid address %q to fail", listen)
		}
	}
}

func TestRunHealthcheck(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		wantOK bool
	}{
		{"ready", http.StatusOK, true},
		{"unavailable", http.StatusServiceUnavailable, false},
		{"redirect", http.StatusFound, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/readyz" {
					t.Errorf("unexpected healthcheck path: %s", r.URL.Path)
				}
				if test.status == http.StatusFound {
					http.Redirect(w, r, "/livez", http.StatusFound)
					return
				}
				w.WriteHeader(test.status)
			}))
			defer server.Close()
			addr := strings.TrimPrefix(server.URL, "http://")
			err := runHealthcheck(addr)
			if (err == nil) != test.wantOK {
				t.Fatalf("healthcheck error = %v, want success %t", err, test.wantOK)
			}
		})
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(addr); err == nil {
		t.Fatal("expected unavailable listener to fail")
	}
	if err := runHealthcheck("bad address"); err == nil || errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected invalid listener address, got %v", err)
	}
}
