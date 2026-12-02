package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/policy"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

type fakeStorage struct{ err error }

func (f fakeStorage) Ping(context.Context) error { return f.err }

type fakeAuthenticator struct {
	principal policy.Principal
	err       error
}

func (f fakeAuthenticator) Authenticate(*http.Request, routing.Route) (policy.Principal, error) {
	return f.principal, f.err
}
func fixtureRoute(upstream string) routing.Route {
	return routing.Route{Host: "app.example.test", PathPrefix: "/admin", Upstream: upstream, Mode: "browser", AllowedEmails: []string{"owner@example.test"}, PreserveHost: true}
}
func fixtureHandler(t *testing.T, upstream string, authenticator fakeAuthenticator) http.Handler {
	t.Helper()
	handler, err := NewHandlerWithOptions(fakeStorage{}, Options{Routes: []routing.Route{fixtureRoute(upstream)}, Authenticator: authenticator, PublicScheme: "https"})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}
func TestUnauthenticatedRequestNeverReachesBackend(t *testing.T) {
	visits := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { visits++; w.WriteHeader(http.StatusOK) }))
	defer backend.Close()
	handler := fixtureHandler(t, backend.URL, fakeAuthenticator{err: errors.New("unauthenticated")})
	for _, email := range []string{"", "owner@example.test"} {
		req := httptest.NewRequest("GET", "http://app.example.test/admin", nil)
		req.Header.Set("X-Auth-Request-Email", email)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected unauthorized, got %d", rec.Code)
		}
	}
	if visits != 0 {
		t.Fatalf("backend visited %d times", visits)
	}
}
func TestProxyHeaderSanitization(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "app.example.test" {
			t.Errorf("wrong host: %q", r.Host)
		}
		if r.Header.Get("X-Pomerium-Jwt-Assertion") != "" || r.Header.Get("X-Auth-Request-Email") != "" {
			t.Error("spoofed identity reached upstream")
		}
		if r.Header.Get("X-Forwarded-For") == "attacker" {
			t.Error("forged XFF reached upstream")
		}
		if r.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("incorrect proto: %s", r.Header.Get("X-Forwarded-Proto"))
		}
		if r.Header.Get("X-Forwarded-Host") != "app.example.test" {
			t.Errorf("incorrect forwarded host: %s", r.Header.Get("X-Forwarded-Host"))
		}
		if r.URL.Path != "/admin/subpath" {
			t.Errorf("incorrect upstream path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer backend.Close()
	handler, err := NewHandlerWithOptions(fakeStorage{}, Options{
		Routes: []routing.Route{fixtureRoute(backend.URL)}, PublicScheme: "https",
		StripIdentityHeaders: []string{"x-pomerium-jwt-assertion"},
		Authenticator:        fakeAuthenticator{principal: policy.Principal{Email: "owner@example.test", Kind: "browser"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.test/admin/subpath?x=1", nil)
	req.Header.Set("X-Pomerium-Jwt-Assertion", "spoofed")
	req.Header.Set("X-Auth-Request-Email", "admin@example.test")
	req.Header.Set("X-Forwarded-For", "attacker")
	req.Header.Set("X-Forwarded-Proto", "http")
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected proxy, got %d body=%s", rec.Code, rec.Body.String())
	}
}
func TestUnauthorizedRouteAndHost(t *testing.T) {
	handler := fixtureHandler(t, "http://localhost:9000", fakeAuthenticator{principal: policy.Principal{Email: "owner@example.test", Kind: "browser"}})
	for _, item := range []struct {
		host, path string
		status     int
	}{
		{"attacker.example.test", "/admin", http.StatusNotFound},
		{"app.example.test", "/administrator", http.StatusNotFound},
		{"app.example.test", "/admin/../private", http.StatusBadRequest},
		{"app.example.test", "/admin//private", http.StatusBadRequest},
		{"app.example.test", "/admin/%2fprivate", http.StatusBadRequest},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.test/admin", nil)
		req.Host = item.host
		req.URL.Path = item.path
		req.URL.RawPath = ""
		if strings.Contains(item.path, "%") {
			parsed, err := url.Parse(item.path)
			if err != nil {
				t.Fatal(err)
			}
			req.URL.Path = parsed.Path
			req.URL.RawPath = parsed.RawPath
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != item.status {
			t.Errorf("host=%s path=%s wanted %d got %d", item.host, item.path, item.status, rec.Code)
		}
	}
}
func TestWebSocketUpgradeProxied(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("not hijackable")
			return
		}
		conn, _, err := hijacker.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhello")
	}))
	defer backend.Close()
	gateway := httptest.NewServer(fixtureHandler(t, backend.URL, fakeAuthenticator{principal: policy.Principal{Email: "owner@example.test", Kind: "browser"}}))
	defer gateway.Close()
	addr := strings.TrimPrefix(gateway.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	fmt.Fprint(conn, "GET /admin/socket HTTP/1.1\r\nHost: app.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", response.StatusCode)
	}
	defer response.Body.Close()
	data := make([]byte, 5)
	_, err = io.ReadFull(reader, data)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "hello") {
		t.Fatalf("unexpected websocket payload %q", data)
	}
}
func TestServerSentEventsFlush(t *testing.T) {
	unblock := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-unblock
		fmt.Fprint(w, "data: second\n\n")
	}))
	defer backend.Close()
	gateway := httptest.NewServer(fixtureHandler(t, backend.URL, fakeAuthenticator{principal: policy.Principal{Email: "owner@example.test", Kind: "browser"}}))
	defer gateway.Close()
	req, err := http.NewRequest(http.MethodGet, gateway.URL+"/admin/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "app.example.test"
	client := http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		close(unblock)
		t.Fatal(err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	first, err := reader.ReadString('\n')
	close(unblock)
	if err != nil || first != "data: first\n" {
		t.Fatalf("first event not streamed: %q %v", first, err)
	}
}

func TestAuthenticatedButUnlistedEmailIsForbidden(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unauthorized principal reached backend")
	}))
	defer backend.Close()
	handler := fixtureHandler(t, backend.URL, fakeAuthenticator{principal: policy.Principal{Email: "intruder@example.test", Kind: "browser"}})
	request := httptest.NewRequest(http.MethodGet, "http://app.example.test/admin", nil)
	request.Header.Set("Accept", "text/html")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed email, got %d", recorder.Code)
	}
}
