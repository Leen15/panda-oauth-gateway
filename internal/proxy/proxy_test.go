package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

func TestMCPBearerNeverReachesUpstream(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if value := r.Header.Get("Authorization"); value != "" {
			t.Errorf("gateway bearer token leaked to upstream: %q", value)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	handler, err := New(routing.Route{Upstream: upstream.URL, Mode: "mcp"}, "https")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "http://mcp.example.test/mcp/default/", nil)
	request.Header.Set("Authorization", "Bearer secret-for-gateway")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("unexpected status %d", recorder.Code)
	}
}

func TestGatewayCookiesNeverReachUpstream(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, cookie := range r.Cookies() {
			if cookie.Name == "__Host-panda-session" || cookie.Name == "__Host-panda-flow" {
				t.Errorf("gateway cookie %s leaked to upstream", cookie.Name)
			}
		}
		if got := r.Header.Get("Cookie"); got != `upstream_app=okay; preference="a,b"; legacy=a\b` {
			t.Errorf("application cookies were not preserved: %q", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	handler, err := New(routing.Route{Upstream: upstream.URL, Mode: "browser"}, "https")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://app.example.test/private", nil)
	request.AddCookie(&http.Cookie{Name: "__Host-panda-session", Value: "secret"})
	request.AddCookie(&http.Cookie{Name: "__Host-panda-flow", Value: "secret"})
	request.Header.Set("Cookie", request.Header.Get("Cookie")+`; upstream_app=okay; preference="a,b"; legacy=a\b`)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status %d", recorder.Code)
	}
}
