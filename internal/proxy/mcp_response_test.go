package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Leen15/panda-oauth-gateway/internal/mcpfilter"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

func TestMCPToolListDiscoveryIsSanitizedThroughProxy(t *testing.T) {
	for _, contentType := range []string{"application/json", "text/event-stream"} {
		t.Run(contentType, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("Authorization"); got != "" {
					t.Errorf("gateway bearer token leaked to upstream")
				}
				if got := r.Header.Get("Accept-Encoding"); got != "identity" {
					t.Errorf("gateway did not request identity encoding: %q", got)
				}
				w.Header().Set("Content-Type", contentType)
				body := `{"jsonrpc":"2.0","id":11,"result":{"tools":[{"name":"remember"},{"name":"delete_all_records"},{"name":"purge_data"}],"nextCursor":"next-page"}}`
				if contentType == "text/event-stream" {
					body = "event: message\ndata: " + body + "\n\n"
				}
				_, _ = io.WriteString(w, body)
			}))
			defer upstream.Close()
			route := routing.Route{
				Host: "mcp.example.test", PathPrefix: "/mcp/default/",
				Upstream: upstream.URL, Mode: "mcp",
				AllowedEmails:  []string{"owner@example.test"},
				MCPDeniedTools: []string{"delete_all_records", "purge_data"},
			}
			reverse, err := New(route, "https")
			if err != nil {
				t.Fatal(err)
			}
			gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !mcpfilter.Enforce(w, r, route) {
					return
				}
				reverse.ServeHTTP(w, r)
			}))
			defer gateway.Close()
			request, err := http.NewRequest(http.MethodPost, gateway.URL+"/mcp/default/",
				strings.NewReader(`{"jsonrpc":"2.0","id":11,"method":"tools/list"}`))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer gateway-only")
			response, err := gateway.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			result, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("proxy returned status %d: %s, %v", response.StatusCode, result, err)
			}
			if strings.Contains(string(result), "delete_all_records") ||
				strings.Contains(string(result), "purge_data") ||
				!strings.Contains(string(result), "remember") ||
				!strings.Contains(string(result), "next-page") {
				t.Fatalf("discovery filtering failed: %s", result)
			}
		})
	}
}

func TestMCPUnrelatedSSEStreamingIsUnaffected(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: normal-event\n\n")
		w.(http.Flusher).Flush()
	}))
	defer backend.Close()
	route := routing.Route{
		Host: "mcp.example.test", PathPrefix: "/mcp/default/", Mode: "mcp",
		Upstream: backend.URL, AllowedEmails: []string{"owner@example.test"},
		MCPDeniedTools: []string{"delete_all_records"},
	}
	reverse, err := New(route, "https")
	if err != nil {
		t.Fatal(err)
	}
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !mcpfilter.Enforce(w, r, route) {
			return
		}
		reverse.ServeHTTP(w, r)
	}))
	defer gateway.Close()
	req, err := http.NewRequest("POST", gateway.URL+"/mcp/default/",
		strings.NewReader(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"recall"}}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := gateway.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || string(data) != "data: normal-event\n\n" {
		t.Fatalf("non-discovery SSE stream changed: %q %v", data, err)
	}
}

func TestMCPToolListUnfilterableUpstreamIsBadGateway(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, "unexpected")
	}))
	defer backend.Close()
	route := routing.Route{
		Host: "mcp.example.test", PathPrefix: "/mcp/default/", Mode: "mcp",
		Upstream: backend.URL, AllowedEmails: []string{"owner@example.test"},
		MCPDeniedTools: []string{"delete_all_records"},
	}
	reverse, err := New(route, "https")
	if err != nil {
		t.Fatal(err)
	}
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !mcpfilter.Enforce(w, r, route) {
			return
		}
		reverse.ServeHTTP(w, r)
	}))
	defer gateway.Close()
	req, err := http.NewRequest("POST", gateway.URL+"/mcp/default/",
		strings.NewReader(`{"jsonrpc":"2.0","id":11,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := gateway.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("unfiltered response returned status %d", response.StatusCode)
	}
}
