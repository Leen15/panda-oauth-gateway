package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/mcpoauth"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate/testutil"
)

// These requests exercise the HTTP handler with a stored grant, not a real OAuth client.
func TestMCPDenialLogs(t *testing.T) {
	for _, tc := range []struct {
		name, body, method, tool, reason string
		status                           int
		denyEmail                        bool
	}{
		{name: "DisallowedMethod", body: `{"jsonrpc":"2.0","id":1,"method":"unknown/method","params":{"secret":"private-param"}}`, method: "unknown/method", reason: "method_not_allowed", status: 403},
		{name: "DeniedTool", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_all_records","arguments":{"secret":"private-argument"}}}`, method: "tools/call", tool: "delete_all_records", reason: "tool_denied", status: 403},
		{name: "InvalidJSONRPC", body: `{"jsonrpc":"1.0","id":1,"method":"ping","params":{"secret":"private-param"}}`, method: "ping", reason: "invalid_json_rpc", status: 400},
		{name: "MalformedJSON", body: `{"method":"ping","params":"private-param"`, reason: "invalid_json_rpc", status: 400},
		{name: "Batch", body: `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"unknown/method","params":{"secret":"private-param"}},{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_all_records","arguments":{"secret":"private-argument"}}}]`, method: "ping,unknown/method,tools/call", tool: "delete_all_records", reason: "method_not_allowed", status: 403},
		{name: "EmailNotAllowed", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"recall","arguments":{"secret":"private-argument"}}}`, method: "tools/call", tool: "recall", reason: "email_not_allowed", status: 403, denyEmail: true},
		{name: "SanitizedMethod", body: `{"jsonrpc":"2.0","id":1,"method":"unknown\n\u0000\u0085\u202e/method","params":{"secret":"private-param"}}`, method: "unknown/method", reason: "method_not_allowed", status: 403},
		{name: "LongMethod", body: `{"jsonrpc":"2.0","id":1,"method":"` + strings.Repeat("x", 200) + `","params":{"secret":"private-param"}}`, method: strings.Repeat("x", 128), reason: "method_not_allowed", status: 403},
		{name: "BatchCapped", body: `[` + strings.TrimSuffix(strings.Repeat(`{"jsonrpc":"2.0","id":1,"method":"`+strings.Repeat("x", 128)+`"},`, 32), ",") + `]`, method: (strings.Repeat(strings.Repeat("x", 128)+",", 32))[:1024], reason: "method_not_allowed", status: 403},
		{name: "InvalidToolVersion", body: `{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{"name":"delete_all_records","arguments":{"secret":"private-argument"}}}`, method: "tools/call", tool: "delete_all_records", reason: "invalid_json_rpc", status: 400},
		{name: "InvalidDiscoveryID", body: `{"jsonrpc":"2.0","method":"tools/list"}`, method: "tools/list", reason: "invalid_json_rpc", status: 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
			defer slog.SetDefault(previous)
			resource := "https://mcp.example.test/mcp/default/"
			route := routing.Route{Host: "mcp.example.test", PathPrefix: "/mcp/default/", Mode: "mcp", Upstream: "http://127.0.0.1:1", AllowedEmails: []string{"owner@example.test"}, MCPDeniedTools: []string{"delete_all_records"}}
			if tc.denyEmail {
				route.AllowedEmails = []string{"other@example.test"}
			}
			families := testutil.New()
			bearer := strings.Repeat("A", 43)
			hash := sha256.Sum256([]byte(bearer))
			grant, err := json.Marshal(map[string]string{"family_id": "test-family", "client_id": "panda_test", "resource": resource, "email": "owner@example.test", "subject": "google-sub"})
			if err != nil {
				t.Fatal(err)
			}
			if err := families.CreateFamily(context.Background(), tokenstate.Initial{FamilyID: "test-family", ClientID: "panda_test", Resource: resource, RefreshHash: "refresh-hash", AccessHash: hex.EncodeToString(hash[:]), Grant: grant, FamilyTTL: time.Minute, AccessTTL: time.Minute}); err != nil {
				t.Fatal(err)
			}
			store := &integrationStore{values: map[string][]byte{}}
			auth, err := mcpoauth.New(mcpoauth.Config{SharedSecret: testMCPSharedSecret, Issuer: "https://authenticate.example.test", Routes: []routing.Route{route}, Provider: integrationGoogle{}, Store: store, Families: families})
			if err != nil {
				t.Fatal(err)
			}
			handler, err := NewHandlerWithOptions(store, Options{Routes: []routing.Route{route}, MCP: auth, PublicScheme: "https"})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, resource+"?secret=private-query", strings.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+bearer)
			request.Header.Set("Cookie", "session=private-cookie")
			request.Header.Set("X-Forwarded-Email", "forged@example.test")
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != tc.status {
				t.Fatalf("status=%d, want %d", recorder.Code, tc.status)
			}
			var event map[string]any
			for _, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
				var record map[string]any
				if err := json.Unmarshal([]byte(line), &record); err != nil {
					t.Fatal(err)
				}
				if record["msg"] == "gateway access" {
					event = record
				}
			}
			for key, want := range map[string]string{"mcp_method": tc.method, "mcp_tool": tc.tool, "reason": tc.reason, "email": "owner@example.test", "subject": "google-sub", "oauth_client": "panda_test"} {
				if event[key] != want {
					t.Errorf("%s=%v, want %q", key, event[key], want)
				}
			}
			if event["request_id"] == "" || event["request_id"] == nil {
				t.Error("missing request ID")
			}
			for _, secret := range []string{"private-param", "private-argument", "private-query", "private-cookie", bearer, "params", "arguments", "forged@example.test"} {
				if strings.Contains(output.String(), secret) {
					t.Errorf("log exposed forbidden data %q", secret)
				}
			}
		})
	}
}
