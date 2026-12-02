package mcpfilter

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

func TestToolPolicyIsScopedToRoute(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_all_records"}}`
	for _, tc := range []struct {
		name    string
		route   routing.Route
		allowed bool
	}{
		{"configured denial", routing.Route{Mode: "mcp", MCPDeniedTools: []string{"delete_all_records"}}, false},
		{"separate denylist", routing.Route{Mode: "mcp", MCPDeniedTools: []string{"another_tool"}}, true},
		{"explicit allow all", routing.Route{Mode: "mcp", MCPToolPolicy: routing.MCPAllowAllTools}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := exampleRequest(http.MethodPost, call)
			assertPolicy(t, request, tc.route, http.StatusForbidden, tc.allowed)
			if tc.allowed {
				if method, tool := Audit(request); method != "tools/call" || tool != "delete_all_records" {
					t.Fatalf("wrong audit summary: %s %s", method, tool)
				}
			}
			list := exampleRequest(http.MethodPost, listRequest)
			assertPolicy(t, list, tc.route, 0, true)
			response := upstreamResponse(t, list, "application/json", listResult)
			if err := FilterResponse(response); err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || strings.Contains(string(body), `"delete_all_records"`) != tc.allowed {
				t.Fatalf("unexpected tool visibility: %s (%v)", body, err)
			}
		})
	}
}
