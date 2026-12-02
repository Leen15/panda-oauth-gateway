package mcpfilter

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

func examplePolicy() routing.Route {
	return routing.Route{Mode: "mcp", MCPDeniedTools: []string{"delete_all_records", "purge_data", "erase_all"}}
}

func exampleRequest(method, payload string) *http.Request {
	request := httptest.NewRequest(method, "https://mcp.example.test/mcp/default/", strings.NewReader(payload))
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}

func assertPolicy(t *testing.T, request *http.Request, route routing.Route, wantedCode int, wantedAllowed bool) {
	t.Helper()
	writer := httptest.NewRecorder()
	allowed := Enforce(writer, request, route)
	if allowed != wantedAllowed || (!allowed && writer.Code != wantedCode) {
		t.Fatalf("allowed=%v status=%d, wanted allowed=%v status=%d, response=%s",
			allowed, writer.Code, wantedAllowed, wantedCode, writer.Body.String())
	}
}

func TestSafeMessagesAndBatches(t *testing.T) {
	for _, payload := range []string{
		`{"jsonrpc":"2.0","id":"discover-1","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"ExampleClient","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}",
		"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}",
		"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"recall\",\"arguments\":{}}}",
		"[{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"},{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"reflect\"}}]",
	} {
		request := exampleRequest(http.MethodPost, payload)
		assertPolicy(t, request, examplePolicy(), 0, true)
		forwarded, err := io.ReadAll(request.Body)
		if err != nil || string(forwarded) != payload {
			t.Fatalf("forwarded body changed: %q %v", forwarded, err)
		}
	}
}

func TestDeniedToolsAndBatch(t *testing.T) {
	for _, payload := range []string{
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"delete_all_records\"}}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"purge_data\"}}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"erase_all\"}}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"mcp__Example__delete_all_records\"}}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"example.purge_data\"}}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"PURGE_DATA\"}}",
		"[{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"},{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"delete_all_records\"}}]",
		"{\"jsonrpc\":\"2.0\",\"method\":\"admin/execute\"}",
	} {
		assertPolicy(t, exampleRequest(http.MethodPost, payload), examplePolicy(), http.StatusForbidden, false)
	}
}

func TestMalformedAndAmbiguousJSON(t *testing.T) {
	for _, payload := range []string{
		"",
		"{}",
		"null",
		"[]",
		"[1]",
		"{\"jsonrpc\":\"1.0\",\"method\":\"tools/list\"}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\"}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"safe\",\"name\":\"delete_all_records\"}}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"safe\",\"Name\":\"delete_all_records\"}}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"method\":\"tools/call\"}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"params\":{\"nested\":{\"a\":1,\"a\":2}}}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"} {\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"",
		"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":4}}",
	} {
		assertPolicy(t, exampleRequest(http.MethodPost, payload), examplePolicy(), http.StatusBadRequest, false)
	}
}

func TestExplicitPolicyAndTransport(t *testing.T) {
	disabled := routing.Route{Mode: "mcp"}
	assertPolicy(t, exampleRequest(http.MethodGet, ""), disabled, http.StatusServiceUnavailable, false)
	assertPolicy(t, exampleRequest(http.MethodGet, ""), examplePolicy(), 0, true)
	assertPolicy(t, exampleRequest(http.MethodDelete, ""), examplePolicy(), 0, true)
	assertPolicy(t, exampleRequest(http.MethodPut, ""), examplePolicy(), http.StatusMethodNotAllowed, false)

	compressed := exampleRequest(http.MethodPost, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}")
	compressed.Header.Set("Content-Encoding", "gzip")
	assertPolicy(t, compressed, examplePolicy(), http.StatusUnsupportedMediaType, false)

	wrongContentType := exampleRequest(http.MethodPost, "method=tools/list")
	wrongContentType.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	assertPolicy(t, wrongContentType, examplePolicy(), http.StatusUnsupportedMediaType, false)

	oversized := exampleRequest(http.MethodPost, strings.Repeat("a", routing.DefaultMCPRequestBytes+1))
	assertPolicy(t, oversized, examplePolicy(), http.StatusRequestEntityTooLarge, false)
}

func TestBatchAndDepthLimits(t *testing.T) {
	allowed := "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}"
	largeBatch := "[" + strings.TrimSuffix(strings.Repeat(allowed+",", maxBatchSize+1), ",") + "]"
	assertPolicy(t, exampleRequest(http.MethodPost, largeBatch), examplePolicy(), http.StatusBadRequest, false)

	deeplyNested := strings.Repeat("[", maxJSONDepth+2) + allowed + strings.Repeat("]", maxJSONDepth+2)
	assertPolicy(t, exampleRequest(http.MethodPost, deeplyNested), examplePolicy(), http.StatusBadRequest, false)

}

func TestClientResponsesAndConfiguredPayloadLimit(t *testing.T) {
	route := examplePolicy()
	for _, payload := range []string{
		`{"jsonrpc":"2.0","id":"server-ping","result":{}}`,
		`{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"Unavailable"}}`,
		`[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`,
		`{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tasks/get","params":{"taskId":"example"}}`,
	} {
		assertPolicy(t, exampleRequest(http.MethodPost, payload), route, 0, true)
	}
	for _, payload := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"Error"}}`,
		`{"jsonrpc":"2.0","id":1,"error":null}`,
		`{"jsonrpc":"2.0","id":1,"Method":"tools/call","result":{}}`,
	} {
		assertPolicy(t, exampleRequest(http.MethodPost, payload), route, http.StatusBadRequest, false)
	}
	payload := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"upload","arguments":{"data":"` +
		strings.Repeat("a", routing.DefaultMCPRequestBytes) + `"}}}`
	assertPolicy(t, exampleRequest(http.MethodPost, payload), route, http.StatusRequestEntityTooLarge, false)
	route.MCPMaxRequestBytes = 2 * routing.DefaultMCPRequestBytes
	assertPolicy(t, exampleRequest(http.MethodPost, payload), route, 0, true)
}
