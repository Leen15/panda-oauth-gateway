package mcpfilter

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

const listRequest = `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`
const listResult = `{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"recall","inputSchema":{}},{"name":"delete_all_records","inputSchema":{}},{"name":"mcp__Example__purge_data","inputSchema":{}},{"name":"erase_all","inputSchema":{}}],"nextCursor":"page-2","resultType":"complete"}}`

func trackedToolsList(t *testing.T, requestBody string) *http.Request {
	t.Helper()
	request := exampleRequest(http.MethodPost, requestBody)
	tracked, err := withToolListTracking(request, []byte(requestBody), []string{"delete_all_records", "purge_data", "erase_all"})
	if err != nil {
		t.Fatal(err)
	}
	return tracked
}

func upstreamResponse(t *testing.T, request *http.Request, contentType, payload string) *http.Response {
	t.Helper()
	return &http.Response{
		Request:    request,
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type": []string{contentType},
			"ETag":         []string{`"old-hash"`},
		},
		Body:          io.NopCloser(strings.NewReader(payload)),
		ContentLength: int64(len(payload)),
	}
}

func TestFilterJSONToolListPreservesMetadata(t *testing.T) {
	response := upstreamResponse(t, trackedToolsList(t, listRequest), "application/json", listResult)
	if err := FilterResponse(response); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("delete_all_records")) || bytes.Contains(body, []byte("purge_data")) ||
		bytes.Contains(body, []byte("erase_all")) {
		t.Fatalf("denied tools leaked: %s", body)
	}
	if !bytes.Contains(body, []byte("recall")) || !bytes.Contains(body, []byte("page-2")) ||
		!bytes.Contains(body, []byte("resultType")) {
		t.Fatalf("safe tool or pagination metadata missing: %s", body)
	}
	if response.ContentLength != int64(len(body)) || response.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Fatalf("mismatched filtered Content-Length: %v", response.ContentLength)
	}
	if response.Header.Get("ETag") != "" || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("unsafe caching headers were preserved")
	}
}

func TestFilterBatchedToolResponses(t *testing.T) {
	request := `[{"jsonrpc":"2.0","id":7,"method":"tools/list"},{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"recall"}}]`
	responseBody := `[{"jsonrpc":"2.0","id":8,"result":{"content":[{"type":"text","text":"safe"}]}},` + listResult + `]`
	response := upstreamResponse(t, trackedToolsList(t, request), "application/json", responseBody)
	if err := FilterResponse(response); err != nil {
		t.Fatal(err)
	}
	result, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(result, []byte("delete_all_records")) || !bytes.Contains(result, []byte("safe")) {
		t.Fatalf("batch response incorrectly filtered: %s", result)
	}
}

func TestFilterJSONRejectsMalformedOrMismatchedResults(t *testing.T) {
	cases := []string{
		`{"jsonrpc":"2.0","id":8,"result":{"tools":[{"name":"delete_all_records"}]}}`,
		`{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"recall"}],"tools":[{"name":"delete_all_records"}]}}`,
		`{"jsonrpc":"2.0","id":7,"result":{"tools":null}}`,
		`{"jsonrpc":"2.0","id":7,"result":{}}`,
		`{"jsonrpc":"2.0","id":7,"result":{"tools":[{"description":"no name"}]}}`,
		`{"jsonrpc":"2.0","id":7,"result":{"tools":{} }}`,
		`{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"recall"}]}} {"jsonrpc":"2.0","id":8}`,
	}
	for _, body := range cases {
		response := upstreamResponse(t, trackedToolsList(t, listRequest), "application/json", body)
		if err := FilterResponse(response); err == nil {
			t.Fatalf("malformed response accepted: %s", body)
		}
	}
}

func TestFilterFailsClosedForUnexpectedResponseTypes(t *testing.T) {
	for _, contentType := range []string{"text/html", "application/octet-stream", ""} {
		response := upstreamResponse(t, trackedToolsList(t, listRequest), contentType, listResult)
		if FilterResponse(response) == nil {
			t.Fatalf("unexpected content type %q accepted", contentType)
		}
	}
	response := upstreamResponse(t, trackedToolsList(t, listRequest), "application/json", listResult)
	response.Header.Set("Content-Encoding", "gzip")
	if FilterResponse(response) == nil {
		t.Fatal("compressed tool list was accepted")
	}
	response = upstreamResponse(t, trackedToolsList(t, listRequest), "application/json",
		strings.Repeat("x", maxResponseBytes+1))
	if FilterResponse(response) == nil {
		t.Fatal("oversized tool list was accepted")
	}
}

func TestFilterSSEPreservesNotificationsAndSanitizesTools(t *testing.T) {
	input := ": heartbeat\n\n" +
		"event: message\ndata: " + `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}` + "\n\n" +
		"event: message\ndata: " + `{"jsonrpc":"2.0","id":7,"method":"ping"}` + "\n\n" +
		"id: event-7\nevent: message\ndata: " + listResult + "\n\n"
	response := upstreamResponse(t, trackedToolsList(t, listRequest), "text/event-stream", input)
	if err := FilterResponse(response); err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), ": heartbeat") ||
		!strings.Contains(string(body), "event-7") ||
		!strings.Contains(string(body), "notifications/progress") ||
		!strings.Contains(string(body), `"method":"ping"`) ||
		!strings.Contains(string(body), "recall") ||
		strings.Contains(string(body), "delete_all_records") ||
		strings.Contains(string(body), "purge_data") ||
		strings.Contains(string(body), "erase_all") {
		t.Fatalf("incorrect filtered SSE body: %s", body)
	}
}

func TestFilterSSEFailsClosedOnInvalidEvent(t *testing.T) {
	input := "event: message\ndata: " + `{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"recall","name":"delete_all_records"}]}}` + "\n\n"
	response := upstreamResponse(t, trackedToolsList(t, listRequest), "text/event-stream", input)
	if err := FilterResponse(response); err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err == nil || strings.Contains(string(data), "delete_all_records") {
		t.Fatalf("invalid SSE event was forwarded: %s, %v", data, err)
	}
}

func TestToolListTrackingRejectsMissingAndDuplicateIDs(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":null,"method":"tools/list"}`,
		`[{"jsonrpc":"2.0","id":3,"method":"tools/list"},{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"recall"}}]`,
	} {
		_, err := withToolListTracking(exampleRequest(http.MethodPost, body), []byte(body), nil)
		if err == nil {
			t.Fatalf("invalid tool list tracking accepted: %s", body)
		}
	}
	_, err := withToolListTracking(exampleRequest(http.MethodPost, listRequest), []byte(listRequest), nil)
	if err != nil {
		t.Fatal(err)
	}
}

func TestFilterPreservesMCPSessionExpiredStatus(t *testing.T) {
	response := upstreamResponse(t, trackedToolsList(t, listRequest), "text/plain", "session expired")
	response.StatusCode = http.StatusNotFound
	defer response.Body.Close()
	if err := FilterResponse(response); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("upstream session expiry returned %d", response.StatusCode)
	}
}
