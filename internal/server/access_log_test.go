package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Leen15/panda-oauth-gateway/internal/policy"
)

func TestAccessLogJSONIncludesFinalStatusAndTiming(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusTeapot)
	}))
	defer upstream.Close()
	handler := fixtureHandler(t, upstream.URL, fakeAuthenticator{
		principal: policy.Principal{Email: "owner@example.test", Kind: "browser"},
	})

	request := httptest.NewRequest(http.MethodGet, "https://app.example.test/admin/orders?access_token=hidden-secret", nil)
	request.Header.Set("Authorization", "Bearer hidden-secret")
	request.Header.Set("Cookie", "private_session=hidden-secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusTeapot {
		t.Fatalf("unexpected proxied status: %d", recorder.Code)
	}

	var accesses []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("log is not JSON: %v: %s", err, line)
		}
		if record["msg"] == "http_access" {
			accesses = append(accesses, record)
		}
	}
	if len(accesses) != 1 {
		t.Fatalf("expected one HTTP access log, got %d: %s", len(accesses), output.String())
	}
	entry := accesses[0]
	if entry["request_id"] != recorder.Header().Get("X-Request-ID") ||
		entry["host"] != "app.example.test" || entry["method"] != "GET" ||
		entry["path"] != "/admin/orders" || entry["status"] != float64(http.StatusTeapot) {
		t.Fatalf("unexpected HTTP access log: %+v", entry)
	}
	if duration, ok := entry["duration_ms"].(float64); !ok || duration < 0 {
		t.Fatalf("invalid request duration: %+v", entry)
	}
	if strings.Contains(output.String(), "hidden-secret") || strings.Contains(output.String(), "access_token") {
		t.Fatal("secret, query or cookie leaked into access log")
	}
}

func TestAccessLogsRejectedAndRedirectedRequests(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	handler := fixtureHandler(t, "http://localhost:1", fakeAuthenticator{err: errors.New("missing session")})
	tests := []struct {
		path string
		code int
	}{
		{"/admin/subpath", http.StatusUnauthorized},
		{"/admin//private", http.StatusBadRequest},
		{"/unconfigured", http.StatusNotFound},
	}
	for _, tt := range tests {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.test"+tt.path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tt.code {
			t.Fatalf("%s: status %d, expected %d", tt.path, rec.Code, tt.code)
		}
	}
	count := 0
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if record["msg"] == "http_access" {
			count++
		}
	}
	if count != len(tests) {
		t.Fatalf("expected %d access logs, got %d", len(tests), count)
	}
}

func TestStatusWriterPreservesStreamingAndImplicitStatuses(t *testing.T) {
	recorder := httptest.NewRecorder()
	writer := &statusWriter{ResponseWriter: recorder}
	if _, err := io.Copy(writer, strings.NewReader("first")); err != nil {
		t.Fatal(err)
	}
	if writer.Status() != http.StatusOK {
		t.Fatalf("implicit write status = %d", writer.Status())
	}
	writer.WriteHeader(http.StatusForbidden)
	if recorder.Code != http.StatusOK || recorder.Body.String() != "first" {
		t.Fatalf("response was corrupted: %d %q", recorder.Code, recorder.Body.String())
	}

	flushed := httptest.NewRecorder()
	stream := &statusWriter{ResponseWriter: flushed}
	stream.Header().Set("Content-Type", "text/event-stream")
	if _, err := stream.Write([]byte("data: ping\n\n")); err != nil {
		t.Fatal(err)
	}
	if err := stream.FlushError(); err != nil {
		t.Fatalf("SSE flush failed: %v", err)
	}
	if !flushed.Flushed || flushed.Code != http.StatusOK ||
		flushed.Body.String() != "data: ping\n\n" {
		t.Fatal("flushed event stream was buffered or changed")
	}
}

func TestAccessLogRecordsRedirectAndUpstreamError(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	redirectBackend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, "/new-location", http.StatusFound)
	}))
	defer redirectBackend.Close()

	cases := []struct {
		upstream string
		status   int
	}{
		{redirectBackend.URL, http.StatusFound},
		{"http://127.0.0.1:1", http.StatusBadGateway},
	}
	for _, testCase := range cases {
		handler := fixtureHandler(t, testCase.upstream, fakeAuthenticator{
			principal: policy.Principal{Email: "owner@example.test", Kind: "browser"},
		})
		req := httptest.NewRequest(http.MethodGet, "https://app.example.test/admin/page", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != testCase.status {
			t.Fatalf("wanted HTTP %d, got %d", testCase.status, rec.Code)
		}
	}
	var statuses []int
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if record["msg"] == "http_access" {
			statuses = append(statuses, int(record["status"].(float64)))
		}
	}
	if len(statuses) != len(cases) {
		t.Fatalf("expected %d access logs, got %d: %v", len(cases), len(statuses), statuses)
	}
	for index, testCase := range cases {
		if statuses[index] != testCase.status {
			t.Fatalf("access log %d recorded HTTP %d instead of HTTP %d", index, statuses[index], testCase.status)
		}
	}
}

func TestStatusWriterUsesFinalStatusAfterInformationalResponse(t *testing.T) {
	recorder := httptest.NewRecorder()
	writer := &statusWriter{ResponseWriter: recorder}
	writer.WriteHeader(http.StatusEarlyHints)
	if writer.status.Load() != 0 {
		t.Fatal("provisional 103 was recorded as final response")
	}
	writer.WriteHeader(http.StatusAccepted)
	if writer.Status() != http.StatusAccepted {
		t.Fatalf("expected final status 202, got %d", writer.Status())
	}
}
