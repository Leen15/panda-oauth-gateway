package mcpfilter

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

const (
	maxJSONDepth = 32
	maxBatchSize = 32
)

var allowedMethods = map[string]bool{
	"server/discover":                  true,
	"initialize":                       true,
	"ping":                             true,
	"notifications/initialized":        true,
	"notifications/cancelled":          true,
	"notifications/progress":           true,
	"tools/list":                       true,
	"tools/call":                       true,
	"resources/list":                   true,
	"resources/templates/list":         true,
	"resources/read":                   true,
	"resources/subscribe":              true,
	"resources/unsubscribe":            true,
	"prompts/list":                     true,
	"prompts/get":                      true,
	"completion/complete":              true,
	"logging/setLevel":                 true,
	"notifications/roots/list_changed": true,
	"tasks/get":                        true,
	"tasks/result":                     true,
	"tasks/list":                       true,
	"tasks/cancel":                     true,
	"subscriptions/listen":             true,
}

type deniedError struct{ reason string }

func (*deniedError) Error() string { return "MCP tool or method denied" }

// Enforce checks authenticated MCP requests before connecting to the upstream.
// MCP routes without an explicit tool policy remain closed.
func Enforce(w http.ResponseWriter, r *http.Request, route routing.Route) bool {
	status, code := Inspect(r, route)
	if status == 0 {
		return true
	}
	if status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", "GET, POST, DELETE")
	}
	reject(w, status, code)
	return false
}

// Inspect validates once and retains safe audit details even on rejection.
func Inspect(r *http.Request, route routing.Route) (status int, code string) {
	details := auditDetails{}
	defer func() {
		if status != 0 && details.reason == "" {
			details.reason = code
		}
		*r = *withAudit(r, details)
	}()
	if route.Mode != "mcp" || (len(route.MCPDeniedTools) == 0 && route.MCPToolPolicy != routing.MCPAllowAllTools) {
		return http.StatusServiceUnavailable, "mcp_tool_policy_pending"
	}

	switch r.Method {
	case http.MethodGet, http.MethodDelete:
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Content-Encoding") != "" {
			return http.StatusBadRequest, "invalid_mcp_request"
		}
		return 0, ""
	case http.MethodPost:
		if r.Header.Get("Content-Encoding") != "" || len(r.Header.Values("Content-Type")) != 1 {
			return http.StatusUnsupportedMediaType, "unsupported_mcp_content_type"
		}
		mediaType, parameters, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			return http.StatusUnsupportedMediaType, "unsupported_mcp_content_type"
		}
		for key, value := range parameters {
			if key != "charset" || !strings.EqualFold(value, "utf-8") {
				return http.StatusUnsupportedMediaType, "unsupported_mcp_content_type"
			}
		}
		maxRequestBytes := route.MCPRequestLimit()
		if r.ContentLength > int64(maxRequestBytes) {
			return http.StatusRequestEntityTooLarge, "mcp_request_too_large"
		}
		payload, err := io.ReadAll(io.LimitReader(r.Body, int64(maxRequestBytes)+1))
		if err != nil {
			return http.StatusBadRequest, "invalid_mcp_request"
		}
		if len(payload) > maxRequestBytes {
			return http.StatusRequestEntityTooLarge, "mcp_request_too_large"
		}
		if err := validatePayload(payload, route.MCPDeniedTools, &details); err != nil {
			var denied *deniedError
			if errors.As(err, &denied) {
				details.reason = denied.reason
				return http.StatusForbidden, "mcp_method_or_tool_denied"
			} else {
				details.reason = "invalid_json_rpc"
				return http.StatusBadRequest, "invalid_mcp_json_rpc"
			}
		}

		trackedRequest, err := withToolListTracking(r, payload, route.MCPDeniedTools)
		if err != nil {
			details.reason = "invalid_json_rpc"
			return http.StatusBadRequest, "invalid_mcp_json_rpc"
		}
		*r = *trackedRequest
		r.Body = io.NopCloser(bytes.NewReader(payload))
		r.ContentLength = int64(len(payload))
		r.TransferEncoding = nil
		return 0, ""
	default:
		return http.StatusMethodNotAllowed, "unsupported_mcp_method"
	}
}

func validatePayload(payload []byte, denied []string, audit *auditDetails) error {
	payload = bytes.TrimSpace(payload)
	if len(payload) == 0 || !utf8.Valid(payload) {
		return errors.New("empty or invalid UTF-8 JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	if err := validateUniqueJSON(decoder, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON documents")
	}
	if payload[0] != '[' {
		return validateMessage(payload, denied, audit)
	}

	var batch []json.RawMessage
	if err := json.Unmarshal(payload, &batch); err != nil || len(batch) == 0 || len(batch) > maxBatchSize {
		return errors.New("invalid JSON-RPC batch")
	}
	var firstError error
	for _, request := range batch {
		if err := validateMessage(request, denied, audit); err != nil && firstError == nil {
			firstError = err
		}
	}
	return firstError
}

func validateMessage(raw []byte, denied []string, audit *auditDetails) error {
	var request map[string]json.RawMessage
	if err := json.Unmarshal(raw, &request); err != nil || request == nil {
		return errors.New("invalid JSON-RPC message")
	}
	for key := range request {
		if (key != "method" && strings.EqualFold(key, "method")) ||
			(key != "params" && strings.EqualFold(key, "params")) ||
			(key != "jsonrpc" && strings.EqualFold(key, "jsonrpc")) ||
			(key != "id" && strings.EqualFold(key, "id")) ||
			(key != "result" && strings.EqualFold(key, "result")) ||
			(key != "error" && strings.EqualFold(key, "error")) {
			return errors.New("ambiguous JSON-RPC key")
		}
	}
	var method string
	methodErr := json.Unmarshal(request["method"], &method)
	if methodErr == nil {
		audit.method = appendAuditName(audit.method, method)
	}
	var name string
	var toolErr error
	if method == "tools/call" {
		name, toolErr = toolName(request["params"])
		audit.tool = appendAuditName(audit.tool, name)
	}
	var version string
	if json.Unmarshal(request["jsonrpc"], &version) != nil || version != "2.0" {
		return errors.New("invalid JSON-RPC version")
	}
	if _, hasMethod := request["method"]; !hasMethod {
		return validateResponse(request)
	}
	if methodErr != nil || method == "" {
		return errors.New("invalid JSON-RPC method")
	}
	if !allowedMethods[method] {
		return &deniedError{reason: "method_not_allowed"}
	}
	if request["result"] != nil || request["error"] != nil {
		return errors.New("JSON-RPC request contains a response field")
	}
	if method != "tools/call" {
		return nil
	}

	if toolErr != nil {
		return toolErr
	}
	if isDeniedTool(name, denied) {
		return &deniedError{reason: "tool_denied"}
	}
	return nil
}

func toolName(raw json.RawMessage) (string, error) {
	var params map[string]json.RawMessage
	if json.Unmarshal(raw, &params) != nil || params == nil {
		return "", errors.New("invalid tools/call parameters")
	}
	for key := range params {
		if key != "name" && strings.EqualFold(key, "name") {
			return "", errors.New("ambiguous tool name")
		}
	}
	var name string
	if json.Unmarshal(params["name"], &name) != nil {
		return "", errors.New("invalid tool name")
	}
	if name == "" || len(name) > 256 || strings.TrimSpace(name) != name {
		return name, errors.New("invalid tool name")
	}
	return name, nil
}

func validateResponse(response map[string]json.RawMessage) error {
	if _, err := normalizeResponseID(response["id"]); err != nil {
		return err
	}
	result, rpcError := response["result"], response["error"]
	if (result == nil) == (rpcError == nil) || response["params"] != nil {
		return errors.New("invalid JSON-RPC response fields")
	}
	if rpcError == nil {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rpcError, &fields); err != nil {
		return errors.New("invalid JSON-RPC error object")
	}
	var code *int64
	var message *string
	if json.Unmarshal(fields["code"], &code) != nil || code == nil ||
		json.Unmarshal(fields["message"], &message) != nil || message == nil {
		return errors.New("invalid JSON-RPC error fields")
	}
	return nil
}

func matchesTool(actual, blocked string) bool {
	actual = strings.ToLower(actual)
	blocked = strings.ToLower(blocked)
	return actual == blocked ||
		strings.HasSuffix(actual, "__"+blocked) ||
		strings.HasSuffix(actual, "/"+blocked) ||
		strings.HasSuffix(actual, "."+blocked)
}

// validateUniqueJSON ensures the backend cannot interpret duplicate keys
// differently from the gateway, including keys inside batches and params.
func validateUniqueJSON(decoder *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nesting limit exceeded")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, valid := keyToken.(string)
			if !valid || seen[key] {
				return errors.New("invalid or duplicate JSON key")
			}
			seen[key] = true
			if err := validateUniqueJSON(decoder, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := validateUniqueJSON(decoder, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	_, err = decoder.Token()
	return err
}

func reject(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": code})
}
