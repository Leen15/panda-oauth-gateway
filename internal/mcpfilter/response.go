package mcpfilter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"unicode/utf8"
)

const maxResponseBytes = 4 << 20

type toolListContextKey struct{}

type toolListContext struct {
	ids    map[string]bool
	denied []string
}

// withToolListTracking binds tools/list JSON-RPC IDs to the authenticated
// request. The response filter must never infer a request's method from
// untrusted upstream responses.
func withToolListTracking(request *http.Request, payload []byte, denied []string) (*http.Request, error) {
	var messages []json.RawMessage
	if bytes.TrimSpace(payload)[0] == '[' {
		if err := json.Unmarshal(payload, &messages); err != nil {
			return nil, err
		}
	} else {
		messages = []json.RawMessage{payload}
	}
	ids := make(map[string]bool)
	allIDs := make(map[string]bool)
	for _, message := range messages {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(message, &object); err != nil {
			return nil, err
		}
		if object["method"] == nil {
			continue // The server has its own JSON-RPC request ID namespace.
		}
		var method string
		if err := json.Unmarshal(object["method"], &method); err != nil {
			return nil, err
		}
		identifier, hasID := object["id"]
		if hasID {
			key, err := normalizeResponseID(identifier)
			if err != nil || allIDs[key] {
				return nil, errors.New("invalid or reused JSON-RPC request ID")
			}
			allIDs[key] = true
			if method == "tools/list" {
				ids[key] = true
			}
		} else if method == "tools/list" {
			return nil, errors.New("tools/list must have a JSON-RPC request ID")
		}
	}
	if len(ids) == 0 {
		return request, nil
	}
	return request.WithContext(context.WithValue(request.Context(), toolListContextKey{}, toolListContext{
		ids: ids, denied: append([]string(nil), denied...),
	})), nil
}

func normalizeResponseID(raw json.RawMessage) (string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", errors.New("missing JSON-RPC ID")
	}
	if raw[0] == '"' {
		var id string
		if err := json.Unmarshal(raw, &id); err != nil || len(id) > 128 {
			return "", errors.New("invalid JSON-RPC string ID")
		}
		return "s:" + id, nil
	}
	// JSON-RPC numeric IDs must be integral and fit into int64.
	id, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return "", errors.New("invalid JSON-RPC numeric ID")
	}
	return "n:" + strconv.FormatInt(id, 10), nil
}

// FilterResponse runs as the reverse proxy's ModifyResponse hook. It only
// transforms responses for explicitly tracked tools/list calls.
func FilterResponse(response *http.Response) error {
	tracked, ok := response.Request.Context().Value(toolListContextKey{}).(toolListContext)
	if !ok {
		return nil
	}
	if response.StatusCode >= 400 && response.StatusCode <= 599 {
		return nil // Preserve transport errors such as an expired MCP session (404).
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected tools/list HTTP status %d", response.StatusCode)
	}
	if response.Header.Get("Content-Encoding") != "" {
		return errors.New("compressed tools/list response is unsupported")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil {
		return fmt.Errorf("invalid tools/list content type: %w", err)
	}
	if mediaType != "application/json" && mediaType != "text/event-stream" {
		return fmt.Errorf("unexpected tools/list response type %q", mediaType)
	}

	if mediaType == "application/json" {
		payload, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
		_ = response.Body.Close()
		if err != nil || len(payload) > maxResponseBytes {
			return errors.New("tools/list JSON response exceeds limit or could not be read")
		}
		filtered, seen, err := filterJSONResponse(payload, tracked)
		if err != nil || !allToolListsSeen(seen, tracked.ids) {
			return errors.New("malformed, mismatched or unfilterable tools/list JSON response")
		}
		response.Body = io.NopCloser(bytes.NewReader(filtered))
		response.ContentLength = int64(len(filtered))
		response.Header.Set("Content-Length", strconv.Itoa(len(filtered)))
	} else {
		oldBody := response.Body
		reader, writer := io.Pipe()
		response.Body = &filteredStream{PipeReader: reader, upstream: oldBody}
		response.ContentLength = -1
		response.Header.Del("Content-Length")
		go func() {
			err := filterSSE(oldBody, writer, tracked)
			_ = writer.CloseWithError(err)
			_ = oldBody.Close()
		}()
	}
	response.Header.Del("ETag")
	response.Header.Del("Content-MD5")
	response.Header.Set("Cache-Control", "no-store")
	return nil
}

type filteredStream struct {
	*io.PipeReader
	upstream io.Closer
}

func (stream *filteredStream) Close() error {
	_ = stream.upstream.Close()
	return stream.PipeReader.Close()
}

func allToolListsSeen(seen, expected map[string]bool) bool {
	for key := range expected {
		if !seen[key] {
			return false
		}
	}
	return true
}

func filterJSONResponse(payload []byte, tracked toolListContext) ([]byte, map[string]bool, error) {
	if len(payload) > maxResponseBytes || !utf8.Valid(payload) {
		return nil, nil, errors.New("invalid tools/list JSON response")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	if err := validateUniqueJSON(decoder, 0); err != nil {
		return nil, nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("multiple JSON response values")
	}
	trimmed := bytes.TrimSpace(payload)
	seen := make(map[string]bool)
	if len(trimmed) == 0 {
		return nil, nil, errors.New("empty tools/list response")
	}
	if trimmed[0] == '[' {
		var messages []json.RawMessage
		if err := json.Unmarshal(payload, &messages); err != nil || len(messages) == 0 || len(messages) > maxBatchSize {
			return nil, nil, errors.New("invalid JSON-RPC response batch")
		}
		for i, message := range messages {
			sanitized, err := filterMessage(message, tracked, seen)
			if err != nil {
				return nil, nil, err
			}
			messages[i] = sanitized
		}
		result, err := json.Marshal(messages)
		return result, seen, err
	}
	result, err := filterMessage(payload, tracked, seen)
	return result, seen, err
}

func filterMessage(payload []byte, tracked toolListContext, seen map[string]bool) ([]byte, error) {
	var message map[string]json.RawMessage
	if err := json.Unmarshal(payload, &message); err != nil || message == nil {
		return nil, errors.New("invalid JSON-RPC response object")
	}
	var version string
	if err := json.Unmarshal(message["jsonrpc"], &version); err != nil || version != "2.0" {
		return nil, errors.New("invalid JSON-RPC response version")
	}
	if method, hasMethod := message["method"]; hasMethod {
		var name string
		if json.Unmarshal(method, &name) != nil || name == "" || message["result"] != nil || message["error"] != nil {
			return nil, errors.New("invalid server JSON-RPC request or notification")
		}
		return payload, nil
	}
	rawID, hasID := message["id"]
	if !hasID {
		return nil, errors.New("unexpected JSON-RPC response without ID")
	}
	id, err := normalizeResponseID(rawID)
	if err != nil {
		return nil, err
	}
	if !tracked.ids[id] {
		// Do not relay a tools/list-like result with an unexpected ID.
		if hasToolsResult(message["result"]) {
			return nil, errors.New("unmatched tools/list result ID")
		}
		return payload, nil
	}
	if seen[id] {
		return nil, errors.New("duplicate tools/list result ID")
	}
	seen[id] = true
	if _, upstreamError := message["error"]; upstreamError {
		if _, alsoResult := message["result"]; alsoResult {
			return nil, errors.New("JSON-RPC result and error both present")
		}
		return payload, nil
	}

	var result map[string]json.RawMessage
	if err := json.Unmarshal(message["result"], &result); err != nil || result == nil {
		return nil, errors.New("missing tools/list result")
	}
	rawTools, found := result["tools"]
	if !found {
		return nil, errors.New("missing tools/list tools array")
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(rawTools, &tools); err != nil || tools == nil {
		return nil, errors.New("invalid tools/list tools array")
	}
	allowed := make([]json.RawMessage, 0, len(tools))
	for _, tool := range tools {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(tool, &object); err != nil || object == nil {
			return nil, errors.New("invalid tools/list tool")
		}
		var name string
		if err := json.Unmarshal(object["name"], &name); err != nil || name == "" {
			return nil, errors.New("invalid tools/list tool name")
		}
		if isDeniedTool(name, tracked.denied) {
			continue
		}
		allowed = append(allowed, tool)
	}
	result["tools"], err = json.Marshal(allowed)
	if err != nil {
		return nil, err
	}
	message["result"], err = json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return json.Marshal(message)
}

func hasToolsResult(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var result map[string]json.RawMessage
	return json.Unmarshal(raw, &result) == nil && result["tools"] != nil
}

func isDeniedTool(name string, denied []string) bool {
	for _, blocked := range denied {
		if matchesTool(name, blocked) {
			return true
		}
	}
	return false
}

// Each SSE event is buffered independently, filtered, then flushed to the
// client. Unvalidated event data never crosses the gateway boundary.
func filterSSE(upstream io.Reader, destination io.Writer, tracked toolListContext) error {
	reader := bufio.NewReader(upstream)
	seen := make(map[string]bool)
	for {
		event, err := readSSEEvent(reader)
		if errors.Is(err, io.EOF) {
			if !allToolListsSeen(seen, tracked.ids) {
				return errors.New("incomplete tools/list SSE response")
			}
			return nil
		}
		if err != nil {
			return err
		}
		output, err := sanitizeSSEEvent(event, tracked, seen)
		if err != nil {
			return err
		}
		if _, err := destination.Write(output); err != nil {
			return err
		}
	}
}

func readSSEEvent(reader *bufio.Reader) ([]byte, error) {
	var output bytes.Buffer
	for {
		var line bytes.Buffer
		for {
			// ReadSlice bounds memory even when the upstream sends an
			// infinitely long line. It also preserves buffered bytes
			// after the newline for the next SSE event.
			chunk, err := reader.ReadSlice('\n')
			if line.Len()+len(chunk)+output.Len() > maxResponseBytes {
				return nil, errors.New("SSE event exceeds size limit")
			}
			line.Write(chunk)
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if err != nil {
				if errors.Is(err, io.EOF) && output.Len() == 0 && line.Len() == 0 {
					return nil, io.EOF
				}
				return nil, errors.New("unterminated SSE event")
			}
			break
		}
		output.Write(line.Bytes())
		if len(bytes.TrimSpace(line.Bytes())) == 0 {
			return output.Bytes(), nil
		}
	}
}
func sanitizeSSEEvent(event []byte, tracked toolListContext, seen map[string]bool) ([]byte, error) {
	lines := bytes.SplitAfter(event, []byte("\n"))
	values := make([][]byte, 0)
	for _, line := range lines {
		line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if bytes.HasPrefix(line, []byte("data:")) {
			value := line[len("data:"):]
			value = bytes.TrimPrefix(value, []byte(" "))
			values = append(values, value)
		}
	}
	if len(values) == 0 {
		return event, nil
	}
	data := bytes.Join(values, []byte("\n"))
	if len(bytes.TrimSpace(data)) == 0 {
		return event, nil
	}
	sanitized, changed, err := filterJSONResponse(data, tracked)
	if err != nil {
		return nil, err
	}
	for key := range changed {
		if seen[key] {
			return nil, errors.New("duplicate tools/list SSE response")
		}
		seen[key] = true
	}
	var output bytes.Buffer
	inserted := false
	for _, line := range lines {
		clean := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if bytes.HasPrefix(clean, []byte("data:")) {
			if !inserted {
				output.WriteString("data: ")
				output.Write(sanitized)
				output.WriteByte('\n')
				inserted = true
			}
		} else {
			output.Write(line)
		}
	}
	return output.Bytes(), nil
}
