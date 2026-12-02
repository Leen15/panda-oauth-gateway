package mcpfilter

import (
	"context"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

type auditContextKey struct{}
type auditDetails struct {
	method string
	tool   string
	reason string
}

// Audit exposes only bounded MCP names, never params, arguments or credentials.
func Audit(request *http.Request) (string, string) {
	value, _ := request.Context().Value(auditContextKey{}).(auditDetails)
	return value.method, value.tool
}

// Reason returns a fixed machine-readable rejection reason.
func Reason(request *http.Request) string {
	value, _ := request.Context().Value(auditContextKey{}).(auditDetails)
	return value.reason
}

func withAudit(request *http.Request, details auditDetails) *http.Request {
	return request.WithContext(context.WithValue(request.Context(), auditContextKey{}, details))
}

// Bound both individual names and batch aggregates to prevent log amplification.
func appendAuditName(current, name string) string {
	var safe strings.Builder
	for _, char := range name {
		if unicode.IsControl(char) || unicode.Is(unicode.Cf, char) {
			continue
		}
		if safe.Len()+len(string(char)) > 128 {
			break
		}
		safe.WriteRune(char)
	}
	if safe.Len() == 0 {
		return current
	}
	if current != "" {
		current += ","
	}
	result := current + safe.String()
	if len(result) > 1024 {
		result = result[:1024]
		for !utf8.ValidString(result) {
			result = result[:len(result)-1]
		}
	}
	return result
}
