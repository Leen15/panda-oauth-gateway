package routing

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
)

const MCPAllowAllTools = "allow_all"

const (
	maxRoutesFileBytes     = 1 << 20
	DefaultMCPRequestBytes = 1 << 20
	maxMCPRequestBytes     = 16 << 20
)

var hostPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)

type Route struct {
	Host               string   `json:"host"`
	PathPrefix         string   `json:"path_prefix"`
	Upstream           string   `json:"upstream"`
	Mode               string   `json:"mode"`
	AllowedEmails      []string `json:"allowed_emails"`
	PreserveHost       bool     `json:"preserve_host,omitempty"`
	MCPDeniedTools     []string `json:"mcp_denied_tools,omitempty"`
	IdentityAudience   string   `json:"identity_audience,omitempty"`
	IdentityHeader     string   `json:"identity_header,omitempty"`
	IdentityIssuer     string   `json:"identity_issuer,omitempty"`
	IdentityAlgorithm  string   `json:"identity_algorithm,omitempty"`
	MCPToolPolicy      string   `json:"mcp_tool_policy,omitempty"`
	MCPMaxRequestBytes int      `json:"mcp_max_request_bytes,omitempty"`
}
type File struct {
	Routes []Route `json:"routes"`
}

// ValidateIssuerHost reserves the issuer hostname for gateway endpoints.
func ValidateIssuerHost(routes []Route, issuer string) error {
	origin, err := url.Parse(issuer)
	if err != nil || origin.Hostname() == "" {
		return errors.New("invalid OAuth issuer host")
	}
	host := strings.TrimSuffix(strings.ToLower(origin.Hostname()), ".")
	for _, route := range routes {
		if route.Host == host {
			return fmt.Errorf("route %q on %q conflicts with the OAuth issuer host", route.PathPrefix, host)
		}
	}
	return nil
}

func LoadFile(filename string) ([]Route, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, maxRoutesFileBytes+1))
	decoder.DisallowUnknownFields()
	var config File
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("decode route configuration: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("route configuration must contain one JSON document")
	}
	if err := Validate(config.Routes); err != nil {
		return nil, err
	}
	return config.Routes, nil
}
func Validate(routes []Route) error {
	seen := map[string]struct{}{}
	for i, route := range routes {
		if route.Host != strings.ToLower(route.Host) || len(route.Host) > 253 || !hostPattern.MatchString(route.Host) || strings.Contains(route.Host, "..") {
			return fmt.Errorf("route %d: host must be a lowercase DNS name without wildcard or port", i)
		}
		if route.PathPrefix == "" || route.PathPrefix[0] != '/' || strings.Contains(route.PathPrefix, "?") || strings.Contains(route.PathPrefix, "#") || !cleanPath(route.PathPrefix) {
			return fmt.Errorf("route %d: path_prefix must be a canonical absolute path", i)
		}
		if route.Mode != "browser" && route.Mode != "mcp" && route.Mode != "public" && route.Mode != "public_health" {
			return fmt.Errorf("route %d: invalid mode", i)
		}
		if route.Mode == "public" && (route.PathPrefix == "/" || len(route.AllowedEmails) != 0) {
			return fmt.Errorf("route %d: public requires a path_prefix other than / and no allowed_emails", i)
		}
		if route.Mode == "public_health" {
			if route.PathPrefix == "/" || route.IdentityAudience != "" || route.IdentityHeader != "" ||
				route.IdentityIssuer != "" || route.IdentityAlgorithm != "" ||
				len(route.AllowedEmails) != 0 || len(route.MCPDeniedTools) != 0 || route.MCPToolPolicy != "" {
				return fmt.Errorf("route %d: public_health must be an exact, unauthenticated health path only", i)
			}
		}
		upstream, err := url.Parse(route.Upstream)
		if err != nil || upstream.Host == "" || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.User != nil || upstream.RawQuery != "" || upstream.Fragment != "" || upstream.Path != "" || upstream.RawPath != "" {
			return fmt.Errorf("route %d: upstream must be an absolute HTTP(S) origin with no path, query, fragment or credentials", i)
		}
		if route.Mode != "mcp" && len(route.MCPDeniedTools) > 0 {
			return fmt.Errorf("route %d: mcp_denied_tools only applies to MCP routes", i)
		}
		if route.MCPToolPolicy != "" {
			if route.MCPToolPolicy != MCPAllowAllTools {
				return fmt.Errorf("route %d: unsupported mcp_tool_policy %q", i, route.MCPToolPolicy)
			}
			if route.Mode != "mcp" || len(route.MCPDeniedTools) != 0 {
				return fmt.Errorf("route %d: mcp_tool_policy allow_all requires MCP mode and no denied tools", i)
			}
		}
		if route.MCPMaxRequestBytes != 0 && (route.Mode != "mcp" || route.MCPMaxRequestBytes < 1 || route.MCPMaxRequestBytes > maxMCPRequestBytes) {
			return fmt.Errorf("route %d: mcp_max_request_bytes must be between 1 and %d and requires MCP mode", i, maxMCPRequestBytes)
		}
		seenTools := map[string]bool{}
		for _, tool := range route.MCPDeniedTools {
			if tool == "" || len(tool) > 128 || strings.TrimSpace(tool) != tool ||
				seenTools[strings.ToLower(tool)] {
				return fmt.Errorf("route %d: invalid or duplicate MCP denied tool", i)
			}
			seenTools[strings.ToLower(tool)] = true
		}
		if route.IdentityAudience != "" {
			if route.Mode == "public" || route.Mode == "public_health" || len(route.IdentityAudience) > 255 ||
				strings.TrimSpace(route.IdentityAudience) != route.IdentityAudience ||
				strings.ContainsAny(route.IdentityAudience, " \t\n\r") {
				return fmt.Errorf("route %d: identity_audience must be a nonempty whitespace-free identifier", i)
			}
		}
		if route.IdentityAudience == "" && (route.IdentityHeader != "" || route.IdentityIssuer != "" || route.IdentityAlgorithm != "") {
			return fmt.Errorf("route %d: identity options require identity_audience", i)
		}
		if route.IdentityAudience != "" {
			header := route.IdentityHeaderName()
			if !strings.HasPrefix(header, "X-") || header == "X-Forwarded-For" || header == "X-Forwarded-Host" ||
				header == "X-Forwarded-Proto" || header == "X-Auth-Request-Email" || !ValidHeaderName(header) {
				return fmt.Errorf("route %d: invalid identity header", i)
			}
			if route.IdentityAlgorithm != "" && route.IdentityAlgorithm != "EdDSA" && route.IdentityAlgorithm != "ES256" {
				return fmt.Errorf("route %d: invalid identity algorithm", i)
			}
			if route.IdentityIssuer != "" && (len(route.IdentityIssuer) > 255 || strings.TrimSpace(route.IdentityIssuer) != route.IdentityIssuer ||
				strings.ContainsAny(route.IdentityIssuer, " \t\r\n/?#@")) {
				return fmt.Errorf("route %d: invalid identity issuer", i)
			}
		}
		if route.Mode != "public" && route.Mode != "public_health" && len(route.AllowedEmails) == 0 {
			return fmt.Errorf("route %d: allowed_emails cannot be empty", i)
		}
		for _, email := range route.AllowedEmails {
			addr, err := mail.ParseAddress(email)
			if err != nil || addr.Address != email || strings.ToLower(email) != email {
				return fmt.Errorf("route %d: allowed_emails must contain lowercase mailbox addresses", i)
			}
		}
		key := route.Host + "\x00" + route.PathPrefix
		if _, found := seen[key]; found {
			return fmt.Errorf("route %d: duplicate host and path_prefix", i)
		}
		seen[key] = struct{}{}
	}
	return nil
}
func (route Route) MCPRequestLimit() int {
	if route.MCPMaxRequestBytes > 0 {
		return route.MCPMaxRequestBytes
	}
	return DefaultMCPRequestBytes
}

func (route Route) IdentityHeaderName() string {
	if route.IdentityHeader == "" {
		return "X-Gateway-Identity"
	}
	return http.CanonicalHeaderKey(route.IdentityHeader)
}

func ValidHeaderName(value string) bool {
	for _, character := range value {
		if character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' ||
			character >= '0' && character <= '9' || character == '-' {
			continue
		}
		return false
	}
	return value != ""
}

func Match(routes []Route, hostname, requestPath string) (Route, bool) {
	var best Route
	var found bool
	for _, route := range routes {
		if route.Host != hostname || (route.Mode == "public_health" && route.PathPrefix != requestPath) ||
			(route.Mode != "public_health" && !matchesPrefix(route.PathPrefix, requestPath)) {
			continue
		}
		if !found || len(route.PathPrefix) > len(best.PathPrefix) {
			best, found = route, true
		}
	}
	return best, found
}
func matchesPrefix(prefix, requestPath string) bool {
	if strings.HasSuffix(prefix, "/") && requestPath == strings.TrimSuffix(prefix, "/") {
		return true
	}
	if prefix == "/" {
		return strings.HasPrefix(requestPath, "/")
	}
	if prefix == requestPath || strings.HasPrefix(requestPath, prefix) && strings.HasSuffix(prefix, "/") {
		return true
	}
	return strings.HasPrefix(requestPath, prefix+"/")
}
func ConflictsWithMCP(routes []Route, hostname, requestPath string) bool {
	for _, route := range routes {
		if route.Mode != "mcp" || route.Host != hostname {
			continue
		}
		prefix := strings.TrimSuffix(route.PathPrefix, "/")
		if prefix == "" {
			return true
		}
		candidate := requestPath
		limit := strings.Count(prefix, "/") + 2
		parts := strings.SplitN(requestPath, "/", limit)
		if len(parts) == limit {
			candidate = requestPath[:len(requestPath)-len(parts[len(parts)-1])-1]
		}
		if strings.EqualFold(candidate, prefix) {
			return true
		}
	}
	return false
}

func SafePath(requestPath string) bool {
	return strings.HasPrefix(requestPath, "/") && cleanPath(requestPath)
}
func cleanPath(value string) bool {
	return path.Clean(value) == value || value != "/" && strings.HasSuffix(value, "/") && path.Clean(value) == strings.TrimSuffix(value, "/")
}
