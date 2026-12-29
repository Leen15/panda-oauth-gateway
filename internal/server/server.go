package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/auth"
	"github.com/Leen15/panda-oauth-gateway/internal/browser"
	"github.com/Leen15/panda-oauth-gateway/internal/clientip"
	"github.com/Leen15/panda-oauth-gateway/internal/identity"
	"github.com/Leen15/panda-oauth-gateway/internal/mcpfilter"
	"github.com/Leen15/panda-oauth-gateway/internal/mcpoauth"
	"github.com/Leen15/panda-oauth-gateway/internal/policy"
	"github.com/Leen15/panda-oauth-gateway/internal/proxy"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

const ProbeHost = "panda-probe.invalid"
const defaultJWKSPath = "/.well-known/jwks.json"
const authBodyReadTimeout = 10 * time.Second

func withAuthBodyReadDeadline(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(authBodyReadTimeout))
		if err != nil && !errors.Is(err, http.ErrNotSupported) {
			http.Error(w, "request unavailable", http.StatusServiceUnavailable)
			return
		}
		// Keep the deadline during net/http's automatic drain of unread bodies.
		// net/http uses a new deadline for the next request or HTTP/2 stream.
		next(w, r)
	}
}

type Pinger interface{ Ping(context.Context) error }

type Options struct {
	Routes                []routing.Route
	Authenticator         auth.Authenticator
	Browser               *browser.Browser
	MCP                   *mcpoauth.Server
	Identity              *identity.Signer
	IdentityES256         *identity.Signer
	IdentityES256JWKSPath string
	StripIdentityHeaders  []string
	PublicScheme          string
	TrustedProxyCIDRs     []netip.Prefix
}

func NewHandler(store Pinger) http.Handler {
	handler, _ := NewHandlerWithOptions(store, Options{PublicScheme: "http"})
	return handler
}

func NewHandlerWithOptions(store Pinger, options Options) (http.Handler, error) {
	if err := routing.Validate(options.Routes); err != nil {
		return nil, err
	}
	stripHeaders := append([]string(nil), options.StripIdentityHeaders...)
	for _, header := range stripHeaders {
		if !routing.ValidHeaderName(header) {
			return nil, fmt.Errorf("invalid identity header to strip: %q", header)
		}
	}
	for _, route := range options.Routes {
		if route.Host == ProbeHost {
			return nil, fmt.Errorf("%s is reserved for gateway probes", ProbeHost)
		}
		if route.IdentityAudience != "" {
			stripHeaders = append(stripHeaders, route.IdentityHeaderName())
			signer := options.Identity
			if route.IdentityAlgorithm == "ES256" {
				signer = options.IdentityES256
			}
			if signer == nil || (route.IdentityAlgorithm == "ES256" && signer.Algorithm() != "ES256") ||
				(route.IdentityAlgorithm != "ES256" && signer.Algorithm() != "EdDSA") {
				return nil, fmt.Errorf("route %q requires a configured %s identity signing key", route.Host, route.IdentityAlgorithm)
			}
		}
	}
	if options.PublicScheme != "http" && options.PublicScheme != "https" {
		return nil, fmt.Errorf("public scheme must be http or https")
	}
	authenticator := options.Authenticator
	if options.Browser != nil {
		authenticator = options.Browser
	}
	if authenticator == nil {
		authenticator = auth.DenyAll{}
	}
	proxies := make(map[string]http.Handler, len(options.Routes))
	protectedHosts := make(map[string]bool, len(options.Routes))
	for _, route := range options.Routes {
		handler, err := proxy.New(route, options.PublicScheme, stripHeaders...)
		if err != nil {
			return nil, err
		}
		proxies[route.Host+"\x00"+route.PathPrefix] = handler
		protectedHosts[route.Host] = true
	}
	authMux := http.NewServeMux()
	jwksMux := http.NewServeMux()
	probeMux := http.NewServeMux()
	browserMux := http.NewServeMux()
	resourceMux := http.NewServeMux()
	defaultSigner := options.Identity
	if defaultSigner == nil {
		defaultSigner = options.IdentityES256
	}
	if defaultSigner != nil {
		jwksMux.HandleFunc("GET "+defaultJWKSPath, defaultSigner.JWKS)
	}
	es256Path := options.IdentityES256JWKSPath
	if es256Path != "" {
		if options.IdentityES256 == nil || options.IdentityES256.Algorithm() != "ES256" {
			return nil, fmt.Errorf("custom ES256 JWKS path requires an ES256 signer")
		}
		if !validJWKSPath(es256Path) {
			return nil, fmt.Errorf("invalid custom ES256 JWKS path: %q", es256Path)
		}
		jwksMux.HandleFunc("GET "+es256Path, options.IdentityES256.JWKS)
	}
	probeMux.HandleFunc("GET /livez", func(writer http.ResponseWriter, _ *http.Request) {
		writeJSON(writer, http.StatusOK, map[string]string{"status": "alive"})
	})
	probeMux.HandleFunc("GET /readyz", func(writer http.ResponseWriter, request *http.Request) {
		ctx, cancel := context.WithTimeout(request.Context(), 3*time.Second)
		defer cancel()
		if err := store.Ping(ctx); err != nil {
			writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"status": "ready"})
	})
	if options.Browser != nil {
		authMux.HandleFunc("GET /auth/login", options.Browser.Start)
	}
	if options.Browser != nil || options.MCP != nil {
		authMux.HandleFunc("GET /auth/callback", func(writer http.ResponseWriter, request *http.Request) {
			if options.MCP != nil && options.MCP.IsCallback(request) {
				options.MCP.Callback(writer, request)
				return
			}
			if options.Browser == nil {
				http.NotFound(writer, request)
				return
			}
			options.Browser.Callback(writer, request)
		})
	}
	if options.Browser != nil {
		browserMux.HandleFunc("GET /.panda/consume", options.Browser.Consume)
		authMux.HandleFunc("GET /logout", options.Browser.Logout)
		authMux.HandleFunc("POST /logout", withAuthBodyReadDeadline(options.Browser.Logout))
	}
	if options.MCP != nil {
		authMux.HandleFunc("GET /.well-known/oauth-authorization-server", options.MCP.Metadata)
		resourceMux.HandleFunc("GET /.well-known/oauth-protected-resource", options.MCP.ResourceMetadata)
		resourceMux.HandleFunc("GET /.well-known/oauth-protected-resource/", options.MCP.ResourceMetadata)
		authMux.HandleFunc("GET /oauth/authorize", options.MCP.Authorize)
		authMux.HandleFunc("POST /oauth/token", withAuthBodyReadDeadline(options.MCP.Token))
		authMux.HandleFunc("POST /oauth/register", withAuthBodyReadDeadline(options.MCP.Register))
		authMux.HandleFunc("GET /oauth/consent", options.MCP.Consent)
		authMux.HandleFunc("POST /oauth/consent", withAuthBodyReadDeadline(options.MCP.Consent))
	}
	upstream := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if len(options.Routes) == 0 {
			writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"status": "not_implemented"})
			return
		}
		hostname := requestHostname(request)
		if hostname != strings.ToLower(hostname) {
			writeJSON(writer, http.StatusNotFound, map[string]string{"status": "unknown_host"})
			return
		}
		route, ok := routing.Match(options.Routes, hostname, request.URL.Path)
		if !ok {
			writeJSON(writer, http.StatusNotFound, map[string]string{"status": "unknown_route"})
			return
		}
		if route.Mode != "mcp" && routing.ConflictsWithMCP(options.Routes, hostname, request.URL.Path) {
			writeJSON(writer, http.StatusNotFound, map[string]string{"status": "unknown_route"})
			return
		}
		if route.Mode == "public_health" {
			if request.URL.RawQuery != "" {
				http.Error(writer, "query not allowed on public health route", http.StatusBadRequest)
				return
			}
			if request.Method != http.MethodGet && request.Method != http.MethodHead {
				writer.Header().Set("Allow", "GET, HEAD")
				http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			proxies[route.Host+"\x00"+route.PathPrefix].ServeHTTP(writer, request)
			return
		}
		// The upstream authenticates public routes itself, so Authorization passes through.
		if route.Mode == "public" {
			proxies[route.Host+"\x00"+route.PathPrefix].ServeHTTP(writer, request)
			return
		}
		forwardAuthenticated := func(principal policy.Principal) {
			if route.IdentityAudience != "" {
				if principal.Subject == "" {
					writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"status": "identity_unavailable"})
					return
				}
				signer := options.Identity
				if route.IdentityAlgorithm == "ES256" {
					signer = options.IdentityES256
				}
				token, err := signer.IssuePrincipal(principal.Subject, principal.Email, principal.Name, route.IdentityAudience, route.IdentityIssuer, time.Now())
				if err != nil {
					writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"status": "identity_unavailable"})
					return
				}
				request = proxy.WithIdentityAssertionHeader(request, token, route.IdentityHeaderName())
			}
			proxies[route.Host+"\x00"+route.PathPrefix].ServeHTTP(writer, request)
		}
		if route.Mode == "mcp" {
			if options.MCP == nil {
				writeJSON(writer, http.StatusUnauthorized, map[string]string{"status": "unauthorized"})
				return
			}
			principal, err := options.MCP.Authenticate(request, route)
			if err != nil {
				slog.Info("gateway access", "request_id", requestID(request), "decision", "denied", "mode", "mcp", "host", route.Host, "path", request.URL.Path, "method", request.Method, "reason", "invalid_bearer")
				options.MCP.Challenge(writer, route)
				return
			}
			status, code := mcpfilter.Inspect(request, route)
			method, tool := mcpfilter.Audit(request)
			if policy.Allow(route, principal) != nil {
				slog.Info("gateway access", "request_id", requestID(request), "decision", "denied", "mode", "mcp", "host", route.Host, "path", request.URL.Path,
					"mcp_method", method, "mcp_tool", tool, "subject", principal.Subject, "email", principal.Email, "oauth_client", principal.ClientID, "reason", "email_not_allowed")
				writeJSON(writer, http.StatusForbidden, map[string]string{"status": "forbidden"})
				return
			}
			// Enforce MCP JSON-RPC tool policies before upstream forwarding.
			if status != 0 {
				slog.Info("gateway access", "request_id", requestID(request), "decision", "mcp_policy_denied", "mode", "mcp", "host", route.Host, "path", request.URL.Path,
					"mcp_method", method, "mcp_tool", tool, "subject", principal.Subject, "email", principal.Email, "oauth_client", principal.ClientID, "reason", mcpfilter.Reason(request))
				if status == http.StatusMethodNotAllowed {
					writer.Header().Set("Allow", "GET, POST, DELETE")
				}
				writeJSON(writer, status, map[string]string{"status": code})
				return
			}
			slog.Info("gateway access", "request_id", requestID(request), "decision", "allowed", "mode", "mcp", "host", route.Host, "path", request.URL.Path, "mcp_method", method, "mcp_tool", tool,
				"subject", principal.Subject, "email", principal.Email, "oauth_client", principal.ClientID)
			forwardAuthenticated(principal)
			return
		}
		var principal policy.Principal
		var err error
		if options.Browser != nil {
			principal, err = options.Browser.AuthenticateAndRenew(writer, request, route)
		} else {
			principal, err = authenticator.Authenticate(request, route)
		}
		if err != nil {
			if options.Browser != nil && route.Mode == "browser" && request.Method == http.MethodGet &&
				strings.Contains(request.Header.Get("Accept"), "text/html") {
				options.Browser.Begin(writer, request)
				return
			}
			slog.Info("gateway access", "request_id", requestID(request), "decision", "unauthenticated", "mode", "browser", "host", route.Host, "path", request.URL.Path)
			writeJSON(writer, http.StatusUnauthorized, map[string]string{"status": "unauthorized"})
			return
		}
		if policy.Allow(route, principal) != nil {
			slog.Info("gateway access", "request_id", requestID(request), "decision", "denied", "mode", route.Mode, "host", route.Host, "path", request.URL.Path)
			writeJSON(writer, http.StatusForbidden, map[string]string{"status": "forbidden"})
			return
		}
		slog.Info("gateway access", "request_id", requestID(request), "decision", "allowed", "mode", "browser", "host", route.Host, "path", request.URL.Path,
			"subject", principal.Subject, "email", principal.Email)
		forwardAuthenticated(principal)
	})
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		started := time.Now()
		isProbe := (request.URL.Path == "/livez" || request.URL.Path == "/readyz") &&
			!protectedHosts[strings.ToLower(requestHostname(request))]
		recorded := &statusWriter{ResponseWriter: writer}
		var err error
		request, err = injectRequestID(request)
		defer func() {
			// Do not flood logs with Kubernetes health probes. All other
			// paths, including 4xx/5xx, redirects and proxied requests, are logged.
			if isProbe {
				return
			}
			// Never log query strings, cookies, Authorization or tool arguments.
			slog.InfoContext(request.Context(), "http_access",
				"request_id", requestID(request),
				"host", request.Host,
				"method", request.Method,
				"path", request.URL.Path,
				"status", recorded.Status(),
				"duration_ms", time.Since(started).Milliseconds(),
				"client_ip", clientip.FromRequest(request).String(),
			)
		}()
		if err != nil {
			writeJSON(recorded, http.StatusServiceUnavailable, map[string]string{"status": "request_unavailable"})
			return
		}
		request = clientip.WithAddress(request, options.TrustedProxyCIDRs)
		recorded.Header().Set("X-Request-ID", requestID(request))
		// Validate paths before ServeMux can clean them and rewrite access intent.
		if !routing.SafePath(request.URL.Path) || ambiguousEscapes(request.URL.EscapedPath()) {
			writeJSON(recorded, http.StatusBadRequest, map[string]string{"status": "invalid_path"})
			return
		}
		switch {
		case isProbe:
			probeMux.ServeHTTP(recorded, request)
		case strings.HasPrefix(request.URL.Path, "/.panda/"):
			browserMux.ServeHTTP(recorded, request)
		case (options.Browser != nil && options.Browser.OnAuthOrigin(request) ||
			options.MCP != nil && options.MCP.OnIssuer(request)) &&
			isAuthEndpoint(request.URL.Path):
			authMux.ServeHTTP(recorded, request)
		case request.URL.Path == defaultJWKSPath && signerOnHost(defaultSigner, request),
			es256Path != "" && request.URL.Path == es256Path && signerOnHost(options.IdentityES256, request):
			jwksMux.ServeHTTP(recorded, request)
		case options.MCP != nil && options.MCP.HasResourceMetadata(request):
			resourceMux.ServeHTTP(recorded, request)
		default:
			upstream.ServeHTTP(recorded, request)
		}
	}), nil
}

func validJWKSPath(path string) bool {
	if !strings.HasPrefix(path, "/.well-known/") || !strings.HasSuffix(path, "/jwks.json") ||
		path == defaultJWKSPath || !routing.SafePath(path) ||
		strings.HasPrefix(path, "/.well-known/oauth-protected-resource/") {
		return false
	}
	for _, char := range path {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
			char >= '0' && char <= '9' || strings.ContainsRune("/._-", char) {
			continue
		}
		return false
	}
	return true
}

func requestHostname(request *http.Request) string {
	if host, _, err := net.SplitHostPort(request.Host); err == nil {
		return host
	}
	return request.Host
}

func signerOnHost(signer *identity.Signer, request *http.Request) bool {
	return signer != nil && signer.IssuerHost() == request.Host
}

func isAuthEndpoint(path string) bool {
	switch path {
	case "/logout", "/auth/login", "/auth/callback", "/oauth/authorize", "/oauth/token", "/oauth/register", "/oauth/consent",
		"/.well-known/oauth-authorization-server":
		return true
	default:
		return false
	}
}

func ambiguousEscapes(escapedPath string) bool {
	escaped := strings.ToLower(escapedPath)
	return strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") || strings.Contains(escaped, "%25")
}

func writeJSON(writer http.ResponseWriter, status int, data any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(data)
}

func PublicSchemeFromURL(publicURL string) (string, error) {
	parsed, err := url.Parse(publicURL)
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("invalid public URL scheme")
	}
	return parsed.Scheme, nil
}
