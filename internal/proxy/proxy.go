package proxy

import (
	"context"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/Leen15/panda-oauth-gateway/internal/clientip"
	"github.com/Leen15/panda-oauth-gateway/internal/mcpfilter"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
)

type identityContextKey struct{}
type identityAssertion struct {
	token  string
	header string
}

// WithIdentityAssertion attaches a signed, server-issued JWT to a request.
// The proxy's Rewrite hook ignores any incoming claim headers.
func WithIdentityAssertion(request *http.Request, jwt string) *http.Request {
	return WithIdentityAssertionHeader(request, jwt, "X-Gateway-Identity")
}

// WithIdentityAssertionHeader sends a signed JWT only under a validated route header.
func WithIdentityAssertionHeader(request *http.Request, jwt, header string) *http.Request {
	return request.WithContext(context.WithValue(request.Context(), identityContextKey{}, identityAssertion{token: jwt, header: header}))
}

// New creates a fixed-target reverse proxy. Authentication and policy checks
// must happen in the caller before ServeHTTP is invoked.
func New(route routing.Route, publicScheme string, stripIdentityHeaders ...string) (http.Handler, error) {
	target, err := url.Parse(route.Upstream)
	if err != nil {
		return nil, err
	}
	return &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(target)
			if route.PreserveHost {
				request.Out.Host = request.In.Host
			}
			// Remove client-controlled claims before proxying to internal apps.
			for _, header := range []string{
				"X-Forwarded-Email", "X-Forwarded-User", "X-Auth-Request-Email",
				"X-Auth-Request-User",
				"X-Gateway-Identity", "X-Remote-User", "Remote-User",
			} {
				request.Out.Header.Del(header)
			}
			for _, header := range stripIdentityHeaders {
				request.Out.Header.Del(header)
			}
			if assertion, ok := request.In.Context().Value(identityContextKey{}).(identityAssertion); ok && assertion.token != "" {
				request.Out.Header.Set(assertion.header, assertion.token)
			}
			// The OAuth bearer token belongs to this gateway, not to the MCP
			// upstream. Do not leak it to a different trust boundary.
			if route.Mode == "mcp" {
				request.Out.Header.Del("Authorization")
				request.Out.Header.Set("Accept-Encoding", "identity")
			}
			// Gateway cookies contain opaque session handles and must never be
			// disclosed to an upstream application.
			request.Out.Header.Del("Cookie")
			for _, line := range request.In.Header.Values("Cookie") {
				var applicationCookies []string
				for _, cookie := range strings.Split(line, ";") {
					cookie = strings.TrimSpace(cookie)
					name, _, _ := strings.Cut(cookie, "=")
					name = strings.TrimSpace(name)
					if cookie != "" && !strings.HasPrefix(name, "__Host-panda-") && !strings.HasPrefix(name, "panda-dev-") {
						applicationCookies = append(applicationCookies, cookie)
					}
				}
				if len(applicationCookies) != 0 {
					request.Out.Header.Add("Cookie", strings.Join(applicationCookies, "; "))
				}
			}
			// ReverseProxy strips untrusted Forwarded and X-Forwarded-* headers.
			// Explicit public scheme is needed when Traefik terminates TLS.
			request.SetXForwarded()
			request.Out.Header.Set("X-Forwarded-Proto", publicScheme)
			request.Out.Header.Del("X-Forwarded-For")
			if address := clientip.FromRequest(request.In); address.IsValid() {
				request.Out.Header.Set("X-Forwarded-For", address.String())
			}
		},
		ModifyResponse: mcpfilter.FilterResponse,
		FlushInterval:  -1,
		ErrorHandler: func(writer http.ResponseWriter, _ *http.Request, _ error) {
			writer.Header().Set("Cache-Control", "no-store")
			http.Error(writer, "upstream unavailable", http.StatusBadGateway)
		},
	}, nil
}
