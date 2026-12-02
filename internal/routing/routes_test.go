package routing

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateIssuerHost(t *testing.T) {
	const issuer = "https://Auth.Example.test.:8443"
	if err := ValidateIssuerHost([]Route{{Host: "app.auth.example.test"}}, issuer); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"browser", "mcp", "public_health"} {
		if err := ValidateIssuerHost([]Route{{Host: "auth.example.test", PathPrefix: "/app", Mode: mode}}, issuer); err == nil {
			t.Errorf("%s route on issuer hostname was accepted", mode)
		}
	}
}

func testRoute() Route {
	return Route{Host: "app.example.test", PathPrefix: "/admin", Upstream: "http://127.0.0.1:9000", Mode: "browser", AllowedEmails: []string{"owner@example.test"}}
}
func TestValidateRoute(t *testing.T) {
	cases := []struct {
		name   string
		modify func(*Route)
	}{
		{"wildcard hostname", func(route *Route) { route.Host = "*.example.test" }},
		{"uppercase hostname", func(route *Route) { route.Host = "App.example.test" }},
		{"port in hostname", func(route *Route) { route.Host = "app.example.test:80" }},
		{"unanchored prefix", func(route *Route) { route.PathPrefix = "admin" }},
		{"unclean prefix", func(route *Route) { route.PathPrefix = "/foo/../admin" }},
		{"bad mode", func(route *Route) { route.Mode = "public" }},
		{"credentials in upstream", func(route *Route) { route.Upstream = "http://user:secret@127.0.0.1:9000" }},
		{"path in upstream", func(route *Route) { route.Upstream = "http://127.0.0.1:9000/private" }},
		{"malformed upstream", func(route *Route) { route.Upstream = "file:///etc/passwd" }},
		{"no allowlist", func(route *Route) { route.AllowedEmails = nil }},
		{"email with display name", func(route *Route) { route.AllowedEmails = []string{"Owner <owner@example.test>"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			route := testRoute()
			tc.modify(&route)
			if err := Validate([]Route{route}); err == nil {
				t.Fatal("expected validation failure")
			}
		})
	}
	route := testRoute()
	if err := Validate([]Route{route}); err != nil {
		t.Fatal(err)
	}
	if err := Validate([]Route{route, route}); err == nil {
		t.Fatal("expected duplicate rejection")
	}
}
func TestMatchLongestAndBoundaries(t *testing.T) {
	root := testRoute()
	root.PathPrefix = "/"
	specific := testRoute()
	nested := testRoute()
	nested.PathPrefix = "/admin/users"
	routes := []Route{root, specific, nested}
	for _, item := range []struct{ path, expected string }{
		{"/admin", "/admin"}, {"/admin/users", "/admin/users"},
		{"/admin/user", "/admin"}, {"/administrator", "/"}, {"/", "/"},
	} {
		route, ok := Match(routes, "app.example.test", item.path)
		if !ok || route.PathPrefix != item.expected {
			t.Fatalf("path %s matched %#v", item.path, route)
		}
	}
	if _, ok := Match(routes, "malicious.example.test", "/admin"); ok {
		t.Fatal("matched unexpected host")
	}
}
func TestSafePath(t *testing.T) {
	for _, value := range []string{"/../private", "/admin/../private", "/admin//users", "relative"} {
		if SafePath(value) {
			t.Fatalf("accepted unsafe path %q", value)
		}
	}
	for _, value := range []string{"/", "/admin", "/admin/", "/admin/users"} {
		if !SafePath(value) {
			t.Fatalf("rejected safe path %q", value)
		}
	}
}
func TestLoadFileStrictJSON(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "routes.json")
	err := os.WriteFile(filename, []byte(`{"routes":[{"host":"app.example.test","path_prefix":"/","upstream":"http://localhost:8080","mode":"browser","allowed_emails":["a@example.test"],"unexpected":true}]}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(filename); err == nil {
		t.Fatal("unknown fields must be rejected")
	}
}

func TestMCPToolConfiguration(t *testing.T) {
	route := testRoute()
	route.Mode = "mcp"
	route.MCPDeniedTools = []string{"delete_all_records", "purge_data"}
	if err := Validate([]Route{route}); err != nil {
		t.Fatal(err)
	}
	route.Mode = "browser"
	if err := Validate([]Route{route}); err == nil {
		t.Fatal("browser accepted MCP tool policy")
	}
	route.Mode = "mcp"
	route.MCPDeniedTools = []string{"delete_all_records", "DELETE_ALL_RECORDS"}
	if err := Validate([]Route{route}); err == nil {
		t.Fatal("duplicate tool policy was accepted")
	}
	route.MCPDeniedTools = nil
	route.MCPToolPolicy = "unknown"
	if err := Validate([]Route{route}); err == nil {
		t.Fatal("unknown tool policy was accepted")
	}
	route.MCPToolPolicy = MCPAllowAllTools
	if err := Validate([]Route{route}); err != nil {
		t.Fatalf("explicit allow_all policy rejected: %v", err)
	}
	route.MCPDeniedTools = []string{"erase_all"}
	if err := Validate([]Route{route}); err == nil {
		t.Fatal("conflicting tool policies were accepted")
	}
}

func TestIdentityAudienceRouteValidation(t *testing.T) {
	route := testRoute()
	route.IdentityAudience = "urn:example:app"
	if err := Validate([]Route{route}); err != nil {
		t.Fatalf("valid browser identity audience rejected: %v", err)
	}
	for _, invalid := range []string{"audience with spaces", "bad\tvalue", "\ninvalid"} {
		route.IdentityAudience = invalid
		if err := Validate([]Route{route}); err == nil {
			t.Fatalf("invalid identity audience accepted: %q", invalid)
		}
	}
	route.IdentityAudience = "urn:example:app"
	route.Mode = "mcp"
	if err := Validate([]Route{route}); err != nil {
		t.Fatalf("valid MCP identity audience rejected: %v", err)
	}
	route.Mode = "public_health"
	route.AllowedEmails = nil
	if err := Validate([]Route{route}); err == nil {
		t.Fatal("identity assertion allowed for public health route")
	}
}
