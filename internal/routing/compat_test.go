package routing

import "testing"

func TestPomeriumCompatibleRouteValidation(t *testing.T) {
	base := Route{
		Host: "app.example.test", PathPrefix: "/",
		Upstream: "http://localhost:4000", Mode: "browser",
		AllowedEmails:    []string{"owner@example.test"},
		IdentityAudience: "app.example.test", IdentityIssuer: "app.example.test",
		IdentityHeader: "X-Pomerium-Jwt-Assertion", IdentityAlgorithm: "ES256",
	}
	if err := Validate([]Route{base}); err != nil {
		t.Fatal(err)
	}
	if base.IdentityHeaderName() != "X-Pomerium-Jwt-Assertion" {
		t.Fatal("header was not canonicalized")
	}
	bad := base
	bad.IdentityHeader = "X-Forwarded-For"
	if Validate([]Route{bad}) == nil {
		t.Fatal("untrusted forwarding header accepted")
	}
	bad = base
	bad.IdentityHeader = "Authorization"
	if Validate([]Route{bad}) == nil {
		t.Fatal("non-X identity header accepted")
	}
	bad = base
	bad.IdentityHeader = "X-Good\r\nEvil"
	if Validate([]Route{bad}) == nil {
		t.Fatal("header injection accepted")
	}
	bad = base
	bad.IdentityAlgorithm = "none"
	if Validate([]Route{bad}) == nil {
		t.Fatal("insecure signing algorithm accepted")
	}
	bad = base
	bad.IdentityAudience = ""
	if Validate([]Route{bad}) == nil {
		t.Fatal("unbound header accepted")
	}

	health := Route{Host: "app.example.test", PathPrefix: "/api/health", Upstream: "http://localhost:4000", Mode: "public_health"}
	if err := Validate([]Route{health, base}); err != nil {
		t.Fatal(err)
	}
	match, ok := Match([]Route{health, base}, health.Host, "/api/health")
	if !ok || match.Mode != "public_health" {
		t.Fatal("health route not matched exactly")
	}
	match, ok = Match([]Route{health, base}, health.Host, "/api/health/secret")
	if !ok || match.Mode != "browser" {
		t.Fatal("public_health matched subpath")
	}
	health.PathPrefix = "/"
	if Validate([]Route{health}) == nil {
		t.Fatal("public root health route accepted")
	}
	health.PathPrefix = "/api/health"
	health.AllowedEmails = []string{"owner@example.test"}
	if Validate([]Route{health}) == nil {
		t.Fatal("public health accepted mixed identity policy")
	}
}

func TestMCPExplicitAllowAllAndPathAlias(t *testing.T) {
	route := Route{Host: "app.example.test", PathPrefix: "/mcp/", Upstream: "http://localhost:4000", Mode: "mcp", AllowedEmails: []string{"owner@example.test"}, MCPToolPolicy: MCPAllowAllTools, IdentityAudience: "app.example.test", IdentityHeader: "X-Pomerium-Jwt-Assertion", IdentityAlgorithm: "ES256"}
	if err := Validate([]Route{route}); err != nil {
		t.Fatal(err)
	}
	if _, ok := Match([]Route{route}, route.Host, "/mcp"); !ok {
		t.Fatal("trailing-slash alias not matched")
	}
	if _, ok := Match([]Route{route}, route.Host, "/not-mcp"); ok {
		t.Fatal("unrelated path matched")
	}
	route.MCPToolPolicy = "allow_everything"
	if Validate([]Route{route}) == nil {
		t.Fatal("unknown MCP policy accepted")
	}
}
