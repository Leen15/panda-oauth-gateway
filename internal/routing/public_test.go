package routing

import "testing"

func TestPublicRouteValidation(t *testing.T) {
	valid := Route{Host: "app.example.test", PathPrefix: "/webhook", Upstream: "http://localhost:3000", Mode: "public"}
	if err := Validate([]Route{valid}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Route){
		"root path":         func(r *Route) { r.PathPrefix = "/" },
		"allowed emails":    func(r *Route) { r.AllowedEmails = []string{"user@example.test"} },
		"identity":          func(r *Route) { r.IdentityAudience = "app" },
		"identity header":   func(r *Route) { r.IdentityHeader = "X-User" },
		"denied tools":      func(r *Route) { r.MCPDeniedTools = []string{"delete"} },
		"tool policy":       func(r *Route) { r.MCPToolPolicy = MCPAllowAllTools },
		"mcp request bytes": func(r *Route) { r.MCPMaxRequestBytes = 1024 },
	} {
		t.Run(name, func(t *testing.T) {
			route := valid
			change(&route)
			if Validate([]Route{route}) == nil {
				t.Fatal("invalid public route accepted")
			}
		})
	}
}
