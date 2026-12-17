package mcpoauth

import (
	"testing"

	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate/testutil"
)

func TestCIMDAllowedDomainValidation(t *testing.T) {
	for _, pattern := range []string{"chatgpt.com", "*.claude.ai", "*.chat.openai.com"} {
		_, err := New(Config{
			SharedSecret: testRefreshSharedSecret,
			Issuer:       "https://authenticate.example.test", Routes: []routing.Route{
				{Host: "mcp.example.test", PathPrefix: "/mcp", Upstream: "http://localhost:8888", Mode: "mcp", AllowedEmails: []string{"owner@example.test"}},
			},
			Store: newMemoryState(), Families: testutil.New(), Provider: mockGoogle{},
			AllowedClientDomains: []string{pattern},
		})
		if err != nil {
			t.Fatalf("valid domain pattern %q rejected: %v", pattern, err)
		}
	}
	for _, pattern := range []string{
		"", "*", "*.com", "**.chatgpt.com", "chatgpt.com:*", "chatgpt.com/",
		".chatgpt.com", "CHATGPT.COM", "foo..bar.com", "-bad.example.com",
		"foo.-bad.com", "127.0.0.1", "*.127.0.0.1",
	} {
		_, err := New(Config{
			SharedSecret: testRefreshSharedSecret,
			Issuer:       "https://authenticate.example.test", Routes: []routing.Route{
				{Host: "mcp.example.test", PathPrefix: "/mcp", Upstream: "http://localhost:8888", Mode: "mcp", AllowedEmails: []string{"owner@example.test"}},
			},
			Store: newMemoryState(), Families: testutil.New(), Provider: mockGoogle{},
			AllowedClientDomains: []string{pattern},
		})
		if err == nil {
			t.Errorf("invalid domain pattern %q accepted", pattern)
		}
	}
}
