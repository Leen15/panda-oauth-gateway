package policy

import (
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"testing"
)

func TestAllow(t *testing.T) {
	route := routing.Route{Mode: "browser", AllowedEmails: []string{"owner@example.test"}}
	cases := []struct {
		principal Principal
		allow     bool
	}{
		{Principal{}, false},
		{Principal{Email: "owner@example.test", Kind: "mcp"}, false},
		{Principal{Email: "attacker@example.test", Kind: "browser"}, false},
		{Principal{Email: "OWNER@example.test", Kind: "browser"}, true},
	}
	for _, tc := range cases {
		allowed := Allow(route, tc.principal) == nil
		if allowed != tc.allow {
			t.Fatalf("principal %#v allowed=%v", tc.principal, allowed)
		}
	}
}
