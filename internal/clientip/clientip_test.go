package clientip

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestForwardedAddressTrustBoundary(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28"), netip.MustParsePrefix("2001:db8::1/128")}
	for _, item := range []struct {
		peer, want string
		forwarded  []string
	}{
		{"192.0.2.3:54321", "203.0.113.2", []string{"203.0.113.1", "203.0.113.2, 2001:db8::1"}},
		{"192.0.2.3:54321", "192.0.2.3", []string{"203.0.113.1, invalid"}},
		{"192.0.2.3:54321", "192.0.2.3", []string{"192.0.2.4, 2001:db8::1"}},
		{"198.51.100.3:54321", "198.51.100.3", []string{"203.0.113.1"}},
	} {
		request := httptest.NewRequest("GET", "/", nil)
		request.RemoteAddr = item.peer
		request.Header["X-Forwarded-For"] = item.forwarded
		if got := FromRequest(WithAddress(request, trusted)).String(); got != item.want {
			t.Errorf("peer %s, chain %v: got %s, want %s", item.peer, item.forwarded, got, item.want)
		}
	}
}
