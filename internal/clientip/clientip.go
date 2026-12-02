package clientip

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

type addressKey struct{}

// WithAddress selects the first untrusted hop, starting at the socket peer.
// Traefik must append its client address before passing the request downstream.
func WithAddress(r *http.Request, trusted []netip.Prefix) *http.Request {
	peer := peerAddress(r)
	address := peer
	if isTrusted(peer, trusted) {
		values := r.Header.Values("X-Forwarded-For")
		for i := len(values) - 1; i >= 0; i-- {
			hops := strings.Split(values[i], ",")
			for j := len(hops) - 1; j >= 0; j-- {
				hop, err := netip.ParseAddr(strings.TrimSpace(hops[j]))
				if err != nil || hop.Zone() != "" {
					return r
				}
				hop = hop.Unmap()
				if !isTrusted(hop, trusted) {
					return r.WithContext(context.WithValue(r.Context(), addressKey{}, hop))
				}
			}
		}
	}
	return r.WithContext(context.WithValue(r.Context(), addressKey{}, address))
}

func FromRequest(r *http.Request) netip.Addr {
	if address, ok := r.Context().Value(addressKey{}).(netip.Addr); ok {
		return address
	}
	return peerAddress(r)
}

func peerAddress(r *http.Request) netip.Addr {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	address, err := netip.ParseAddr(peer)
	if err != nil || address.Zone() != "" {
		return netip.Addr{}
	}
	return address.Unmap()
}

func isTrusted(address netip.Addr, trusted []netip.Prefix) bool {
	for _, prefix := range trusted {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
