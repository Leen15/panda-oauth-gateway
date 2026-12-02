package policy

import (
	"errors"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"strings"
)

var ErrDenied = errors.New("access denied")

// Principal must come from a verified authentication mechanism, never an HTTP header.
type Principal struct {
	Subject  string // Stable OIDC subject; never a caller-provided header.
	Email    string
	ClientID string
	Name     string
	Kind     string // browser for OIDC sessions, mcp for OAuth bearer tokens.
}

func Allow(route routing.Route, principal Principal) error {
	if principal.Email == "" || principal.Kind != route.Mode {
		return ErrDenied
	}
	for _, allowed := range route.AllowedEmails {
		if strings.EqualFold(principal.Email, allowed) {
			return nil
		}
	}
	return ErrDenied
}
