package auth

import (
	"github.com/Leen15/panda-oauth-gateway/internal/policy"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"net/http"
)

type Authenticator interface {
	Authenticate(*http.Request, routing.Route) (policy.Principal, error)
}

// DenyAll is the only runtime authenticator until verified OIDC/OAuth is implemented.
// Never use caller-supplied X-User/X-Email headers as identity.
type DenyAll struct{}

func (DenyAll) Authenticate(*http.Request, routing.Route) (policy.Principal, error) {
	return policy.Principal{}, policy.ErrDenied
}
