package mcpoauth

import (
	"net/http"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/clientip"
)

const (
	oauthGlobalLimitPerMinute = 600
	oauthClientLimitPerMinute = 100
)

// Independent endpoint buckets protect token refreshes from authorize traffic.
// The address is selected once at the ingress trust boundary.
func (s *Server) limitOAuth(w http.ResponseWriter, r *http.Request, endpoint, clientID string) bool {
	peer := clientip.FromRequest(r).String()
	minute := time.Now().UTC().Format("200601021504")
	buckets := []struct {
		key   string
		limit int
	}{
		{"peer:" + endpoint + ":" + minute + ":" + fingerprint(peer), oauthGlobalLimitPerMinute},
		{"client:" + endpoint + ":" + minute + ":" + fingerprint(peer+"\x00"+clientID), oauthClientLimitPerMinute},
	}
	for _, bucket := range buckets {
		allowed, err := s.limiter.Allow(r.Context(), bucket.key, bucket.limit, 2*time.Minute)
		if err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return false
		}
		if !allowed {
			w.Header().Set("Retry-After", "60")
			oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable")
			return false
		}
	}
	return true
}
