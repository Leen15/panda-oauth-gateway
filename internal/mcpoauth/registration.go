package mcpoauth

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/clientip"
)

const clientTTL = 90 * 24 * time.Hour

type registration struct {
	ClientName    string   `json:"client_name"`
	RedirectURIs  []string `json:"redirect_uris"`
	TokenMethod   string   `json:"token_endpoint_auth_method"`
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
}

func validRedirect(raw string) bool {
	if raw == "" || len(raw) > 2048 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func limited(values []string, valid ...string) bool {
	if len(values) == 0 {
		return true
	}
	allowed := make(map[string]bool, len(valid))
	for _, x := range valid {
		allowed[x] = true
	}
	for _, x := range values {
		if !allowed[x] {
			return false
		}
	}
	return true
}

func (s *Server) Register(w http.ResponseWriter, r *http.Request) {
	if !s.OnIssuer(r) || s.dcrDisabled {
		http.NotFound(w, r)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		oauthError(w, http.StatusUnsupportedMediaType, "invalid_client_metadata")
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	// RFC 7591 clients may send optional metadata we do not use.
	// Trust only the validated redirect URIs, name, grant and response types.
	var request registration
	if err := decoder.Decode(&request); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	if request.ClientName == "" || len(request.ClientName) > 120 || len(request.RedirectURIs) == 0 || len(request.RedirectURIs) > 10 || request.TokenMethod != "" && request.TokenMethod != "none" ||
		!limited(request.GrantTypes, "authorization_code", "refresh_token") || !limited(request.ResponseTypes, "code") {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	seen := map[string]bool{}
	for _, redirect := range request.RedirectURIs {
		if !validRedirect(redirect) || seen[redirect] {
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri")
			return
		}
		seen[redirect] = true
	}
	ip := clientip.FromRequest(r).String()
	bucket := "register:" + time.Now().UTC().Format("200601021504") + ":" + fingerprint(ip)
	allowed, err := s.limiter.Allow(r.Context(), bucket, 20, 2*time.Minute)
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	if !allowed {
		w.Header().Set("Retry-After", "60")
		oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable")
		return
	}
	id, err := random()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	item := client{ID: "panda_" + id, Name: request.ClientName, RedirectURIs: request.RedirectURIs}
	payload, err := json.Marshal(item)
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	created, err := s.store.CreateRegistration(r.Context(), prefix+"client:"+item.ID, payload, clientTTL, s.dcrMaxRegistrations)
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	if !created {
		oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	slog.InfoContext(r.Context(), "oauth_client_registered", "request_id", w.Header().Get("X-Request-ID"),
		"client_id", item.ID, "client_ip", ip)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"client_id": item.ID, "client_name": item.Name, "redirect_uris": item.RedirectURIs,
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
	})
}

func (s *Server) loadClient(r *http.Request, id string) (client, bool) {
	if s.dcrDisabled || len(id) != 49 || !strings.HasPrefix(id, "panda_") || !secret(strings.TrimPrefix(id, "panda_")) {
		return client{}, false
	}
	var item client
	if !s.read(r.Context(), "client:"+id, &item, false) || item.ID != id {
		return client{}, false
	}
	return item, true
}

func permittedRedirect(item client, raw string) bool {
	for _, value := range item.RedirectURIs {
		if value == raw || knownCIMDClient(item.ID) && sameLoopbackRedirect(value, raw) {
			return true
		}
	}
	return false
}

// Only the port of an HTTP loopback redirect may vary for CIMD native clients.
func sameLoopbackRedirect(registered, requested string) bool {
	if !validRedirect(registered) || !validRedirect(requested) {
		return false
	}
	base, _ := url.Parse(registered)
	actual, _ := url.Parse(requested)
	if base.Scheme != "http" || actual.Scheme != "http" || base.Hostname() != actual.Hostname() {
		return false
	}
	port, err := strconv.ParseUint(actual.Port(), 10, 16)
	if err != nil || port == 0 {
		return false
	}
	return base.EscapedPath() == actual.EscapedPath() && base.RawQuery == actual.RawQuery && base.ForceQuery == actual.ForceQuery
}

// Only successful token exchanges renew DCR registrations. A transient error
// here must not discard the credentials from an already-published rotation.
func (s *Server) renewRegistration(w http.ResponseWriter, r *http.Request, record grant) {
	if strings.HasPrefix(record.ClientID, "panda_") {
		if err := s.store.RenewRegistration(r.Context(), prefix+"client:"+record.ClientID, clientTTL); err != nil {
			auditOAuth(w, r, "oauth_registration_renewal_failed", record)
		}
	}
}
