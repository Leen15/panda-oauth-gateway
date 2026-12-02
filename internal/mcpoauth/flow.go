package mcpoauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/policy"
	"github.com/Leen15/panda-oauth-gateway/internal/webui"
)

var pkcePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

type pending struct {
	Grant      grant  `json:"grant"`
	State      string `json:"state"`
	Nonce      string `json:"nonce"`
	Verifier   string `json:"verifier"`
	Flow       string `json:"flow"`
	ClientName string `json:"client_name"`
}
type approval struct {
	Grant      grant  `json:"grant"`
	State      string `json:"state"`
	Flow       string `json:"flow"`
	ClientName string `json:"client_name"`
}

func (s *Server) Authorize(w http.ResponseWriter, r *http.Request) {
	if !s.OnIssuer(r) {
		http.NotFound(w, r)
		return
	}
	query := r.URL.Query()
	if !s.limitOAuth(w, r, "authorize", query.Get("client_id")) {
		return
	}
	item, ok := s.resolveClient(w, r, query.Get("client_id"))
	if !ok {
		oauthError(w, http.StatusBadRequest, "invalid_client")
		return
	}
	redirect := query.Get("redirect_uri")
	if !permittedRedirect(item, redirect) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	resource, ok := s.findResource(query.Get("resource"))
	if len(query["resource"]) != 1 || !ok || query.Get("response_type") != "code" || query.Get("code_challenge_method") != "S256" || !pkcePattern.MatchString(query.Get("code_challenge")) || query.Get("scope") != "" && query.Get("scope") != scope || len(query.Get("state")) < 8 || len(query.Get("state")) > 1024 {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	stateToken, err := random()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	flowID, err := random()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	nonce, err := random()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	verifier, err := random()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	pendingState := pending{Grant: grant{ClientID: item.ID, RedirectURI: redirect, Resource: s.resource(resource), Challenge: query.Get("code_challenge")}, State: query.Get("state"), Nonce: nonce, Verifier: verifier, Flow: flowID, ClientName: item.Name}
	googleState := "mcp_" + stateToken
	if err := s.put(r.Context(), "flow:"+googleState, pendingState, flowTTL); err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	s.setCookie(w, "state", googleState, flowTTL)
	s.setCookie(w, "flow", flowID, flowTTL)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, s.provider.AuthCodeURL(googleState, nonce, verifier), http.StatusFound)
}
func (s *Server) IsCallback(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Query().Get("state"), "mcp_")
}
func (s *Server) Callback(w http.ResponseWriter, r *http.Request) {
	if !s.OnIssuer(r) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	state := r.URL.Query().Get("state")
	cookie := s.getCookie(r, "state")
	s.clearCookie(w, "state")
	if !strings.HasPrefix(state, "mcp_") || !secret(strings.TrimPrefix(state, "mcp_")) || !equal(cookie, state) || r.URL.Query().Get("code") == "" || r.URL.Query().Get("error") != "" {
		oauthError(w, http.StatusUnauthorized, "invalid_request")
		return
	}
	var saved pending
	if !s.read(r.Context(), "flow:"+state, &saved, true) || !secret(saved.Flow) || !secret(saved.Nonce) || !secret(saved.Verifier) {
		oauthError(w, http.StatusUnauthorized, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	identity, err := s.provider.Exchange(ctx, r.URL.Query().Get("code"), saved.Verifier, saved.Nonce)
	if err != nil || identity.Subject == "" || identity.Email == "" {
		auditOAuth(w, r, "oauth_google_denied", grant{ClientID: saved.Grant.ClientID})
		oauthError(w, http.StatusUnauthorized, "access_denied")
		return
	}
	route, ok := s.findResource(saved.Grant.Resource)
	if !ok || policy.Allow(route, policy.Principal{Email: identity.Email, Kind: "mcp"}) != nil {
		auditOAuth(w, r, "oauth_google_denied", grant{ClientID: saved.Grant.ClientID, Subject: identity.Subject, Email: identity.Email})
		oauthError(w, http.StatusForbidden, "access_denied")
		return
	}
	saved.Grant.Email = identity.Email
	saved.Grant.Subject = identity.Subject
	saved.Grant.Name = identity.Name
	consentID, err := random()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	record := approval{Grant: saved.Grant, State: saved.State, Flow: saved.Flow, ClientName: saved.ClientName}
	if err := s.put(r.Context(), "consent:"+consentID, record, flowTTL); err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	s.setCookie(w, "consent", consentID, flowTTL)
	http.Redirect(w, r, s.issuerURL("/oauth/consent?request="+url.QueryEscape(consentID)), http.StatusFound)
}
func (s *Server) Consent(w http.ResponseWriter, r *http.Request) {
	if !s.OnIssuer(r) {
		http.NotFound(w, r)
		return
	}
	webui.FormHeaders(w)
	requestID := r.URL.Query().Get("request")
	if r.Method == http.MethodPost {
		if r.Header.Get("Origin") != s.issuer.String() {
			oauthError(w, http.StatusForbidden, "invalid_request")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
		if err := r.ParseForm(); err != nil {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		requestID = r.PostForm.Get("request")
	}
	if !secret(requestID) || !equal(s.getCookie(r, "consent"), requestID) || !secret(s.getCookie(r, "flow")) {
		oauthError(w, http.StatusUnauthorized, "invalid_request")
		return
	}
	var record approval
	if !s.read(r.Context(), "consent:"+requestID, &record, r.Method == http.MethodPost) || !equal(record.Flow, s.getCookie(r, "flow")) {
		oauthError(w, http.StatusUnauthorized, "invalid_request")
		return
	}
	route, ok := s.findResource(record.Grant.Resource)
	if !ok || policy.Allow(route, policy.Principal{Email: record.Grant.Email, Kind: "mcp"}) != nil {
		oauthError(w, http.StatusForbidden, "access_denied")
		return
	}
	item, ok := s.resolveClient(w, r, record.Grant.ClientID)
	if !ok || !permittedRedirect(item, record.Grant.RedirectURI) {
		oauthError(w, http.StatusBadRequest, "invalid_client")
		return
	}
	if r.Method == http.MethodGet {
		var page bytes.Buffer
		if err := renderConsent(&page, consentPageData{
			ClientName:  item.Name,
			Email:       record.Grant.Email,
			Resource:    record.Grant.Resource,
			RedirectURI: record.Grant.RedirectURI,
			RequestID:   requestID,
		}); err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if origin := consentRedirectOrigin(record.Grant.RedirectURI); origin != "" {
			// Chromium also checks form-action against the submission's redirect.
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' "+origin+"; frame-ancestors 'none'")
		}
		// Copy the complete page only after successful template execution.
		if _, err := page.WriteTo(w); err != nil {
			slog.WarnContext(r.Context(), "consent_response_write_failed", "request_id", w.Header().Get("X-Request-ID"))
			return
		}
		return
	}
	// The client redirect must not receive the consent page URL.
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.clearCookie(w, "consent")
	s.clearCookie(w, "flow")
	if r.PostForm.Get("approve") != "yes" {
		s.redirectError(w, r, record.Grant.RedirectURI, record.State, "access_denied")
		return
	}
	code, err := random()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	if err := s.put(r.Context(), "code:"+fingerprint(code), record.Grant, codeTTL); err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	dest, _ := url.Parse(record.Grant.RedirectURI)
	q := dest.Query()
	q.Set("code", code)
	q.Set("state", record.State)
	q.Set("iss", s.issuer.String())
	dest.RawQuery = q.Encode()
	http.Redirect(w, r, dest.String(), http.StatusFound)
}

func consentRedirectOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	host := u.Hostname()
	if host == "" || len(host) > 253 {
		return ""
	}
	if strings.Contains(host, ":") {
		if net.ParseIP(host) == nil {
			return ""
		}
		host = "[" + host + "]"
	} else {
		for _, label := range strings.Split(strings.TrimSuffix(strings.ToLower(host), "."), ".") {
			if !cimdHostLabel.MatchString(label) {
				return ""
			}
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return ""
		}
		host += ":" + port
	}
	// Require an exact authority match; no empty port, zone, wildcard or CSP syntax.
	if host != u.Host {
		return ""
	}
	return u.Scheme + "://" + host
}

func (s *Server) redirectError(w http.ResponseWriter, r *http.Request, uri, state, reason string) {
	dest, err := url.Parse(uri)
	if err != nil || !validRedirect(uri) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	q := dest.Query()
	q.Set("error", reason)
	q.Set("iss", s.issuer.String())
	if state != "" {
		q.Set("state", state)
	}
	dest.RawQuery = q.Encode()
	http.Redirect(w, r, dest.String(), http.StatusFound)
}
func pkceChallenge(verifier string) string {
	d := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(d[:])
}
func validVerifier(verifier string) bool { return verifierPattern.MatchString(verifier) }
