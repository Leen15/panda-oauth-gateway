package mcpoauth

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
)

func newRefreshToken(familyID string) (string, error) {
	if !secret(familyID) {
		return "", errors.New("invalid refresh family ID")
	}
	nonce, err := random()
	if err != nil {
		return "", err
	}
	return familyID + "." + nonce, nil
}

func parseRefreshToken(token string) (string, bool) {
	if len(token) != 87 || token[43] != '.' {
		return "", false
	}
	familyID, nonce := token[:43], token[44:]
	return familyID, secret(familyID) && secret(nonce)
}

func (s *Server) Token(w http.ResponseWriter, r *http.Request) {
	if !s.OnIssuer(r) {
		http.NotFound(w, r)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		oauthError(w, http.StatusUnsupportedMediaType, "invalid_request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if r.Header.Get("Authorization") != "" || r.PostForm.Get("client_secret") != "" {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	clientID := r.PostForm.Get("client_id")
	if !s.limitOAuth(w, r, "token", clientID) {
		return
	}
	item := client{ID: clientID}
	if knownCIMDClient(clientID) && !s.allowedCIMDDomain(clientID) {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	if !knownCIMDClient(clientID) {
		var ok bool
		item, ok = s.loadClient(r, clientID)
		if !ok {
			oauthError(w, http.StatusUnauthorized, "invalid_client")
			return
		}
	}
	grantType := r.PostForm.Get("grant_type")
	requestedResource := r.PostForm["resource"]
	var resource string
	if len(requestedResource) != 0 || grantType == "authorization_code" {
		route, ok := s.findResource(r.PostForm.Get("resource"))
		if len(requestedResource) != 1 || !ok {
			oauthError(w, http.StatusBadRequest, "invalid_target")
			return
		}
		resource = s.resource(route)
	}
	access, err := random()
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	switch grantType {
	case "authorization_code":
		code := r.PostForm.Get("code")
		redirect := r.PostForm.Get("redirect_uri")
		verifier := r.PostForm.Get("code_verifier")
		if !secret(code) || !validVerifier(verifier) ||
			(!knownCIMDClient(clientID) && !permittedRedirect(item, redirect)) {
			oauthError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		var record grant
		// A consumed code cannot be reused, even if storage fails while
		// creating its token family. On an ambiguous write, reauthorize.
		if !s.read(r.Context(), "code:"+fingerprint(code), &record, true) ||
			record.ClientID != clientID || record.Resource != resource ||
			record.RedirectURI != redirect || !equal(record.Challenge, pkceChallenge(verifier)) ||
			!s.validGrant(record) {
			oauthError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		familyID, err := random()
		if err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		refresh, err := newRefreshToken(familyID)
		if err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		record.FamilyID = familyID
		payload, err := json.Marshal(record)
		if err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		err = s.families.CreateFamily(r.Context(), tokenstate.Initial{
			FamilyID: familyID, RefreshHash: fingerprint(refresh),
			AccessHash: fingerprint(access), ClientID: clientID,
			Resource: resource, Grant: payload,
			FamilyTTL: refreshTTL, AccessTTL: accessTTL,
		})
		if err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		s.renewRegistration(w, r, record)
		auditOAuth(w, r, "oauth_token_issued", record)
		s.tokenResponse(w, access, refresh)

	case "refresh_token":
		presented := r.PostForm.Get("refresh_token")
		familyID, valid := parseRefreshToken(presented)
		if !valid {
			oauthError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		if resource == "" {
			bound, err := s.families.BoundResource(r.Context(), familyID)
			if err != nil {
				oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
				return
			}
			route, ok := s.findResource(bound)
			if !ok || s.resource(route) != bound {
				oauthError(w, http.StatusBadRequest, "invalid_grant")
				return
			}
			resource = bound
		}
		next, err := newRefreshToken(familyID)
		if err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		result, err := s.families.RotateFamily(r.Context(), tokenstate.Rotation{
			FamilyID: familyID, PresentedHash: fingerprint(presented),
			NextHash: fingerprint(next), AccessHash: fingerprint(access),
			ClientID: clientID, Resource: resource, AccessTTL: accessTTL,
			ReplayGrace: s.refreshReplayGrace,
		})
		if err != nil {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		if result.Outcome == tokenstate.Replay || result.Outcome == tokenstate.ReplayTolerated {
			record := grant{ClientID: clientID}
			var replayGrant grant
			if json.Unmarshal(result.Grant, &replayGrant) == nil &&
				replayGrant.FamilyID == familyID && replayGrant.ClientID == clientID && replayGrant.Resource == resource {
				record.Subject = replayGrant.Subject
				record.Email = replayGrant.Email
			}
			event := "oauth_refresh_replay_revoked"
			if result.Outcome == tokenstate.ReplayTolerated {
				event = "oauth_refresh_replay_tolerated"
			}
			auditOAuth(w, r, event, record)
		}
		if result.Outcome != tokenstate.Rotated {
			oauthError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		var record grant
		if json.Unmarshal(result.Grant, &record) != nil || record.FamilyID != familyID ||
			record.ClientID != clientID || record.Resource != resource ||
			!s.validGrant(record) {
			oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
			return
		}
		s.renewRegistration(w, r, record)
		auditOAuth(w, r, "oauth_token_refreshed", record)
		s.tokenResponse(w, access, next)

	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
	}
}

func auditOAuth(w http.ResponseWriter, r *http.Request, event string, record grant) {
	slog.InfoContext(r.Context(), event, "request_id", w.Header().Get("X-Request-ID"),
		"client_id", record.ClientID, "subject", record.Subject, "email", record.Email)
}

func (s *Server) validGrant(record grant) bool {
	route, ok := s.findResource(record.Resource)
	return ok && record.Email != "" && record.Subject != "" &&
		record.ClientID != "" && containsEmail(route.AllowedEmails, record.Email)
}

func (s *Server) tokenResponse(w http.ResponseWriter, access, refresh string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": access, "refresh_token": refresh,
		"token_type": "Bearer", "expires_in": int(accessTTL.Seconds()), "scope": scope,
	})
}

func containsEmail(allowed []string, target string) bool {
	for _, value := range allowed {
		if strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}
