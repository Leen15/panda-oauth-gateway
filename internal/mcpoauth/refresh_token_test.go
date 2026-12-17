package mcpoauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate/testutil"
)

func TestSlidingRefreshAcrossOriginalDeadline(t *testing.T) {
	now := time.Unix(0, 0)
	server := testServer(t)
	server.families = testutil.NewWithClock(func() time.Time { return now })
	server.refreshReplayGrace = time.Minute
	f := familyFixture{
		server: server, clientID: registeredClient(t, server), resource: server.resource(server.routes[0]),
	}
	exchange := func() (string, string, int) {
		t.Helper()
		code, err := random()
		if err != nil {
			t.Fatal(err)
		}
		const redirect = "http://localhost:4567/callback"
		verifier := strings.Repeat("a", 43)
		record := grant{
			ClientID: f.clientID, Resource: f.resource, RedirectURI: redirect,
			Email: "owner@example.test", Subject: "google-sub", Challenge: pkceChallenge(verifier),
		}
		if err := server.put(context.Background(), "code:"+fingerprint(code), record, codeTTL); err != nil {
			t.Fatal(err)
		}
		res := call(t, server.Token, http.MethodPost, server.issuerURL("/oauth/token"), url.Values{
			"grant_type": {"authorization_code"}, "client_id": {f.clientID}, "redirect_uri": {redirect},
			"code": {code}, "code_verifier": {verifier}, "resource": {f.resource},
		})
		return decodeSlidingResponse(t, res.Code, res.Body.Bytes())
	}

	_, first, expires := exchange()
	id, generation, valid := server.verifyRefreshToken(first)
	if !valid || generation != 1 || expires != 900 {
		t.Fatal("consent did not issue a generation-one token with the normal access lifetime")
	}
	// Changing configuration must leave this family's stored window intact.
	server.refreshIdleTTL = 4 * time.Second
	now = now.Add(29 * 24 * time.Hour)
	secondResponse := f.refreshCall(first)
	_, second, _ := decodeSlidingResponse(t, secondResponse.Code, secondResponse.Body.Bytes())
	if nextID, g, ok := server.verifyRefreshToken(second); !ok || g != 2 || nextID != id {
		t.Fatal("refresh did not advance the existing family")
	}
	now = now.Add(20 * 24 * time.Hour)
	thirdResponse := f.refreshCall(second)
	_, third, _ := decodeSlidingResponse(t, thirdResponse.Code, thirdResponse.Body.Bytes())
	now = now.Add(720 * time.Hour)
	if res := f.refreshCall(third); res.Code != http.StatusBadRequest {
		t.Fatalf("idle family remained valid at its deadline: %d", res.Code)
	}

	_, short, expires := exchange()
	if expires != 4 {
		t.Fatalf("initial expires_in = %d, want 4", expires)
	}
	now = now.Add(3 * time.Second)
	shortResponse := f.refreshCall(short)
	access, _, expires := decodeSlidingResponse(t, shortResponse.Code, shortResponse.Body.Bytes())
	if expires != 4 || f.authenticate(access) != nil {
		t.Fatalf("renewed expires_in = %d, want 4 with usable access", expires)
	}
	now = now.Add(4 * time.Second)
	if f.authenticate(access) == nil {
		t.Fatal("access token outlived the renewed family")
	}
}

func TestSlidingRefreshRejectsTamperingAndRedactsLogs(t *testing.T) {
	server := testServer(t)
	secret := testRefreshSharedSecret
	server.refreshReplayGrace = time.Minute
	id, err := random()
	if err != nil {
		t.Fatal(err)
	}
	f := familyFixture{
		server: server, clientID: registeredClient(t, server), resource: server.resource(server.routes[0]),
	}
	refresh, err := server.issueRefreshToken(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	access, err := random()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(grant{FamilyID: id, ClientID: f.clientID, Resource: f.resource, Email: "owner@example.test", Subject: "subject"})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.families.CreateFamily(context.Background(), tokenstate.Initial{
		FamilyID: id, ClientID: f.clientID, Resource: f.resource,
		RefreshHash: fingerprint(refresh), AccessHash: fingerprint(access),
		Grant: payload, FamilyTTL: server.refreshIdleTTL, AccessTTL: accessTTL,
	}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	raw, err := base64.RawURLEncoding.DecodeString(refresh)
	if err != nil {
		t.Fatal(err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw[41:refreshPayloadSize])
	families := server.families
	server.families = noRefreshLookup{Families: families, t: t}
	for _, offset := range []int{0, 1, 40, 41, refreshPayloadSize} {
		raw[offset] ^= 1
		tampered := base64.RawURLEncoding.EncodeToString(raw)
		raw[offset] ^= 1
		if res := f.refreshCall(tampered); res.Code != http.StatusBadRequest {
			t.Fatalf("tampered refresh returned %d", res.Code)
		}
	}
	server.families = families
	alternate := *server
	alternate.refreshMACKey = bytes.Repeat([]byte{9}, 32)
	if _, _, valid := alternate.verifyRefreshToken(refresh); valid {
		t.Fatal("refresh validated after MAC key replacement")
	}
	wrongResource := f
	wrongResource.resource = server.resource(server.routes[1])
	wrongClient := f
	wrongClient.clientID = registeredClient(t, server)
	for _, bound := range []familyFixture{wrongResource, wrongClient} {
		if res := bound.refreshCall(refresh); res.Code != http.StatusBadRequest {
			t.Fatalf("incorrect refresh binding returned %d", res.Code)
		}
	}

	res := f.refreshCall(refresh)
	nextAccess, next, _ := decodeSlidingResponse(t, res.Code, res.Body.Bytes())
	if res := f.refreshCall(refresh); res.Code != http.StatusBadRequest {
		t.Fatalf("predecessor replay returned %d", res.Code)
	}
	if !strings.Contains(logs.String(), "oauth_refresh_replay_tolerated") {
		t.Fatal("replay audit event missing")
	}
	for _, credential := range []string{refresh, next, access, nextAccess, nonce, fingerprint(refresh), fingerprint(next), secret} {
		if strings.Contains(logs.String(), credential) {
			t.Fatal("audit log contained refresh credential material")
		}
	}
}

func decodeSlidingResponse(t *testing.T, status int, body []byte) (string, string, int) {
	t.Helper()
	if status != http.StatusOK {
		t.Fatalf("token endpoint returned %d", status)
	}
	var value struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Expires int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatal("invalid token response")
	}
	return value.Access, value.Refresh, value.Expires
}

type noRefreshLookup struct {
	tokenstate.Families
	t *testing.T
}

func (s noRefreshLookup) ReadRefreshGrant(context.Context, tokenstate.RefreshBinding) (string, []byte, error) {
	s.t.Fatal("unauthenticated refresh triggered a family lookup")
	return "", nil, nil
}
