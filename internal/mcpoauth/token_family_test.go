package mcpoauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
)

type familyFixture struct {
	server   *Server
	familyID string
	clientID string
	resource string
	access   string
	refresh  string
}

func newFamilyFixture(t *testing.T) familyFixture {
	t.Helper()
	server := testServer(t)
	id := registeredClient(t, server)
	familyID, err := random()
	if err != nil {
		t.Fatal(err)
	}
	initialRefresh, err := server.issueRefreshToken(familyID, 1)
	if err != nil {
		t.Fatal(err)
	}
	access, err := random()
	if err != nil {
		t.Fatal(err)
	}
	resource := "https://mcp.example.test/mcp/default/"
	value := grant{
		FamilyID: familyID, ClientID: id, Resource: resource,
		Email: "owner@example.test", Subject: "google-sub",
		RedirectURI: "http://localhost:4567/callback",
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.families.CreateFamily(context.Background(), tokenstate.Initial{
		FamilyID: familyID, ClientID: id, Resource: resource,
		RefreshHash: fingerprint(initialRefresh), AccessHash: fingerprint(access),
		Grant: encoded, FamilyTTL: server.refreshIdleTTL, AccessTTL: accessTTL,
	}); err != nil {
		t.Fatal(err)
	}
	return familyFixture{
		server: server, familyID: familyID, clientID: id, resource: resource,
		access: access, refresh: initialRefresh,
	}
}

func (f familyFixture) refreshCall(token string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "https://authenticate.example.test/oauth/token",
		strings.NewReader(url.Values{
			"grant_type": {"refresh_token"}, "client_id": {f.clientID},
			"refresh_token": {token}, "resource": {f.resource},
		}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	f.server.Token(response, request)
	return response
}

func (f familyFixture) authenticate(token string) error {
	request := httptest.NewRequest(http.MethodPost, f.resource, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	_, err := f.server.Authenticate(request, f.server.routes[0])
	return err
}

func TestFamilyRotationAndReplayRevokesAllAccess(t *testing.T) {
	fixture := newFamilyFixture(t)
	if err := fixture.authenticate(fixture.access); err != nil {
		t.Fatalf("initial access token rejected: %v", err)
	}
	rotated := fixture.refreshCall(fixture.refresh)
	if rotated.Code != http.StatusOK {
		t.Fatalf("rotation failed: %d %s", rotated.Code, rotated.Body.String())
	}
	var next struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &next); err != nil {
		t.Fatal(err)
	}
	nextID, generation, ok := fixture.server.verifyRefreshToken(next.Refresh)
	if !ok || nextID != fixture.familyID || generation != 2 || !secret(next.Access) {
		t.Fatal("rotated credentials invalid")
	}
	if err := fixture.authenticate(next.Access); err != nil {
		t.Fatalf("rotated access token rejected: %v", err)
	}
	replay := fixture.refreshCall(fixture.refresh)
	if replay.Code != http.StatusBadRequest || !strings.Contains(replay.Body.String(), "invalid_grant") {
		t.Fatalf("replayed refresh unexpectedly accepted: %d %s", replay.Code, replay.Body.String())
	}
	for _, token := range []string{fixture.access, next.Access} {
		if err := fixture.authenticate(token); err == nil {
			t.Fatal("revoked family access token was accepted")
		}
	}
	if retry := fixture.refreshCall(next.Refresh); retry.Code != http.StatusBadRequest {
		t.Fatalf("revoked family rotated again: %d", retry.Code)
	}
}

func TestRefreshConcurrentReplaysRevokeFamily(t *testing.T) {
	fixture := newFamilyFixture(t)
	const attempts = 12
	var rotated atomic.Int32
	var invalid atomic.Int32
	var failures atomic.Int32
	var wg sync.WaitGroup
	wg.Add(attempts)
	for range attempts {
		go func() {
			defer wg.Done()
			response := fixture.refreshCall(fixture.refresh)
			switch response.Code {
			case http.StatusOK:
				rotated.Add(1)
			case http.StatusBadRequest:
				invalid.Add(1)
			default:
				failures.Add(1)
			}
		}()
	}
	wg.Wait()
	if rotated.Load() != 1 || invalid.Load() != attempts-1 || failures.Load() != 0 {
		t.Fatalf("unexpected concurrent rotations: success=%d invalid=%d failures=%d",
			rotated.Load(), invalid.Load(), failures.Load())
	}
	if err := fixture.authenticate(fixture.access); err == nil {
		t.Fatal("concurrent replay did not revoke family access")
	}
}

func TestWrongClientAndResourceDoNotRevokeFamily(t *testing.T) {
	fixture := newFamilyFixture(t)
	next, err := fixture.server.issueRefreshToken(fixture.familyID, 1)
	if err != nil {
		t.Fatal(err)
	}
	access, err := random()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ clientID, resource string }{
		{"other-client", fixture.resource},
		{fixture.clientID, "https://app.example.test/mcp"},
	} {
		result, err := fixture.server.families.RotateFamily(context.Background(), tokenstate.Rotation{
			FamilyID: fixture.familyID, Generation: 1, PresentedHash: fingerprint(fixture.refresh),
			NextHash: fingerprint(next), AccessHash: fingerprint(access),
			ClientID: item.clientID, Resource: item.resource, AccessTTL: accessTTL,
		})
		if err != nil || result.Outcome != tokenstate.Invalid {
			t.Fatalf("wrong binding changed family: %+v %v", result, err)
		}
	}
	if err := fixture.authenticate(fixture.access); err != nil {
		t.Fatalf("wrong-client request revoked a valid family: %v", err)
	}
	if result := fixture.refreshCall(fixture.refresh); result.Code != http.StatusOK {
		t.Fatalf("legitimate rotation denied after wrong-client probes: %d", result.Code)
	}
}

func expectInvalidRefresh(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusBadRequest || body["error"] != "invalid_grant" ||
		body["access_token"] != nil || body["refresh_token"] != nil {
		t.Fatalf("unexpected refresh response: %d %v", response.Code, body)
	}
}

type beforeRotation struct {
	tokenstate.Families
	run func(tokenstate.Rotation)
}

func (f beforeRotation) RotateFamily(ctx context.Context, item tokenstate.Rotation) (tokenstate.Result, error) {
	f.run(item)
	return f.Families.RotateFamily(ctx, item)
}

func TestRefreshAfterAllowlistRemoval(t *testing.T) {
	fixture := newFamilyFixture(t)
	route := &fixture.server.routes[0]
	allowed := route.AllowedEmails
	route.AllowedEmails = nil

	ctx := context.Background()
	original := fixture.server.families
	var transitions int
	fixture.server.families = beforeRotation{Families: original, run: func(item tokenstate.Rotation) {
		transitions++
		if !item.PolicyDenied || item.NextHash != "" || item.AccessHash != "" {
			t.Error("policy denial attempted to rotate credentials")
		}
	}}

	wrongClient := fixture
	wrongClient.clientID = registeredClient(t, fixture.server)
	wrongResource := fixture
	wrongResource.resource = "https://app.example.test/mcp"
	unknown, err := fixture.server.issueRefreshToken(fixture.familyID, 1)
	if err != nil {
		t.Fatal(err)
	}
	expectInvalidRefresh(t, wrongClient.refreshCall(fixture.refresh))
	expectInvalidRefresh(t, wrongResource.refreshCall(fixture.refresh))
	expectInvalidRefresh(t, fixture.refreshCall(unknown))
	expectInvalidRefresh(t, fixture.refreshCall(fixture.familyID))
	if active, err := original.FamilyActive(ctx, fixture.familyID); err != nil || !active || transitions != 0 {
		t.Fatalf("invalid requests changed family: active=%v transitions=%d error=%v", active, transitions, err)
	}

	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	defer slog.SetDefault(previous)

	expectInvalidRefresh(t, fixture.refreshCall(fixture.refresh))
	expectInvalidRefresh(t, fixture.refreshCall(fixture.refresh))
	route.AllowedEmails = allowed
	expectInvalidRefresh(t, fixture.refreshCall(fixture.refresh))
	if active, err := original.FamilyActive(ctx, fixture.familyID); err != nil || active || transitions != 1 {
		t.Fatalf("authenticated denial did not revoke family: active=%v transitions=%d error=%v", active, transitions, err)
	}
	if fixture.authenticate(fixture.access) == nil {
		t.Error("revoked access accepted after allowlist was restored")
	}
	if logs := output.String(); !strings.Contains(logs, "oauth_refresh_policy_denied") ||
		strings.Contains(logs, fixture.refresh) || strings.Contains(logs, fixture.access) {
		t.Error("policy denial audit event missing or contained credentials")
	}
}

func TestRefreshPolicyDenialRacingRotationUsesReplayRules(t *testing.T) {
	for _, grace := range []time.Duration{0, 15 * time.Minute} {
		t.Run(grace.String(), func(t *testing.T) {
			fixture := newFamilyFixture(t)
			fixture.server.refreshReplayGrace = grace
			fixture.server.routes[0].AllowedEmails = nil
			original := fixture.server.families
			fixture.server.families = beforeRotation{Families: original, run: func(item tokenstate.Rotation) {
				if !item.PolicyDenied {
					t.Fatal("expected a policy denial")
				}
				// Simulate another replica publishing between the policy read and the denial.
				item.PolicyDenied = false
				item.NextHash = fingerprint("successor")
				item.AccessHash = fingerprint("successor access")
				if result, err := original.RotateFamily(context.Background(), item); err != nil || result.Outcome != tokenstate.Rotated {
					t.Fatalf("concurrent rotation: %+v %v", result, err)
				}
			}}
			expectInvalidRefresh(t, fixture.refreshCall(fixture.refresh))
			if active, err := original.FamilyActive(context.Background(), fixture.familyID); err != nil || active != (grace > 0) {
				t.Fatalf("active=%v with grace %s: %v", active, grace, err)
			}
		})
	}
}

type failingGrantRead struct {
	tokenstate.Families
}

func (f failingGrantRead) ReadRefreshGrant(context.Context, tokenstate.RefreshBinding) (string, []byte, error) {
	return "", nil, errors.New("simulated primary disconnect")
}

func TestRefreshPolicyStoreErrors(t *testing.T) {
	for _, step := range []string{"grant read", "revocation"} {
		t.Run(step, func(t *testing.T) {
			fixture := newFamilyFixture(t)
			fixture.server.routes[0].AllowedEmails = nil
			original := fixture.server.families
			if step == "grant read" {
				fixture.server.families = failingGrantRead{Families: original}
			} else {
				fixture.server.families = failingFamilies{Families: original}
			}
			response := fixture.refreshCall(fixture.refresh)
			if response.Code != http.StatusServiceUnavailable ||
				!strings.Contains(response.Body.String(), "temporarily_unavailable") ||
				strings.Contains(response.Body.String(), "access_token") ||
				strings.Contains(response.Body.String(), "refresh_token") {
				t.Fatalf("unexpected refresh error: %d %s", response.Code, response.Body.String())
			}
		})
	}
}

type failingFamilies struct {
	tokenstate.Families
}

func (f failingFamilies) RotateFamily(context.Context, tokenstate.Rotation) (tokenstate.Result, error) {
	return tokenstate.Result{}, errors.New("simulated ambiguous primary disconnect")
}

func TestRefreshStorageErrorDoesNotReturnCredentials(t *testing.T) {
	fixture := newFamilyFixture(t)
	original := fixture.server.families
	fixture.server.families = failingFamilies{Families: original}
	response := fixture.refreshCall(fixture.refresh)
	if response.Code != http.StatusServiceUnavailable ||
		!strings.Contains(response.Body.String(), "temporarily_unavailable") ||
		strings.Contains(response.Body.String(), "access_token") {
		t.Fatalf("storage failure leaked credentials: %d %s", response.Code, response.Body.String())
	}
	fixture.server.families = original
	if err := fixture.authenticate(fixture.access); err != nil {
		t.Fatalf("failed storage transaction revoked prior access in test: %v", err)
	}
}

func TestLegacyRefreshRejectedBeforeStateAccess(t *testing.T) {
	fixture := newFamilyFixture(t)
	nonce, err := random()
	if err != nil {
		t.Fatal(err)
	}
	// Any limiter, client-store or family-store access panics in this request.
	server := fixture.server
	requestServer := *server
	requestServer.limiter, requestServer.store, requestServer.families = nil, nil, nil
	fixture.server = &requestServer
	expectInvalidRefresh(t, fixture.refreshCall(fixture.familyID+"."+nonce))
	fixture.server = server
	if err := fixture.authenticate(fixture.access); err != nil {
		t.Fatal("old-format refresh revoked the family")
	}
	if res := fixture.refreshCall(fixture.refresh); res.Code != http.StatusOK {
		t.Fatalf("current refresh unusable after old-format request: %d", res.Code)
	}
}

func TestMalformedRefreshAndUnknownFamilyDenied(t *testing.T) {
	fixture := newFamilyFixture(t)
	for _, token := range []string{"", fixture.access, fixture.familyID + ".abc"} {
		expectInvalidRefresh(t, fixture.refreshCall(token))
	}
	otherFamily, err := random()
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := fixture.server.issueRefreshToken(otherFamily, 1)
	if err != nil {
		t.Fatal(err)
	}
	if result := fixture.refreshCall(unknown); result.Code != http.StatusBadRequest {
		t.Fatalf("unknown refresh family accepted: %d", result.Code)
	}
	if err := fixture.authenticate(fixture.access); err != nil {
		t.Fatalf("unrecognized refresh token revoked valid family: %v", err)
	}
}

func TestFamilyExpiresWithoutRefresh(t *testing.T) {
	fixture := newFamilyFixture(t)
	family, err := random()
	if err != nil {
		t.Fatal(err)
	}
	access, err := random()
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := fixture.server.issueRefreshToken(family, 1)
	if err != nil {
		t.Fatal(err)
	}
	value, err := json.Marshal(grant{
		FamilyID: family, ClientID: fixture.clientID,
		Resource: fixture.resource, Email: "owner@example.test",
		Subject: "google-sub",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.server.families.CreateFamily(context.Background(), tokenstate.Initial{
		FamilyID: family, ClientID: fixture.clientID, Resource: fixture.resource,
		RefreshHash: fingerprint(refresh), AccessHash: fingerprint(access),
		Grant: value, FamilyTTL: 25 * time.Millisecond, AccessTTL: 25 * time.Millisecond,
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	active, err := fixture.server.families.FamilyActive(context.Background(), family)
	if err != nil || active {
		t.Fatalf("expired idle family remained active: %v %v", active, err)
	}
}

func TestRefreshWithoutResourceUsesFamilyBinding(t *testing.T) {
	fixture := newFamilyFixture(t)
	callRefresh := func(resource []string) int {
		form := url.Values{
			"grant_type": {"refresh_token"}, "client_id": {fixture.clientID}, "refresh_token": {fixture.refresh},
		}
		if resource != nil {
			form["resource"] = resource
		}
		return call(t, fixture.server.Token, "POST", fixture.server.issuerURL("/oauth/token"), form).Code
	}
	if status := callRefresh([]string{fixture.resource, fixture.resource}); status != http.StatusBadRequest {
		t.Fatalf("multiple resource parameters returned %d", status)
	}
	if status := callRefresh([]string{"https://app.example.test/mcp"}); status != http.StatusBadRequest {
		t.Fatalf("different resource returned %d", status)
	}
	if status := callRefresh(nil); status != http.StatusOK {
		t.Fatalf("refresh of bound resource returned %d", status)
	}
}

func TestRefreshReplayLogsIdentityWithoutCredentials(t *testing.T) {
	for _, grace := range []time.Duration{0, 15 * time.Minute} {
		t.Run(grace.String(), func(t *testing.T) {
			fixture := newFamilyFixture(t)
			fixture.server.refreshReplayGrace = grace
			rotated := fixture.refreshCall(fixture.refresh)
			if rotated.Code != http.StatusOK {
				t.Fatalf("rotation status %d", rotated.Code)
			}
			var next struct {
				Access  string `json:"access_token"`
				Refresh string `json:"refresh_token"`
			}
			if err := json.Unmarshal(rotated.Body.Bytes(), &next); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
			defer slog.SetDefault(previous)
			if response := fixture.refreshCall(fixture.refresh); response.Code != http.StatusBadRequest ||
				!strings.Contains(response.Body.String(), "invalid_grant") || strings.Contains(response.Body.String(), "access_token") || strings.Contains(response.Body.String(), "refresh_token") {
				t.Fatalf("invalid replay response: %d %s", response.Code, response.Body.String())
			}
			var event map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(output.Bytes()), &event); err != nil {
				t.Fatal(err)
			}
			eventName := "oauth_refresh_replay_revoked"
			if grace > 0 {
				eventName = "oauth_refresh_replay_tolerated"
			}
			for key, want := range map[string]string{"msg": eventName, "client_id": fixture.clientID, "email": "owner@example.test", "subject": "google-sub"} {
				if event[key] != want {
					t.Errorf("%s=%v, want %q", key, event[key], want)
				}
			}
			for _, secret := range []string{fixture.refresh, fixture.access, next.Access, next.Refresh} {
				if secret != "" && strings.Contains(output.String(), secret) {
					t.Error("credential leaked into replay log")
				}
			}
			if grace > 0 {
				if err := fixture.authenticate(next.Access); err != nil {
					t.Fatalf("tolerated replay invalidated access: %v", err)
				}
				if response := fixture.refreshCall(next.Refresh); response.Code != http.StatusOK {
					t.Fatalf("current refresh rejected: %d %s", response.Code, response.Body.String())
				}
			}
		})
	}
}
