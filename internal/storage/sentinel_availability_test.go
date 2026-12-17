package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/config"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
	"github.com/redis/go-redis/v9"
)

func TestSentinelAvailabilityRecovery(t *testing.T) {
	if os.Getenv("SENTINEL_AVAILABILITY_TEST") != "1" {
		t.Skip("run scripts/test-sentinel-availability.sh to exercise replica/quorum loss")
	}
	dir := os.Getenv("SENTINEL_CONTROL_DIR")
	servers := strings.Split(os.Getenv("SENTINEL_ADDRESSES"), ",")
	if dir == "" || len(servers) != 3 {
		t.Fatal("missing dedicated Sentinel test controls")
	}
	newStore := func(acks int) *Store {
		t.Helper()
		store, err := NewStore(config.ValkeyConfig{
			Mode: "sentinel", MasterName: "mymaster", Sentinels: servers,
			Timeout: 3 * time.Second, RefreshReplicaACKs: acks,
			ReplicaACKTimeout: 1250 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
	strict := newStore(2)
	degraded := newStore(1)
	sentinel := redis.NewClient(&redis.Options{
		Addr: servers[0], DialTimeout: time.Second, ReadTimeout: time.Second, MaxRetries: -1,
	})
	defer sentinel.Close()
	primary := sentinelTopology(t, sentinel, strict, "", 2, 75*time.Second)
	t.Logf("availability test initially healthy on %s", primary)

	clientID, resource := "availability-client", "urn:availability"
	grant := []byte(`{"email":"owner@example.test","resource":"urn:availability"}`)
	createFamily := func(store *Store) (string, string, string) {
		t.Helper()
		family, refresh, access := randomTestFamily(t), randomTestFingerprint(t), randomTestFingerprint(t)
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		if err := store.CreateFamily(ctx, tokenstate.Initial{
			FamilyID: family, RefreshHash: refresh, AccessHash: access,
			ClientID: clientID, Resource: resource, Grant: grant,
			FamilyTTL: 8 * time.Minute, AccessTTL: 4 * time.Minute,
		}); err != nil {
			t.Fatalf("cannot create authorized token family: %v", err)
		}
		return family, refresh, access
	}
	newRotation := func(family, current string) (tokenstate.Rotation, string) {
		t.Helper()
		next := randomTestFingerprint(t)
		return tokenstate.Rotation{
			FamilyID: family, Generation: 1, PresentedHash: current, NextHash: next,
			AccessHash: randomTestFingerprint(t), ClientID: clientID,
			Resource: resource, AccessTTL: 4 * time.Minute,
		}, next
	}

	family, refresh, _ := createFamily(strict)
	markSentinelPhase(t, dir, "availability-replica-ready")
	waitSentinelSignal(t, dir, "availability-replica-stopped", 40*time.Second)
	waitSentinelConnectedReplicas(t, strict, 1, 35*time.Second)

	familyExpiry := func(id string) time.Duration {
		t.Helper()
		expiry, err := strict.client.PExpireTime(context.Background(), familyKey(id)).Result()
		if err != nil || expiry <= 0 {
			t.Fatalf("read family expiry: %v %v", expiry, err)
		}
		return expiry
	}
	beforeFailedStage := familyExpiry(family)
	rotation, _ := newRotation(family, refresh)
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	outcome, rotateErr := strict.RotateFamily(ctx, rotation)
	cancel()
	if rotateErr == nil || outcome.Outcome == tokenstate.Rotated {
		t.Fatalf("rotation incorrectly reported success without two replica ACKs: %+v %v", outcome, rotateErr)
	}
	stored, err := strict.ReadAccess(context.Background(), rotation.AccessHash)
	if err != nil || len(stored) != 0 {
		t.Fatalf("unconfirmed access became usable: %s %v", stored, err)
	}
	current, err := strict.client.HGet(context.Background(), familyKey(family), "current").Result()
	if err != nil || current != familyFingerprint(refresh) {
		t.Fatalf("failed staging spent the presented refresh token: %v", err)
	}
	if familyExpiry(family) != beforeFailedStage {
		t.Fatal("failed staging renewed the idle window")
	}
	t.Log("OBSERVED: missing replica blocked publication while retaining the current refresh token")

	oneFamily, oneRefresh, _ := createFamily(degraded)
	oneRotation, _ := newRotation(oneFamily, oneRefresh)
	ok, err := degraded.RotateFamily(context.Background(), oneRotation)
	if err != nil || ok.Outcome != tokenstate.Rotated {
		t.Fatalf("one-replica policy did not allow a confirmed rotation: %+v %v", ok, err)
	}
	markSentinelPhase(t, dir, "availability-replica-checked")
	waitSentinelSignal(t, dir, "availability-replica-restored", 45*time.Second)
	sentinelTopology(t, sentinel, strict, "", 2, 80*time.Second)
	waitSentinelReplicaAcknowledgments(t, strict, 2, 60*time.Second)
	retry, _ := newRotation(family, refresh)
	outcome, err = strict.RotateFamily(context.Background(), retry)
	if err != nil || outcome.Outcome != tokenstate.Rotated {
		t.Fatalf("refresh did not recover after replica restoration: %+v %v", outcome, err)
	}
	if familyExpiry(family) <= beforeFailedStage {
		t.Fatal("publication after replica recovery did not renew the idle window")
	}
	stored, err = strict.ReadAccess(context.Background(), retry.AccessHash)
	if err != nil || string(stored) != string(grant) {
		t.Fatalf("confirmed refresh did not publish its access token: %s %v", stored, err)
	}

	stableFamily, stableRefresh, _ := createFamily(strict)
	markSentinelPhase(t, dir, "availability-one-sentinel-ready")
	waitSentinelSignal(t, dir, "availability-one-sentinel-stopped", 45*time.Second)
	waitSentinelQuorum(t, strict, true, 20*time.Second)
	createFamily(strict)
	t.Log("Sentinel majority survived one node loss and allowed family creation")

	markSentinelPhase(t, dir, "availability-one-sentinel-checked")
	waitSentinelSignal(t, dir, "availability-two-sentinels-stopped", 45*time.Second)
	waitSentinelQuorum(t, strict, false, 20*time.Second)
	blockedFamily := randomTestFamily(t)
	blockedInitialAccess := randomTestFingerprint(t)
	if err := strict.CreateFamily(context.Background(), tokenstate.Initial{
		FamilyID: blockedFamily, RefreshHash: randomTestFingerprint(t),
		AccessHash: blockedInitialAccess, ClientID: clientID, Resource: resource,
		Grant: grant, FamilyTTL: 8 * time.Minute, AccessTTL: 4 * time.Minute,
	}); err == nil {
		t.Fatal("missing Sentinel majority unexpectedly allowed new family creation")
	}
	blockedActive, err := strict.FamilyActive(context.Background(), blockedFamily)
	if err != nil || blockedActive {
		t.Fatalf("quorum-denied family was written: active=%t err=%v", blockedActive, err)
	}
	if err := strict.Ping(context.Background()); err != nil {
		t.Fatalf("primary became unreachable; cannot isolate quorum-only failure: %v", err)
	}

	beforeQuorumLoss := familyExpiry(stableFamily)
	blockedRotation, _ := newRotation(stableFamily, stableRefresh)
	outcome, err = strict.RotateFamily(context.Background(), blockedRotation)
	if err == nil || outcome.Outcome == tokenstate.Rotated {
		t.Fatalf("quorum loss incorrectly allowed a refresh mutation: %+v %v", outcome, err)
	}
	// This denial happened before the script, so the original token remains
	// usable once quorum returns. This differs from an ambiguous WAIT failure.
	current, err = strict.client.HGet(context.Background(), familyKey(stableFamily), "current").Result()
	if err != nil || current != familyFingerprint(stableRefresh) {
		t.Fatalf("quorum guard failed to prevent a Lua mutation: %v", err)
	}
	if familyExpiry(stableFamily) != beforeQuorumLoss {
		t.Fatal("quorum loss renewed the idle window")
	}
	access, err := strict.ReadAccess(context.Background(), blockedRotation.AccessHash)
	if err != nil || len(access) != 0 {
		t.Fatalf("quorum-blocked request created an access token: %s %v", access, err)
	}
	markSentinelPhase(t, dir, "availability-quorum-checked")
	waitSentinelSignal(t, dir, "availability-quorum-restored", 45*time.Second)
	waitSentinelQuorum(t, strict, true, 65*time.Second)
	outcome, err = strict.RotateFamily(context.Background(), blockedRotation)
	if err != nil || outcome.Outcome != tokenstate.Rotated {
		t.Fatalf("refresh did not recover after quorum restoration: %+v %v", outcome, err)
	}
	active, err := strict.FamilyActive(context.Background(), stableFamily)
	if err != nil || !active {
		t.Fatalf("recovered family is not active: %v %v", active, err)
	}
	info, err := json.Marshal(map[string]any{
		"primary":                        primary,
		"two_replica_ack_policy_denied":  true,
		"one_replica_ack_policy_allowed": true,
		"sentinel_majority_allowed":      true,
		"sentinel_quorum_loss_denied":    true,
		"recovered_after_restart":        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SENTINEL_AVAILABILITY_METRICS %s", info)
}

func waitSentinelQuorum(t *testing.T, store *Store, expected bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		lastErr = store.requireSentinelQuorum(ctx)
		cancel()
		if (lastErr == nil) == expected {
			return
		}
		time.Sleep(350 * time.Millisecond)
	}
	t.Fatalf("Sentinel quorum state never became %t: last error=%v", expected, lastErr)
}

func waitSentinelConnectedReplicas(t *testing.T, store *Store, expected int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		reply, err := store.client.Info(ctx, "replication").Result()
		cancel()
		if err == nil && strings.Contains(reply, fmt.Sprintf("connected_slaves:%d", expected)) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("primary did not report exactly %d connected replicas", expected)
}
