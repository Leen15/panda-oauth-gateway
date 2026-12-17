package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/config"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
	"github.com/redis/go-redis/v9"
)

// TestSentinelCrashAndReconnect uses a separate, disposable 3+3 Docker
// topology. The host orchestrator kills the primary via marker files; the
// test container never receives access to the Docker socket.
func TestSentinelCrashAndReconnect(t *testing.T) {
	if os.Getenv("SENTINEL_FAILOVER_TEST") != "1" {
		t.Skip("run scripts/test-sentinel-failover.sh for isolated Sentinel failover coverage")
	}
	controlDir := os.Getenv("SENTINEL_CONTROL_DIR")
	addresses := strings.Split(os.Getenv("SENTINEL_ADDRESSES"), ",")
	if controlDir == "" || len(addresses) != 3 {
		t.Fatal("missing isolated failover-test controls")
	}

	store, err := NewStore(config.ValkeyConfig{
		Mode: "sentinel", MasterName: "mymaster", Sentinels: addresses,
		Timeout: 3 * time.Second, RefreshReplicaACKs: 2, ReplicaACKTimeout: 1500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	sentinel := redis.NewClient(&redis.Options{
		Addr: addresses[0], DialTimeout: time.Second, ReadTimeout: time.Second,
		MaxRetries: -1,
	})
	defer sentinel.Close()

	initialPrimary := sentinelTopology(t, sentinel, store, "", 2, 75*time.Second)
	t.Logf("initial healthy Sentinel primary: %s", initialPrimary)

	familyID := randomTestFamily(t)
	firstRefresh, firstAccess := randomTestFingerprint(t), randomTestFingerprint(t)
	secondRefresh, secondAccess := randomTestFingerprint(t), randomTestFingerprint(t)
	grant := []byte(`{"client_id":"failover-client","resource":"urn:failover","email":"owner@example.test"}`)
	clientID, resource := "failover-client", "urn:failover"

	const idle = 10 * time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := store.CreateFamily(ctx, tokenstate.Initial{
		FamilyID: familyID, RefreshHash: firstRefresh, AccessHash: firstAccess,
		ClientID: clientID, Resource: resource, Grant: grant,
		FamilyTTL: idle, AccessTTL: 5 * time.Minute,
	}); err != nil {
		t.Fatalf("failed to initialize ACKed Sentinel token family: %v", err)
	}
	// Shorten the initial expiry so preservation and renewal are distinguishable.
	if err := store.client.PExpire(ctx, familyKey(familyID), time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	result, err := store.RotateFamily(ctx, tokenstate.Rotation{
		FamilyID: familyID, Generation: 1, PresentedHash: firstRefresh, NextHash: secondRefresh,
		AccessHash: secondAccess, ClientID: clientID, Resource: resource,
		AccessTTL: 5 * time.Minute,
	})
	if err != nil || result.Outcome != tokenstate.Rotated {
		t.Fatalf("failed to rotate with 2 replica ACKs: %+v %v", result, err)
	}

	markSentinelPhase(t, controlDir, "acked-rotation-ready")
	waitSentinelSignal(t, controlDir, "primary-1-killed", 45*time.Second)

	firstElection := sentinelTopology(t, sentinel, store, initialPrimary, 1, 80*time.Second)
	t.Logf("first primary promoted: %s -> %s", initialPrimary, firstElection)
	stored, err := store.ReadAccess(context.Background(), secondAccess)
	if err != nil || string(stored) != string(grant) {
		t.Fatalf("acknowledged access-token state not recovered: %v", err)
	}
	active, err := store.FamilyActive(context.Background(), familyID)
	if err != nil || !active {
		t.Fatalf("acknowledged family missing after failover: active=%v err=%v", active, err)
	}

	remaining, err := store.client.PTTL(context.Background(), familyKey(familyID)).Result()
	if err != nil || remaining <= time.Minute || remaining > idle {
		t.Fatalf("renewed idle window missing after failover: %v %v", remaining, err)
	}

	markSentinelPhase(t, controlDir, "new-primary-verified")
	waitSentinelSignal(t, controlDir, "old-primary-restarted", 45*time.Second)
	sentinelTopology(t, sentinel, store, "", 2, 75*time.Second)
	waitSentinelReplicaAcknowledgments(t, store, 2, 45*time.Second)

	thirdRefresh, thirdAccess := randomTestFingerprint(t), randomTestFingerprint(t)
	result, err = store.RotateFamily(context.Background(), tokenstate.Rotation{
		FamilyID: familyID, Generation: 2, PresentedHash: secondRefresh, NextHash: thirdRefresh,
		AccessHash: thirdAccess, ClientID: clientID, Resource: resource,
		AccessTTL: 5 * time.Minute,
	})
	if err != nil || result.Outcome != tokenstate.Rotated {
		t.Fatalf("old family failed to rotate on promoted primary: %+v %v", result, err)
	}
	result, err = store.RotateFamily(context.Background(), tokenstate.Rotation{
		FamilyID: familyID, Generation: 1, PresentedHash: firstRefresh, NextHash: randomTestFingerprint(t),
		AccessHash: randomTestFingerprint(t), ClientID: clientID,
		Resource: resource, AccessTTL: 5 * time.Minute,
	})
	if err != nil || result.Outcome != tokenstate.Replay {
		t.Fatalf("spent token was not recognized after failover: %+v %v", result, err)
	}
	active, err = store.FamilyActive(context.Background(), familyID)
	if err != nil || active {
		t.Fatalf("spent token did not revoke the recovered family: active=%v err=%v", active, err)
	}

	// Second failover intentionally overlaps a stream of rotations. An
	// uncertain result cannot be safely retried, and an ACKed write can still
	// be rolled back by asynchronous Sentinel promotion. Record observations
	// instead of claiming a strict durability guarantee.
	raceID := randomTestFamily(t)
	current := randomTestFingerprint(t)
	raceAccess := randomTestFingerprint(t)
	if err := store.CreateFamily(context.Background(), tokenstate.Initial{
		FamilyID: raceID, RefreshHash: current, AccessHash: raceAccess,
		ClientID: clientID, Resource: resource, Grant: grant,
		FamilyTTL: 10 * time.Minute, AccessTTL: 5 * time.Minute,
	}); err != nil {
		t.Fatalf("unable to create race family: %v", err)
	}
	racePrimary := getSentinelPrimary(sentinel)
	if racePrimary == "" {
		t.Fatal("unable to identify the primary before the race")
	}
	markSentinelPhase(t, controlDir, "race-ready")
	waitSentinelSignal(t, controlDir, "race-start", 45*time.Second)

	confirmed, uncertain, invalid := 0, 0, 0
	lastConfirmedAccess := raceAccess
	lastConfirmedRefresh := current
	var uncertainRefresh, uncertainAccess string
	generation := uint64(1)
	for i := 0; i < 180; i++ {
		nextRefresh, nextAccess := randomTestFingerprint(t), randomTestFingerprint(t)
		requestCtx, finish := context.WithTimeout(context.Background(), 4*time.Second)
		rotation, rotateErr := store.RotateFamily(requestCtx, tokenstate.Rotation{
			FamilyID: raceID, Generation: generation, PresentedHash: current, NextHash: nextRefresh,
			AccessHash: nextAccess, ClientID: clientID,
			Resource: resource, AccessTTL: 5 * time.Minute,
		})
		finish()
		if rotateErr != nil {
			uncertain++
			uncertainRefresh, uncertainAccess = nextRefresh, nextAccess
			break
		}
		if rotation.Outcome != tokenstate.Rotated {
			invalid++
			break
		}
		generation++
		current = nextRefresh
		lastConfirmedRefresh = nextRefresh
		lastConfirmedAccess = nextAccess
		confirmed++
		time.Sleep(8 * time.Millisecond)
	}
	waitSentinelSignal(t, controlDir, "race-primary-killed", 45*time.Second)
	secondElection := sentinelTopology(t, sentinel, store, racePrimary, 1, 80*time.Second)
	stateActive, stateErr := store.FamilyActive(context.Background(), raceID)
	if stateErr != nil {
		t.Fatalf("family lookup failed after second promotion: %v", stateErr)
	}
	recoveredAccess, accessErr := store.ReadAccess(context.Background(), lastConfirmedAccess)
	if accessErr != nil {
		t.Fatalf("access lookup failed after second promotion: %v", accessErr)
	}
	actualRefresh, currentErr := store.client.HGet(context.Background(), familyKey(raceID), "current").Result()
	if currentErr != nil {
		t.Fatalf("refresh family state unavailable after second promotion: %v", currentErr)
	}
	confirmedAccessRetained := string(recoveredAccess) == string(grant)
	currentState := "unexpected"
	switch {
	case actualRefresh == familyFingerprint(lastConfirmedRefresh):
		currentState = "last-confirmed"
	case uncertainRefresh != "" && actualRefresh == familyFingerprint(uncertainRefresh):
		currentState = "ambiguous-write"
	}
	uncertainAccessRetained := false
	if uncertainAccess != "" {
		value, readErr := store.ReadAccess(context.Background(), uncertainAccess)
		if readErr != nil {
			t.Fatalf("ambiguous access-token lookup unavailable after promotion: %v", readErr)
		}
		uncertainAccessRetained = string(value) == string(grant)
	}
	// A post-write error can mean Lua committed even when WAIT or the reply
	// failed. A changed 'current' fingerprint alone is not proof that an
	// acknowledged write disappeared; it may be the ambiguous write.
	retainedAcknowledgment := confirmedAccessRetained && stateActive &&
		(currentState == "last-confirmed" ||
			(currentState == "ambiguous-write" && uncertainAccessRetained))

	metrics := struct {
		InitialPrimary          string `json:"initial_primary"`
		FirstPromotion          string `json:"first_promotion"`
		RacePrimary             string `json:"race_primary"`
		SecondPromotion         string `json:"second_promotion"`
		ConfirmedRotations      int    `json:"confirmed_rotations"`
		UncertainRotations      int    `json:"uncertain_rotations"`
		InvalidRotations        int    `json:"invalid_rotations"`
		FamilyActive            bool   `json:"family_active"`
		CurrentState            string `json:"current_state"`
		ConfirmedAccessRetained bool   `json:"confirmed_access_retained"`
		AmbiguousAccessRetained bool   `json:"ambiguous_access_retained"`
		LastConfirmedRetained   bool   `json:"last_confirmed_retained"`
	}{
		InitialPrimary: initialPrimary, FirstPromotion: firstElection,
		RacePrimary: racePrimary, SecondPromotion: secondElection,
		ConfirmedRotations: confirmed, UncertainRotations: uncertain,
		InvalidRotations: invalid, FamilyActive: stateActive,
		CurrentState: currentState, ConfirmedAccessRetained: confirmedAccessRetained,
		AmbiguousAccessRetained: uncertainAccessRetained,
		LastConfirmedRetained:   retainedAcknowledgment,
	}
	encoded, err := json.Marshal(metrics)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SENTINEL_FAILOVER_METRICS %s", encoded)
	if confirmed == 0 {
		t.Log("primary was interrupted before the first race rotation could complete")
	}
	if !confirmedAccessRetained || !stateActive {
		t.Log("OBSERVED: last confirmed family/access state was missing after promotion")
	}
	if currentState == "unexpected" || (currentState == "ambiguous-write" && !uncertainAccessRetained) {
		t.Log("OBSERVED: recovered refresh state differs from both known transitions or is incomplete")
	}
	if currentState == "ambiguous-write" && uncertainAccessRetained {
		t.Log("OBSERVED: a rotation with an ambiguous response was committed")
	}
	if uncertain > 0 {
		t.Log("OBSERVED: ambiguous rotation outcome; client must reauthorize rather than retry the old refresh token")
	}
	// This race observation is intentionally not a strong-consistency
	// assertion. The prior deterministic case asserts post-ACK recovery.
}

func sentinelTopology(t *testing.T, sentinel *redis.Client, store *Store, previous string, replicas int, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		primary, err := sentinel.Do(ctx, "SENTINEL", "get-master-addr-by-name", "mymaster").Slice()
		if err == nil && len(primary) == 2 {
			address := fmt.Sprint(primary[0]) + ":" + fmt.Sprint(primary[1])
			if previous == "" || address != previous {
				status, quorumErr := sentinel.Do(ctx, "SENTINEL", "CKQUORUM", "mymaster").Text()
				node := redis.NewClient(&redis.Options{
					Addr: address, DialTimeout: time.Second, ReadTimeout: time.Second,
					MaxRetries: -1,
				})
				info, infoErr := node.Info(ctx, "replication").Result()
				_ = node.Close()
				pingErr := store.Ping(ctx)
				if quorumErr == nil && strings.Contains(status, "OK") &&
					infoErr == nil && strings.Contains(info, "role:master") &&
					strings.Contains(info, fmt.Sprintf("connected_slaves:%d", replicas)) &&
					pingErr == nil {
					cancel()
					return address
				}
				lastErr = fmt.Errorf("quorum=%v, replicas=%d, info=%v, ping=%v",
					quorumErr, replicas, infoErr, pingErr)
			}
		} else {
			lastErr = err
		}
		cancel()
		time.Sleep(400 * time.Millisecond)
	}
	t.Fatalf("Sentinel topology did not stabilize in %s (previous=%q): %v", timeout, previous, lastErr)
	return ""
}

func getSentinelPrimary(sentinel *redis.Client) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	value, err := sentinel.Do(ctx, "SENTINEL", "get-master-addr-by-name", "mymaster").Slice()
	if err != nil || len(value) != 2 {
		return ""
	}
	return fmt.Sprint(value[0]) + ":" + fmt.Sprint(value[1])
}

func markSentinelPhase(t *testing.T, directory, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, name), []byte("ready\n"), 0600); err != nil {
		t.Fatalf("cannot signal failover phase %q: %v", name, err)
	}
}

func waitSentinelSignal(t *testing.T, directory, name string, timeout time.Duration) {
	t.Helper()
	filename := filepath.Join(directory, name)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filename); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatalf("reading phase signal %q: %v", name, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for orchestrator signal %s", name)
}

func waitSentinelReplicaAcknowledgments(t *testing.T, store *Store, replicas int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	probeKey := "panda:test:sentinel:probe:" + randomTestFamily(t)
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		conn := store.client.Conn()
		_, lastErr = conn.Do(ctx, "SET", probeKey, "ready", "PX", 5000).Result()
		if lastErr == nil {
			acknowledged, err := conn.Do(ctx, "WAIT", replicas, 1500).Int()
			if err == nil && acknowledged >= replicas {
				_ = conn.Close()
				cancel()
				return
			}
			lastErr = fmt.Errorf("replicas ACKed %d/%d: %w", acknowledged, replicas, err)
		}
		_ = conn.Close()
		cancel()
		time.Sleep(400 * time.Millisecond)
	}
	t.Fatalf("replicas did not acknowledge writes after rejoin: %v", lastErr)
}
