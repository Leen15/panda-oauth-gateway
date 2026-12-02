package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/config"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
)

func randomTestFamily(t *testing.T) string {
	t.Helper()
	var bytes [32]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(bytes[:])
}

func randomTestFingerprint(t *testing.T) string {
	t.Helper()
	var bytes [32]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(bytes[:])
	return hex.EncodeToString(digest[:])
}

func TestValkeyFamilyLuaTransitions(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("Set VALKEY_TEST_ADDR to a disposable local Valkey instance to run Lua integration tests")
	}
	store, err := NewStore(config.ValkeyConfig{
		Mode: "direct", Addr: address, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := store.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	familyID := randomTestFamily(t)
	refresh := randomTestFingerprint(t)
	next := randomTestFingerprint(t)
	access := randomTestFingerprint(t)
	nextAccess := randomTestFingerprint(t)
	grant := []byte(`{"family_id":"` + familyID + `","email":"owner@example.test"}`)
	clientID, resource := "panda_test_client", "https://mcp.example.test/mcp/default/"
	t.Cleanup(func() {
		for _, key := range []string{
			familyKey(familyID), refreshKey(refresh), refreshKey(next),
			accessKey(access), accessKey(nextAccess),
		} {
			_ = store.Remove(context.Background(), key)
		}
	})
	initial := tokenstate.Initial{
		FamilyID: familyID, RefreshHash: refresh, AccessHash: access,
		ClientID: clientID, Resource: resource, Grant: grant,
		FamilyTTL: 3 * time.Minute, AccessTTL: time.Minute,
	}
	if err := store.CreateFamily(ctx, initial); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateFamily(ctx, initial); err == nil {
		t.Fatal("duplicate initial family was accepted")
	}
	active, err := store.FamilyActive(ctx, familyID)
	if err != nil || !active {
		t.Fatalf("initial family inactive: %v %v", active, err)
	}
	stored, err := store.ReadAccess(ctx, access)
	if err != nil || string(stored) != string(grant) {
		t.Fatalf("initial access not stored atomically: %s %v", stored, err)
	}
	rotate := tokenstate.Rotation{
		FamilyID: familyID, PresentedHash: refresh, NextHash: next,
		AccessHash: nextAccess, ClientID: clientID, Resource: resource,
		AccessTTL: time.Minute,
	}
	wrong := rotate
	wrong.ClientID = "another_client"
	result, err := store.RotateFamily(ctx, wrong)
	if err != nil || result.Outcome != tokenstate.Invalid {
		t.Fatalf("wrong client changed family: %+v %v", result, err)
	}
	result, err = store.RotateFamily(ctx, rotate)
	if err != nil || result.Outcome != tokenstate.Rotated || string(result.Grant) != string(grant) {
		t.Fatalf("atomic rotation failed: %+v %v", result, err)
	}
	stored, err = store.ReadAccess(ctx, nextAccess)
	if err != nil || string(stored) != string(grant) {
		t.Fatalf("rotated access not persisted with family: %s %v", stored, err)
	}
	result, err = store.RotateFamily(ctx, rotate)
	if err != nil || result.Outcome != tokenstate.Replay || string(result.Grant) != string(grant) {
		t.Fatalf("spent token did not revoke family: %+v %v", result, err)
	}
	active, err = store.FamilyActive(ctx, familyID)
	if err != nil || active {
		t.Fatalf("revoked family still active: %v %v", active, err)
	}
}

func TestValkeyFamilyConcurrentReplay(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("VALKEY_TEST_ADDR not configured")
	}
	store, err := NewStore(config.ValkeyConfig{
		Mode: "direct", Addr: address, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	family := randomTestFamily(t)
	refresh := randomTestFingerprint(t)
	access := randomTestFingerprint(t)
	if err := store.CreateFamily(ctx, tokenstate.Initial{
		FamilyID: family, RefreshHash: refresh, AccessHash: access,
		ClientID: "panda_concurrency", Resource: "urn:test:resource",
		Grant: []byte(`{"ok":true}`), FamilyTTL: time.Minute, AccessTTL: time.Minute,
	}); err != nil {
		t.Fatal(err)
	}
	defer store.Remove(ctx, familyKey(family))
	defer store.Remove(ctx, refreshKey(refresh))
	defer store.Remove(ctx, accessKey(access))
	const attempts = 8
	var wg sync.WaitGroup
	results := make(chan tokenstate.Outcome, attempts)
	errorsSeen := make(chan error, attempts)
	wg.Add(attempts)
	for range attempts {
		go func() {
			defer wg.Done()
			next := randomTestFingerprint(t)
			nextAccess := randomTestFingerprint(t)
			defer store.Remove(ctx, refreshKey(next))
			defer store.Remove(ctx, accessKey(nextAccess))
			outcome, err := store.RotateFamily(ctx, tokenstate.Rotation{
				FamilyID: family, PresentedHash: refresh, NextHash: next,
				AccessHash: nextAccess, ClientID: "panda_concurrency",
				Resource: "urn:test:resource", AccessTTL: time.Minute,
			})
			results <- outcome.Outcome
			errorsSeen <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatal(err)
		}
	}
	successes, replays := 0, 0
	for outcome := range results {
		switch outcome {
		case tokenstate.Rotated:
			successes++
		case tokenstate.Replay, tokenstate.Invalid:
			replays++
		default:
			t.Fatalf("unexpected rotation outcome: %q", outcome)
		}
	}
	if successes != 1 || replays != attempts-1 {
		t.Fatalf("concurrent scripts permitted %d successful rotations, %d replays", successes, replays)
	}
	active, err := store.FamilyActive(ctx, family)
	if err != nil || active {
		t.Fatalf("replayed family still active: %v %v", active, err)
	}
}

func TestValkeyReplicaACKFailureFailsClosed(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("VALKEY_TEST_ADDR not configured")
	}
	store, err := NewStore(config.ValkeyConfig{
		Mode: "direct", Addr: address, Timeout: time.Second,
		RefreshReplicaACKs: 1, ReplicaACKTimeout: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	family := randomTestFamily(t)
	refresh := randomTestFingerprint(t)
	access := randomTestFingerprint(t)
	defer store.Remove(context.Background(), familyKey(family))
	defer store.Remove(context.Background(), refreshKey(refresh))
	defer store.Remove(context.Background(), accessKey(access))
	err = store.CreateFamily(ctx, tokenstate.Initial{
		FamilyID: family, RefreshHash: refresh, AccessHash: access,
		ClientID: "panda_ack_test", Resource: "urn:test:resource",
		Grant: []byte(`{"ok":true}`), FamilyTTL: time.Minute, AccessTTL: time.Minute,
	})
	if err == nil {
		// An isolated primary cannot confirm a replica ACK.
		t.Fatalf("missing replica acknowledgment should fail closed: %v", err)
	}
	active, readErr := store.FamilyActive(context.Background(), family)
	if readErr != nil || !active {
		t.Fatalf("failed ACK response should not be mistaken for guaranteed rollback: %v %v", active, readErr)
	}
}

func TestValkeyFamilyReplayGrace(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("VALKEY_TEST_ADDR not configured")
	}
	store, err := NewStore(config.ValkeyConfig{Mode: "direct", Addr: address, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, name := range []string{"tolerated", "outside", "older", "disabled", "wrong-client", "wrong-resource", "legacy", "stale-successor", "expired", "revoked"} {
		t.Run(name, func(t *testing.T) {
			id, first, second, initialAccess := randomTestFamily(t), randomTestFingerprint(t), randomTestFingerprint(t), randomTestFingerprint(t)
			keys := []string{familyKey(id), refreshKey(first), accessKey(initialAccess)}
			defer func() {
				if err := store.client.Del(ctx, keys...).Err(); err != nil {
					t.Error(err)
				}
			}()
			if err := store.CreateFamily(ctx, tokenstate.Initial{
				FamilyID: id, RefreshHash: first, AccessHash: initialAccess,
				ClientID: "client", Resource: "resource", Grant: []byte("grant"), FamilyTTL: time.Hour, AccessTTL: time.Minute,
			}); err != nil {
				t.Fatal(err)
			}
			r := tokenstate.Rotation{FamilyID: id, PresentedHash: first, NextHash: second, AccessHash: randomTestFingerprint(t), ClientID: "client", Resource: "resource", AccessTTL: time.Minute, ReplayGrace: 15 * time.Minute}
			rotate := func(item tokenstate.Rotation) tokenstate.Result {
				t.Helper()
				keys = append(keys, refreshKey(item.NextHash), accessKey(item.AccessHash), pendingAccessKey(item.AccessHash))
				result, err := store.RotateFamily(ctx, item)
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			if got := rotate(r); got.Outcome != tokenstate.Rotated {
				t.Fatalf("rotation: %+v", got)
			}
			want, active := tokenstate.Replay, false
			switch name {
			case "tolerated":
				want, active = tokenstate.ReplayTolerated, true
			case "outside":
				clock, err := store.client.Time(ctx).Result()
				if err != nil {
					t.Fatal(err)
				}
				if err := store.client.HSet(ctx, familyKey(id), "spent_at", clock.Add(-16*time.Minute).UnixMicro()).Err(); err != nil {
					t.Fatal(err)
				}
			case "older":
				next := r
				next.PresentedHash, next.NextHash, next.AccessHash = second, randomTestFingerprint(t), randomTestFingerprint(t)
				if got := rotate(next); got.Outcome != tokenstate.Rotated {
					t.Fatalf("second rotation: %+v", got)
				}
			case "disabled":
				r.ReplayGrace = 0
			case "wrong-client":
				r.ClientID = "other"
				want, active = tokenstate.Invalid, true
			case "wrong-resource":
				r.Resource = "other"
				want, active = tokenstate.Invalid, true
			case "legacy":
				if err := store.client.HDel(ctx, familyKey(id), "previous", "spent_at", "spent_successor").Err(); err != nil {
					t.Fatal(err)
				}
			case "stale-successor":
				if err := store.client.HSet(ctx, familyKey(id), "spent_successor", "old-current").Err(); err != nil {
					t.Fatal(err)
				}
			case "expired":
				if err := store.client.Del(ctx, familyKey(id)).Err(); err != nil {
					t.Fatal(err)
				}
				want = tokenstate.Invalid
			case "revoked":
				if err := store.client.HSet(ctx, familyKey(id), "status", "revoked").Err(); err != nil {
					t.Fatal(err)
				}
				want = tokenstate.Invalid
			}
			before, err := store.client.HGetAll(ctx, familyKey(id)).Result()
			if err != nil {
				t.Fatal(err)
			}
			ttlBefore, err := store.client.PTTL(ctx, familyKey(id)).Result()
			if err != nil {
				t.Fatal(err)
			}
			r.NextHash, r.AccessHash = randomTestFingerprint(t), randomTestFingerprint(t)
			for range 2 {
				got := rotate(r)
				if got.Outcome != want {
					t.Fatalf("replay: %+v, want %s", got, want)
				}
				if want == tokenstate.Replay || want == tokenstate.ReplayTolerated {
					if string(got.Grant) != "grant" {
						t.Fatal("missing audit grant")
					}
				}
				if want == tokenstate.Replay {
					want = tokenstate.Invalid
				}
			}
			if got, err := store.FamilyActive(ctx, id); err != nil || got != active {
				t.Fatalf("active=%v %v", got, err)
			}
			after, err := store.client.HGetAll(ctx, familyKey(id)).Result()
			if err != nil {
				t.Fatal(err)
			}
			ttlAfter, err := store.client.PTTL(ctx, familyKey(id)).Result()
			if err != nil {
				t.Fatal(err)
			}
			if after["spent_at"] != before["spent_at"] || after["current"] != before["current"] || ttlAfter > ttlBefore {
				t.Fatal("replay changed rotation time, current token or extended family")
			}
			if n, err := store.client.Exists(ctx, refreshKey(r.NextHash), accessKey(r.AccessHash)).Result(); err != nil || n != 0 {
				t.Fatalf("replay issued credentials: %d %v", n, err)
			}
			if name == "tolerated" {
				r.PresentedHash = second
				if got := rotate(r); got.Outcome != tokenstate.Rotated {
					t.Fatalf("current token unusable: %+v", got)
				}
			}
		})
	}
}

// Exercise publication separately: staging must not start the replay window or
// replace the previous tombstone while WAIT and Sentinel probes are pending.
func TestValkeyFamilyStagedReplayGrace(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("VALKEY_TEST_ADDR not configured")
	}
	store, err := NewStore(config.ValkeyConfig{Mode: "direct", Addr: address, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	id, first, second, third := randomTestFamily(t), randomTestFingerprint(t), randomTestFingerprint(t), randomTestFingerprint(t)
	access, nextAccess, thirdAccess := randomTestFingerprint(t), randomTestFingerprint(t), randomTestFingerprint(t)
	keys := []string{familyKey(id), refreshKey(first), refreshKey(second), refreshKey(third), accessKey(access), accessKey(nextAccess), accessKey(thirdAccess), pendingAccessKey(thirdAccess)}
	defer func() {
		if err := store.client.Del(ctx, keys...).Err(); err != nil {
			t.Error(err)
		}
	}()
	if err := store.CreateFamily(ctx, tokenstate.Initial{FamilyID: id, RefreshHash: first, AccessHash: access, ClientID: "client", Resource: "resource", Grant: []byte("grant"), FamilyTTL: time.Hour, AccessTTL: time.Minute}); err != nil {
		t.Fatal(err)
	}
	r := tokenstate.Rotation{FamilyID: id, PresentedHash: first, NextHash: second, AccessHash: nextAccess, ClientID: "client", Resource: "resource", AccessTTL: time.Minute, ReplayGrace: 15 * time.Minute}
	if got, err := store.RotateFamily(ctx, r); err != nil || got.Outcome != tokenstate.Rotated {
		t.Fatalf("first rotation: %+v %v", got, err)
	}
	spentBefore, err := store.client.HGet(ctx, familyKey(id), "spent_at").Result()
	if err != nil {
		t.Fatal(err)
	}
	reply, err := rotateFamilyScript.Run(ctx, store.client,
		[]string{familyKey(id), refreshKey(second), refreshKey(third), pendingAccessKey(thirdAccess), accessKey(thirdAccess)},
		id, second, "client", "resource", third, time.Minute.Milliseconds(), 1, (15 * time.Minute).Microseconds()).Slice()
	if err != nil || len(reply) == 0 || reply[0] != int64(1) {
		t.Fatalf("stage: %v %v", reply, err)
	}
	spentStaged, err := store.client.HGet(ctx, familyKey(id), "spent_at").Result()
	if err != nil {
		t.Fatal(err)
	}
	if spentBefore != spentStaged {
		t.Fatal("staging moved replay window")
	}
	if got, err := store.RotateFamily(ctx, r); err != nil || got.Outcome != tokenstate.ReplayTolerated {
		t.Fatalf("previous replay during staging: %+v %v", got, err)
	}
	if grant, err := store.ReadAccess(ctx, thirdAccess); err != nil || len(grant) != 0 {
		t.Fatalf("staged access visible: %s %v", grant, err)
	}
	clock, err := store.client.Time(ctx).Result()
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := confirmRotationScript.Run(ctx, store.client,
		[]string{familyKey(id), refreshKey(third), pendingAccessKey(thirdAccess), accessKey(thirdAccess)}, second, third).Int()
	if err != nil || confirmed != 1 {
		t.Fatalf("publication: %d %v", confirmed, err)
	}
	spent, err := store.client.HGet(ctx, familyKey(id), "spent_at").Int64()
	if err != nil {
		t.Fatal(err)
	}
	if spent < clock.UnixMicro() {
		t.Fatal("window started before publication")
	}
	r.PresentedHash, r.NextHash, r.AccessHash = second, randomTestFingerprint(t), randomTestFingerprint(t)
	if got, err := store.RotateFamily(ctx, r); err != nil || got.Outcome != tokenstate.ReplayTolerated {
		t.Fatalf("published predecessor: %+v %v", got, err)
	}
	r.PresentedHash = first
	if got, err := store.RotateFamily(ctx, r); err != nil || got.Outcome != tokenstate.Replay {
		t.Fatalf("older predecessor: %+v %v", got, err)
	}
}

func TestValkeyFamilyPolicyDenialDuringStaging(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("VALKEY_TEST_ADDR not configured")
	}
	store, err := NewStore(config.ValkeyConfig{Mode: "direct", Addr: address, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	id := randomTestFamily(t)
	current, next, access, nextAccess := randomTestFingerprint(t), randomTestFingerprint(t), randomTestFingerprint(t), randomTestFingerprint(t)
	keys := []string{familyKey(id), refreshKey(current), refreshKey(next), pendingAccessKey(nextAccess), accessKey(nextAccess)}
	defer func() {
		if err := store.client.Del(ctx, append(keys, accessKey(access))...).Err(); err != nil {
			t.Error(err)
		}
	}()
	if err := store.CreateFamily(ctx, tokenstate.Initial{
		FamilyID: id, RefreshHash: current, AccessHash: access, ClientID: "client", Resource: "resource",
		Grant: []byte("grant"), FamilyTTL: time.Hour, AccessTTL: time.Minute,
	}); err != nil {
		t.Fatal(err)
	}
	reply, err := rotateFamilyScript.Run(ctx, store.client, keys,
		id, current, "client", "resource", next, time.Minute.Milliseconds(), 1, 0, 0).Slice()
	if err != nil || len(reply) == 0 || reply[0] != int64(1) {
		t.Fatalf("stage: %v %v", reply, err)
	}

	for _, presented := range []string{next, randomTestFingerprint(t)} {
		binding := tokenstate.RefreshBinding{FamilyID: id, PresentedHash: presented, ClientID: "client"}
		if _, grant, err := store.ReadRefreshGrant(ctx, binding); err != nil || grant != nil {
			t.Fatalf("unpublished or unknown token matched: %v %v", grant, err)
		}
		denial := tokenstate.Rotation{FamilyID: id, PresentedHash: presented, ClientID: "client", Resource: "resource", PolicyDenied: true}
		if result, err := store.RotateFamily(ctx, denial); err != nil || result.Outcome != tokenstate.Invalid {
			t.Fatalf("unpublished or unknown token revoked family: %+v %v", result, err)
		}
	}
	bound, grant, err := store.ReadRefreshGrant(ctx, tokenstate.RefreshBinding{FamilyID: id, PresentedHash: current, ClientID: "client"})
	if err != nil || bound != "resource" || string(grant) != "grant" {
		t.Fatalf("current token binding: %q %q %v", bound, grant, err)
	}
	denial := tokenstate.Rotation{FamilyID: id, PresentedHash: current, ClientID: "client", Resource: bound, PolicyDenied: true}
	if result, err := store.RotateFamily(ctx, denial); err != nil || result.Outcome != tokenstate.PolicyRevoked {
		t.Fatalf("policy revocation: %+v %v", result, err)
	}
	confirmed, err := confirmRotationScript.Run(ctx, store.client,
		[]string{keys[0], keys[2], keys[3], keys[4]}, current, next).Int()
	if err != nil || confirmed != 0 {
		t.Fatalf("revoked stage published: %d %v", confirmed, err)
	}
	if grant, err := store.ReadAccess(ctx, nextAccess); err != nil || grant != nil {
		t.Fatalf("staged access became visible: %v %v", grant, err)
	}
}
