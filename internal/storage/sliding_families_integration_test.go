package storage

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/config"
	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
)

func TestValkeySlidingFamily(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("VALKEY_TEST_ADDR not configured")
	}
	store, err := NewStore(config.ValkeyConfig{Mode: "direct", Addr: address, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id, current, initialAccess := randomTestFamily(t), randomTestFingerprint(t), randomTestFingerprint(t)
	first := current
	key := familyKey(id)
	const idle = 10 * time.Second
	if err := store.CreateFamily(ctx, tokenstate.Initial{
		FamilyID: id, RefreshHash: current, AccessHash: initialAccess, ClientID: "client", Resource: "resource",
		Grant: []byte("grant"), FamilyTTL: idle, AccessTTL: 15 * time.Minute,
	}); err != nil {
		t.Fatal(err)
	}
	keys := []string{key, accessKey(initialAccess)}
	defer func() { _ = store.client.Del(ctx, keys...).Err() }()
	expiry := func(key string) time.Duration {
		t.Helper()
		value, err := store.client.PExpireTime(ctx, key).Result()
		if err != nil || value <= 0 {
			t.Fatalf("read expiry: %v %v", value, err)
		}
		return value
	}
	if expiry(key) != expiry(accessKey(initialAccess)) {
		t.Fatal("initial access token outlives family")
	}
	newRotation := func() tokenstate.Rotation {
		return tokenstate.Rotation{
			FamilyID: id, ClientID: "client", Resource: "resource", AccessTTL: 15 * time.Minute, ReplayGrace: time.Minute,
			PresentedHash: current, NextHash: randomTestFingerprint(t), AccessHash: randomTestFingerprint(t),
		}
	}
	rotate := func(r tokenstate.Rotation, want tokenstate.Outcome) tokenstate.Result {
		t.Helper()
		got, err := store.RotateFamily(ctx, r)
		if err != nil || got.Outcome != want {
			t.Fatalf("rotation outcome %q, want %q, error %v", got.Outcome, want, err)
		}
		return got
	}
	if err := store.client.PExpire(ctx, key, time.Second).Err(); err != nil {
		t.Fatal(err)
	}
	before := expiry(key)
	bad := newRotation()
	for _, change := range []func(*tokenstate.Rotation){
		func(r *tokenstate.Rotation) { r.Generation = 2 },
		func(r *tokenstate.Rotation) { r.PresentedHash = randomTestFingerprint(t) },
		func(r *tokenstate.Rotation) { r.ClientID = "other" },
		func(r *tokenstate.Rotation) { r.Resource = "other" },
	} {
		bad.Generation = 1
		binding := bad
		change(&binding)
		rotate(binding, tokenstate.Invalid)
	}
	if expiry(key) != before {
		t.Fatal("invalid attempts renewed the family")
	}

	var predecessor tokenstate.Rotation
	fingerprints := []string{first}
	for generation := uint64(1); generation <= 40; generation++ {
		r := newRotation()
		r.Generation = generation
		fingerprints = append(fingerprints, r.NextHash)
		keys = append(keys, accessKey(r.AccessHash))
		if result := rotate(r, tokenstate.Rotated); result.AccessTTL != idle {
			t.Fatalf("published access lifetime = %v, want %v", result.AccessTTL, idle)
		}
		beforeRefresh := expiry(key)
		if beforeRefresh <= before || expiry(accessKey(r.AccessHash)) != beforeRefresh {
			t.Fatal("publication did not renew family and access together")
		}
		rotate(r, tokenstate.ReplayTolerated)
		if expiry(key) != beforeRefresh {
			t.Fatal("predecessor replay renewed the family")
		}
		if err := store.client.PExpire(ctx, key, time.Second).Err(); err != nil {
			t.Fatal(err)
		}
		before = expiry(key)
		current, predecessor = r.NextHash, r
	}
	// The family hash must be the only home for refresh fingerprints.
	for _, fingerprint := range fingerprints {
		matches := store.client.Scan(ctx, 0, oauthPrefix+"*:"+fingerprint, 100).Iterator()
		if matches.Next(ctx) || matches.Err() != nil {
			t.Fatalf("unexpected key for a refresh fingerprint: %v", matches.Err())
		}
	}
	fields, err := store.client.HGetAll(ctx, key).Result()
	if err != nil || len(fields) != 9 || len(fields["generation"]) != 8 ||
		len(fields["current"]) != 32 || len(fields["previous"]) != 32 || fields["idle_ms"] != "10000" {
		t.Fatalf("unexpected sliding reuse-index layout: %v", err)
	}

	// Many publications of the same generation produce one winner.
	const attempts = 8
	type attemptResult struct {
		outcome tokenstate.Outcome
		err     error
	}
	results := make(chan attemptResult, attempts)
	var wg sync.WaitGroup
	for range attempts {
		r := newRotation()
		r.Generation = predecessor.Generation + 1
		keys = append(keys, accessKey(r.AccessHash))
		wg.Go(func() {
			got, err := store.RotateFamily(ctx, r)
			results <- attemptResult{got.Outcome, err}
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for got := range results {
		if got.err != nil || (got.outcome != tokenstate.Rotated && got.outcome != tokenstate.ReplayTolerated) {
			t.Fatalf("concurrent rotation: %q %v", got.outcome, got.err)
		}
		if got.outcome == tokenstate.Rotated {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("concurrent publication winners = %d, want 1", winners)
	}
	before = expiry(key)
	rotate(predecessor, tokenstate.Replay)
	if expiry(key) != before {
		t.Fatal("revoking replay renewed the family")
	}
	if active, err := store.FamilyActive(ctx, id); err != nil || active {
		t.Fatalf("older generation did not revoke the family: %v %v", active, err)
	}
}

func TestValkeySlidingFamilyStagingAndExpiry(t *testing.T) {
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
	id, first, initialAccess := randomTestFamily(t), randomTestFingerprint(t), randomTestFingerprint(t)
	const idle = 1500 * time.Millisecond
	key := familyKey(id)
	if err := store.CreateFamily(ctx, tokenstate.Initial{
		FamilyID: id, RefreshHash: first, AccessHash: initialAccess, ClientID: "client", Resource: "resource",
		Grant: []byte("grant"), FamilyTTL: idle, AccessTTL: time.Minute,
	}); err != nil {
		t.Fatal(err)
	}
	before, err := store.client.PExpireTime(ctx, key).Result()
	if err != nil {
		t.Fatal(err)
	}
	stage := func(next, access string) []string {
		t.Helper()
		keys := []string{key, pendingAccessKey(access), accessKey(access)}
		reply, err := rotateFamilyScript.Run(ctx, store.client, keys,
			familyFingerprint(first), "client", "resource", 1, familyFingerprint(next),
			time.Minute.Milliseconds(), true, 0, false).Slice()
		if err != nil || len(reply) != 3 || reply[0] != int64(1) {
			t.Fatalf("stage was not recorded: %v", err)
		}
		_, grant, err := store.ReadRefreshGrant(ctx, tokenstate.RefreshBinding{
			FamilyID: id, ClientID: "client", PresentedHash: next, Generation: 2,
		})
		if err != nil || grant != nil {
			t.Fatalf("staged refresh became usable: %v", err)
		}
		if grant, err := store.ReadAccess(ctx, access); err != nil || grant != nil {
			t.Fatalf("staged access became usable: %v", err)
		}
		return keys
	}
	confirm := func(next string, keys []string) int64 {
		t.Helper()
		ttl, err := confirmRotationScript.Run(ctx, store.client, keys,
			familyFingerprint(first), familyFingerprint(next), 1, time.Minute.Milliseconds()).Int64()
		if err != nil {
			t.Fatal(err)
		}
		return ttl
	}
	next1, next2 := randomTestFingerprint(t), randomTestFingerprint(t)
	firstStage := stage(next1, randomTestFingerprint(t))
	secondStage := stage(next2, randomTestFingerprint(t))
	if got, err := store.client.PExpireTime(ctx, key).Result(); err != nil || got != before {
		t.Fatalf("staging changed the idle deadline: %v %v", got, err)
	}
	if confirm(next1, firstStage) != 0 || confirm(next2, secondStage) != idle.Milliseconds() {
		t.Fatal("publication accepted a replaced stage or failed to publish the current stage")
	}
	if _, grant, err := store.ReadRefreshGrant(ctx, tokenstate.RefreshBinding{
		FamilyID: id, ClientID: "client", PresentedHash: next1, Generation: 2,
	}); err != nil || grant != nil {
		t.Fatalf("losing stage matched the published generation: %v", err)
	}
	time.Sleep(idle + 25*time.Millisecond)
	if active, err := store.FamilyActive(ctx, id); err != nil || active {
		t.Fatalf("idle family remained active: %v %v", active, err)
	}
	if _, grant, err := store.ReadRefreshGrant(ctx, tokenstate.RefreshBinding{
		FamilyID: id, ClientID: "client", PresentedHash: next2, Generation: 2,
	}); err != nil || grant != nil {
		t.Fatalf("idle refresh remained usable: %v", err)
	}
}
