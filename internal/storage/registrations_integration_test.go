package storage

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/config"
	"github.com/redis/go-redis/v9"
)

func TestValkeyOAuthRegistrationCap(t *testing.T) {
	addr := os.Getenv("VALKEY_TEST_ADDR")
	if addr == "" {
		t.Skip("Set VALKEY_TEST_ADDR to a disposable local Valkey instance")
	}
	var stores []*Store
	for range 2 {
		store, err := NewStore(config.ValkeyConfig{Mode: "direct", Addr: addr, Timeout: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		stores = append(stores, store)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	db := stores[0].client
	testPrefix := "panda:mcp:client:test:" + randomTestFamily(t) + ":"
	keys := []string{testPrefix + "first", testPrefix + "second", testPrefix + "legacy", testPrefix + "expired"}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := db.ZRem(ctx, registrationIndex, keys[0], keys[1], keys[3]).Err(); err != nil {
			t.Error(err)
		}
		if err := db.Del(ctx, keys...).Err(); err != nil {
			t.Error(err)
		}
	})
	if err := db.ZAdd(ctx, registrationIndex, redis.Z{Score: 0, Member: keys[3]}).Err(); err != nil {
		t.Fatal(err)
	}
	const limit, ttl = 1, time.Minute
	var wg sync.WaitGroup
	var created [2]bool
	for i, store := range stores {
		wg.Go(func() {
			var err error
			created[i], err = store.CreateRegistration(ctx, keys[i], []byte("client"), ttl, limit)
			if err != nil {
				t.Errorf("registration %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	if created[0] == created[1] {
		t.Fatalf("exactly one registration should succeed: %v", created)
	}
	winner, loser := keys[0], keys[1]
	if created[1] {
		winner, loser = loser, winner
	}
	if count, err := db.Exists(ctx, winner, loser).Result(); err != nil || count != 1 {
		t.Fatalf("stored registrations=%d, error=%v", count, err)
	}
	if err := stores[0].RenewRegistration(ctx, winner, 2*ttl); err != nil {
		t.Fatal(err)
	}
	expires, err := db.Do(ctx, "PEXPIRETIME", winner).Int64()
	if err != nil {
		t.Fatal(err)
	}
	if score, err := db.ZScore(ctx, registrationIndex, winner).Result(); err != nil || score != float64(expires) {
		t.Fatalf("quota expiry %v differs from key expiry %v: %v", score, expires, err)
	}
	if err := stores[0].Put(ctx, keys[2], []byte("legacy"), ttl); err != nil {
		t.Fatal(err)
	}
	if err := stores[1].RenewRegistration(ctx, keys[2], 2*ttl); err != nil {
		t.Fatal(err)
	}
	if remaining, err := db.PTTL(ctx, keys[2]).Result(); err != nil || remaining <= ttl {
		t.Fatalf("legacy registration renewal: %v, %v", remaining, err)
	}
	if err := db.ZScore(ctx, registrationIndex, keys[2]).Err(); !errors.Is(err, redis.Nil) {
		t.Fatalf("legacy registration should not take a quota slot: %v", err)
	}
}
