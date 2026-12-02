package storage

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/config"
)

func TestValkeyBrowserSessionTransitions(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("set VALKEY_TEST_ADDR to test against disposable Valkey")
	}
	store, err := NewStore(config.ValkeyConfig{Mode: "direct", Addr: address, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	index := "panda:browser:user:" + randomTestFingerprint(t)
	auth := "panda:browser:session:" + randomTestFingerprint(t)
	first := "panda:browser:session:" + randomTestFingerprint(t)
	second := "panda:browser:session:" + randomTestFingerprint(t)
	keys := []string{index, auth, first, second}
	t.Cleanup(func() {
		for _, key := range keys {
			if err := store.Remove(context.Background(), key); err != nil {
				t.Error(err)
			}
		}
	})
	ttl := time.Hour
	create := func(key, parent string) {
		t.Helper()
		if err := store.CreateBrowserSession(ctx, key, index, []byte("identity"), ttl, parent); err != nil {
			t.Fatal(err)
		}
	}
	create(auth, "")
	create(first, auth)
	create(second, auth)
	result, err := store.RenewBrowserSession(ctx, first, index, ttl, ttl/2)
	if err != nil || result != 0 {
		t.Fatalf("early renewal: %d %v", result, err)
	}
	if err := store.client.PExpire(ctx, first, ttl/3).Err(); err != nil {
		t.Fatal(err)
	}
	result, err = store.RenewBrowserSession(ctx, first, index, ttl, ttl/2)
	if err != nil || result != 1 {
		t.Fatalf("renewal: %d %v", result, err)
	}
	remaining, err := store.client.PTTL(ctx, first).Result()
	if err != nil || remaining < ttl-time.Second {
		t.Fatalf("TTL not extended: %s %v", remaining, err)
	}
	score, err := store.client.ZScore(ctx, index, first).Result()
	if err != nil || time.UnixMilli(int64(score)).Before(time.Now().Add(ttl-time.Second)) {
		t.Fatal("index expiry not extended", err)
	}
	// A stale index member is pruned by the next mutation.
	stale := "panda:browser:session:" + randomTestFingerprint(t)
	if err := store.CreateBrowserSession(ctx, stale, index, []byte("old"), time.Millisecond, auth); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if err := store.client.PExpire(ctx, second, ttl/3).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RenewBrowserSession(ctx, second, index, ttl, ttl/2); err != nil {
		t.Fatal(err)
	}
	if store.client.ZScore(ctx, index, stale).Err() == nil {
		t.Fatal("stale member retained")
	}
	// Both possible orderings must leave the session absent after revocation.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := store.RenewBrowserSession(ctx, first, index, ttl, ttl/2); err != nil {
			t.Error(err)
		}
	}()
	revoked, err := store.RevokeBrowserSessions(ctx, auth, index)
	wg.Wait()
	if err != nil || !revoked {
		t.Fatal("revocation failed", err)
	}
	for _, key := range keys {
		value, err := store.client.Exists(ctx, key).Result()
		if err != nil || value != 0 {
			t.Fatalf("key survived revocation: %v", err)
		}
	}
	result, err = store.RenewBrowserSession(ctx, first, index, ttl, ttl/2)
	if err != nil || result != -1 {
		t.Fatal("revoked credential renewed", result, err)
	}
	if err := store.CreateBrowserSession(ctx, first, index, []byte("late ticket"), ttl, auth); err == nil {
		t.Fatal("revoked parent accepted")
	}
}
