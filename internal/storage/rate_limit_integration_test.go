package storage

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/config"
)

func TestValkeyOAuthRateLimitAtomicAcrossStores(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("VALKEY_TEST_ADDR not configured")
	}
	first, err := NewStore(config.ValkeyConfig{Mode: "direct", Addr: address, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewStore(config.ValkeyConfig{Mode: "direct", Addr: address, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	key := "integration:" + randomTestFingerprint(t)
	defer first.Remove(context.Background(), "panda:oauth-rate:"+key)
	for attempt := 0; attempt < 5; attempt++ {
		store := first
		if attempt%2 == 1 {
			store = second
		}
		allowed, err := store.Allow(context.Background(), key, 4, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if allowed != (attempt < 4) {
			t.Fatalf("cross-replica rate limit failed at attempt %d", attempt)
		}
	}
	ttl, err := first.client.TTL(context.Background(), "panda:oauth-rate:"+key).Result()
	if err != nil || ttl <= 0 {
		t.Fatalf("rate-limit counter has no expiry: %v, ttl=%s", err, ttl)
	}
}

func TestValkeyOAuthRateLimitConcurrentReplicas(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("VALKEY_TEST_ADDR not configured")
	}
	first, err := NewStore(config.ValkeyConfig{Mode: "direct", Addr: address, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewStore(config.ValkeyConfig{Mode: "direct", Addr: address, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	key := "concurrent:" + randomTestFingerprint(t)
	defer first.Remove(context.Background(), "panda:oauth-rate:"+key)
	const requests = 24
	const maxAllowed = 7
	var wg sync.WaitGroup
	allowedResults := make(chan bool, requests)
	errorsSeen := make(chan error, requests)
	for attempt := 0; attempt < requests; attempt++ {
		store := first
		if attempt%2 == 1 {
			store = second
		}
		wg.Add(1)
		go func(store *Store) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			allowed, err := store.Allow(ctx, key, maxAllowed, time.Minute)
			allowedResults <- allowed
			errorsSeen <- err
		}(store)
	}
	wg.Wait()
	close(allowedResults)
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatal(err)
		}
	}
	approved := 0
	for allowed := range allowedResults {
		if allowed {
			approved++
		}
	}
	if approved != maxAllowed {
		t.Fatalf("concurrent rate limit allowed %d of %d attempts, expected %d", approved, requests, maxAllowed)
	}
}
