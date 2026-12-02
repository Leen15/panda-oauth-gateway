package browser

import (
	"context"
	"time"
)

// StateStore is a shared, TTL-bound, single-use state store for all gateway replicas.
// Take MUST be atomic (Valkey GETDEL) to prevent flow replay.
type StateStore interface {
	Put(ctx context.Context, key string, value []byte, ttl time.Duration) error
	Take(ctx context.Context, key string) ([]byte, error)
	Read(ctx context.Context, key string) ([]byte, error)
	Remove(ctx context.Context, key string) error
}

// Store adds atomic indexed session transitions to the single-use state store.
type Store interface {
	StateStore
	CreateBrowserSession(ctx context.Context, key, index string, value []byte, ttl time.Duration, parent string) error
	RenewBrowserSession(ctx context.Context, key, index string, ttl, interval time.Duration) (int, error)
	RevokeBrowserSessions(ctx context.Context, key, index string) (bool, error)
}
