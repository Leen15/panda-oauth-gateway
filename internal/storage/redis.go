package storage

import (
	"context"
	"errors"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/config"
	"github.com/redis/go-redis/v9"
)

// oauthRateScript uses atomic INCR plus an expiry for each UTC-minute
// bucket. Counts are shared across replicas and remain bounded by TTL.
var oauthRateScript = redis.NewScript(`
local count = redis.call("INCR", KEYS[1])
if count == 1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
return count
`)

type Store struct {
	client      *redis.Client
	ackReplicas int
	ackTimeout  time.Duration
	quorum      *sentinelQuorum
}

func NewStore(cfg config.ValkeyConfig) (*Store, error) {
	var client *redis.Client
	switch cfg.Mode {
	case "direct":
		client = redis.NewClient(&redis.Options{
			Addr: cfg.Addr, Password: cfg.Password,
			DialTimeout: cfg.Timeout, ReadTimeout: cfg.Timeout, WriteTimeout: cfg.Timeout,
			MaxRetries: -1,
		})
	case "sentinel":
		client = redis.NewFailoverClient(sentinelFailoverOptions(cfg))
	default:
		return nil, errors.New("unsupported Valkey mode")
	}
	store := &Store{
		client: client, ackReplicas: cfg.RefreshReplicaACKs,
		ackTimeout: cfg.ReplicaACKTimeout,
	}
	if cfg.Mode == "sentinel" {
		store.quorum = newSentinelQuorum(cfg.Sentinels, cfg.MasterName, cfg.SentinelUsername, cfg.SentinelPassword, cfg.Timeout)
	}
	return store, nil
}

func sentinelFailoverOptions(cfg config.ValkeyConfig) *redis.FailoverOptions {
	return &redis.FailoverOptions{
		MasterName: cfg.MasterName, SentinelAddrs: cfg.Sentinels,
		Password: cfg.Password, SentinelUsername: cfg.SentinelUsername, SentinelPassword: cfg.SentinelPassword,
		DialTimeout: cfg.Timeout, ReadTimeout: cfg.Timeout, WriteTimeout: cfg.Timeout,
		MaxRetries: -1,
	}
}

func (s *Store) Close() error {
	if s.quorum != nil {
		s.quorum.close()
	}
	return s.client.Close()
}
func (s *Store) Ping(ctx context.Context) error { return s.client.Ping(ctx).Err() }

// Allow applies a shared rate limit with one atomic Valkey round trip.
// Any network or script failure is returned to the OAuth handler to fail closed.
func (s *Store) Allow(ctx context.Context, key string, limit int, ttl time.Duration) (bool, error) {
	if key == "" || len(key) > 250 || limit <= 0 || ttl <= 0 {
		return false, errors.New("invalid OAuth rate-limit parameters")
	}
	count, err := oauthRateScript.Run(ctx, s.client, []string{"panda:oauth-rate:" + key}, ttl.Milliseconds()).Int64()
	if err != nil {
		return false, err
	}
	return count <= int64(limit), nil
}

func (s *Store) Put(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("TTL must be positive")
	}
	created, err := s.client.SetNX(ctx, key, value, ttl).Result()
	if err != nil {
		return err
	}
	if !created {
		return errors.New("state key already exists")
	}
	return nil
}

func (s *Store) Take(ctx context.Context, key string) ([]byte, error) {
	value, err := s.client.GetDel(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	return value, err
}

func (s *Store) Read(ctx context.Context, key string) ([]byte, error) {
	value, err := s.client.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	return value, err
}

func (s *Store) Remove(ctx context.Context, key string) error {
	return s.client.Del(ctx, key).Err()
}
