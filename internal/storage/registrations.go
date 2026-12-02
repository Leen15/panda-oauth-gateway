package storage

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

const registrationIndex = "panda:mcp:client-expiry"

// Use Valkey's clock for the index and key expiry, including across replicas.
var createRegistrationScript = redis.NewScript(`
local clock = redis.call("TIME")
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
redis.call("ZREMRANGEBYSCORE", KEYS[2], "-inf", now)
if redis.call("ZCARD", KEYS[2]) >= tonumber(ARGV[3]) then
  return 0
end
local expires = now + tonumber(ARGV[2])
if not redis.call("SET", KEYS[1], ARGV[1], "PXAT", expires, "NX") then
  return redis.error_reply("registration key already exists")
end
redis.call("ZADD", KEYS[2], expires, KEYS[1])
return 1
`)

var renewRegistrationScript = redis.NewScript(`
local indexed = redis.call("ZSCORE", KEYS[2], KEYS[1])
local clock = redis.call("TIME")
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
local expires = now + tonumber(ARGV[1])
if redis.call("PEXPIREAT", KEYS[1], expires) == 1 and indexed then
  redis.call("ZADD", KEYS[2], expires, KEYS[1])
end
return 1
`)

// CreateRegistration atomically enforces the shared cap and writes the client.
func (s *Store) CreateRegistration(ctx context.Context, key string, payload []byte, ttl time.Duration, limit int) (bool, error) {
	if ttl.Milliseconds() <= 0 || limit <= 0 {
		return false, errors.New("invalid OAuth registration parameters")
	}
	return createRegistrationScript.Run(ctx, s.client, []string{key, registrationIndex}, payload, ttl.Milliseconds(), limit).Bool()
}

// RenewRegistration extends the key and its quota entry atomically. Clients
// registered before the cap was introduced retain their original renewal behavior.
func (s *Store) RenewRegistration(ctx context.Context, key string, ttl time.Duration) error {
	if ttl.Milliseconds() <= 0 {
		return errors.New("registration TTL must be positive")
	}
	return renewRegistrationScript.Run(ctx, s.client, []string{key, registrationIndex}, ttl.Milliseconds()).Err()
}
