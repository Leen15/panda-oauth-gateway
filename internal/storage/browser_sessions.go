package storage

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// Sorted-set scores track expiry so stale fingerprints are pruned without scans.
const browserIndexMaintenance = `
local clock = redis.call('TIME')
local now = tonumber(clock[1])*1000 + math.floor(tonumber(clock[2])/1000)
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
`
const browserIndexExpiry = `
local last = redis.call('ZREVRANGE', KEYS[2], 0, 0, 'WITHSCORES')
if #last > 0 then redis.call('PEXPIREAT', KEYS[2], math.ceil(tonumber(last[2]))) end
`

var createBrowserSession = redis.NewScript(browserIndexMaintenance + `
if ARGV[3] ~= '' and (redis.call('EXISTS', ARGV[3]) == 0 or not redis.call('ZSCORE', KEYS[2], ARGV[3])) then return 0 end
if redis.call('ZCARD', KEYS[2]) >= 1024 then return 0 end
if not redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2], 'NX') then return 0 end
redis.call('ZADD', KEYS[2], now + tonumber(ARGV[2]), KEYS[1])
` + browserIndexExpiry + `return 1`)
var renewBrowserSession = redis.NewScript(`
local ttl = redis.call('PTTL', KEYS[1])
if ttl <= 0 or not redis.call('ZSCORE', KEYS[2], KEYS[1]) then return -1 end
if ttl >= tonumber(ARGV[1])-tonumber(ARGV[2]) then return 0 end
` + browserIndexMaintenance + `
redis.call('PEXPIRE', KEYS[1], ARGV[1])
redis.call('ZADD', KEYS[2], now + tonumber(ARGV[1]), KEYS[1])
` + browserIndexExpiry + `return 1`)
var revokeBrowserSessions = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 0 or not redis.call('ZSCORE', KEYS[2], KEYS[1]) then return 0 end
local members = redis.call('ZRANGE', KEYS[2], 0, -1)
for _, key in ipairs(members) do redis.call('DEL', key) end
redis.call('DEL', KEYS[2])
return 1
`)

// CreateBrowserSession atomically indexes a credential; parent binds outstanding
// login tickets to a still-live logout identity, preventing post-logout issuance.
func (s *Store) CreateBrowserSession(ctx context.Context, key, index string, value []byte, ttl time.Duration, parent string) error {
	if ttl.Milliseconds() <= 0 {
		return errors.New("invalid browser session TTL")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	n, err := createBrowserSession.Run(ctx, s.client, []string{key, index}, value, ttl.Milliseconds(), parent).Int()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("browser session creation rejected")
	}
	return nil
}

// RenewBrowserSession returns -1 for a missing/revoked credential, 0 unchanged,
// or 1 renewed. It never recreates a key, including after concurrent revocation.
func (s *Store) RenewBrowserSession(ctx context.Context, key, index string, ttl, interval time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return renewBrowserSession.Run(ctx, s.client, []string{key, index}, ttl.Milliseconds(), interval.Milliseconds()).Int()
}

func (s *Store) RevokeBrowserSessions(ctx context.Context, key, index string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	n, err := revokeBrowserSessions.Run(ctx, s.client, []string{key, index}).Int()
	return n == 1, err
}
