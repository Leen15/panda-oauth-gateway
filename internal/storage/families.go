package storage

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
	"github.com/redis/go-redis/v9"
)

const oauthPrefix = "panda:mcp:"

// Each family mutation is atomic on the primary. Valkey replication is
// asynchronous, so a promoted Sentinel replica may still miss the write.
var createFamilyScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[1], KEYS[2]) ~= 0 then
  return 0
end
redis.call('HSET', KEYS[1], 'status', 'active', 'current', ARGV[1],
  'client', ARGV[2], 'resource', ARGV[3], 'grant', ARGV[4],
  'generation', struct.pack('>I8', 1), 'idle_ms', ARGV[5])
redis.call('PEXPIRE', KEYS[1], ARGV[5])
redis.call('SET', KEYS[2], ARGV[4], 'PX', math.min(tonumber(ARGV[5]), tonumber(ARGV[6])))
return 1
`)

// The caller has verified the MAC. Both reads and mutations verify the
// binding and reject refresh tokens that have yet to be published.
const checkRefreshBinding = `
local function bound_resource(presented_generation)
  if redis.call('HGET', KEYS[1], 'status') ~= 'active' or
     redis.call('HGET', KEYS[1], 'client') ~= ARGV[2] then
    return nil
  end
  local packed = redis.call('HGET', KEYS[1], 'generation')
  if not packed then
    return nil
  end
  local generation = struct.unpack('>I8', packed)
  if presented_generation > generation or
     (presented_generation == generation and redis.call('HGET', KEYS[1], 'current') ~= ARGV[1]) then
    return nil
  end
  local resource = redis.call('HGET', KEYS[1], 'resource')
  if resource and (ARGV[3] == '' or resource == ARGV[3]) then
    return resource, generation
  end
end
`

var readRefreshGrantScript = redis.NewScript(checkRefreshBinding + `
local resource = bound_resource(tonumber(ARGV[4]))
if not resource or redis.call('PTTL', KEYS[1]) <= 0 then
  return {}
end
local grant = redis.call('HGET', KEYS[1], 'grant')
if not grant then
  return redis.error_reply('missing OAuth family grant')
end
return {resource, grant}
`)

// Renew only while publishing the successor. This helper runs in the same
// script as access-token publication.
const publishRefresh = `
local function publish(previous, successor, generation, idle_ttl)
  local clock = redis.call('TIME')
  redis.call('HSET', KEYS[1], 'current', successor, 'previous', previous,
    'generation', struct.pack('>I8', generation + 1),
    'spent_at', string.format('%.0f', tonumber(clock[1]) * 1000000 + tonumber(clock[2])))
  redis.call('PEXPIRE', KEYS[1], idle_ttl)
  redis.call('HDEL', KEYS[1], 'pending_refresh', 'pending_access')
end
`

var rotateFamilyScript = redis.NewScript(checkRefreshBinding + publishRefresh + `
local presented_generation = tonumber(ARGV[4])
local resource, generation = bound_resource(presented_generation)
local ttl = redis.call('PTTL', KEYS[1])
if not resource or ttl <= 0 then
  return {0}
end
if presented_generation < generation then
  local spent_at = tonumber(redis.call('HGET', KEYS[1], 'spent_at'))
  local grace = tonumber(ARGV[8])
  if grace and grace > 0 and spent_at and presented_generation == generation - 1 and
     redis.call('HGET', KEYS[1], 'previous') == ARGV[1] then
    local clock = redis.call('TIME')
    local elapsed = tonumber(clock[1]) * 1000000 + tonumber(clock[2]) - spent_at
    if elapsed >= 0 and elapsed * 1000 <= grace then
      return {4, redis.call('HGET', KEYS[1], 'grant') or ''}
    end
  end
  redis.call('HSET', KEYS[1], 'status', 'revoked')
  return {2, redis.call('HGET', KEYS[1], 'grant') or ''}
end
-- A concurrent publication may have spent the token since the policy read.
-- The replay branch above still governs that case.
if ARGV[9] == '1' then
  redis.call('HSET', KEYS[1], 'status', 'revoked')
  return {5}
end
if generation == 9007199254740991 then
  return {0}
end
if redis.call('EXISTS', KEYS[2], KEYS[3]) ~= 0 then
  return {3}
end
local grant = redis.call('HGET', KEYS[1], 'grant')
local access_ttl = tonumber(ARGV[6])
local idle_ttl = tonumber(redis.call('HGET', KEYS[1], 'idle_ms'))
if not grant or not access_ttl or access_ttl < 1 or not idle_ttl or idle_ttl < 1 then
  return {3}
end
local pending_access = redis.call('HGET', KEYS[1], 'pending_access')
if pending_access then
  redis.call('DEL', pending_access)
end
if ARGV[7] == '1' then
  redis.call('SET', KEYS[2], grant, 'PX', math.min(access_ttl, ttl))
  redis.call('HSET', KEYS[1], 'pending_refresh', ARGV[5], 'pending_access', KEYS[2])
  return {1, grant, 0}
end
access_ttl = math.min(access_ttl, idle_ttl)
redis.call('SET', KEYS[3], grant, 'PX', access_ttl)
publish(ARGV[1], ARGV[5], generation, idle_ttl)
return {1, grant, access_ttl}
`)

// Publish only if the same stage is still pending. A retry may replace it
// while this connection awaits acknowledgments.
var confirmRotationScript = redis.NewScript(publishRefresh + `
local generation = tonumber(ARGV[3])
if redis.call('HGET', KEYS[1], 'generation') ~= struct.pack('>I8', generation) or
   redis.call('HGET', KEYS[1], 'status') ~= 'active' or
   redis.call('PTTL', KEYS[1]) <= 0 or
   redis.call('HGET', KEYS[1], 'current') ~= ARGV[1] or
   redis.call('HGET', KEYS[1], 'pending_refresh') ~= ARGV[2] or
   redis.call('HGET', KEYS[1], 'pending_access') ~= KEYS[2] or
   redis.call('EXISTS', KEYS[2]) ~= 1 or
   redis.call('EXISTS', KEYS[3]) ~= 0 then
  return 0
end
local idle_ttl = tonumber(redis.call('HGET', KEYS[1], 'idle_ms'))
if not idle_ttl or idle_ttl < 1 then
  return 0
end
local access_ttl = math.min(tonumber(ARGV[4]), idle_ttl)
redis.call('RENAME', KEYS[2], KEYS[3])
redis.call('PEXPIRE', KEYS[3], access_ttl)
publish(ARGV[1], ARGV[2], generation, idle_ttl)
return access_ttl
`)

func familyKey(id string) string {
	return oauthPrefix + "family:" + id
}

func accessKey(fingerprint string) string {
	return oauthPrefix + "access:" + fingerprint
}

func pendingAccessKey(fingerprint string) string {
	return oauthPrefix + "pending-access:" + fingerprint
}

func validFingerprint(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Store refresh fingerprints as raw SHA-256 digests in the family hash.
func familyFingerprint(hash string) string {
	binary, _ := hex.DecodeString(hash) // validated before the script call
	return string(binary)
}

func validFamilyID(value string) bool {
	if len(value) != 43 {
		return false
	}
	for _, char := range value {
		if (char < 'A' || char > 'Z') &&
			(char < 'a' || char > 'z') &&
			(char < '0' || char > '9') &&
			char != '-' && char != '_' {
			return false
		}
	}
	return true
}

func validateFamilyInput(familyID, refreshHash, accessHash, clientID, resource string) error {
	if !validFamilyID(familyID) || !validFingerprint(refreshHash) ||
		!validFingerprint(accessHash) || refreshHash == accessHash ||
		clientID == "" || resource == "" {
		return errors.New("invalid OAuth family key or binding")
	}
	return nil
}

func (s *Store) CreateFamily(ctx context.Context, initial tokenstate.Initial) error {
	if err := validateFamilyInput(initial.FamilyID, initial.RefreshHash, initial.AccessHash,
		initial.ClientID, initial.Resource); err != nil {
		return err
	}
	if len(initial.Grant) == 0 || initial.FamilyTTL.Milliseconds() < 1 ||
		initial.AccessTTL.Milliseconds() < 1 {
		return errors.New("invalid OAuth family grant or TTL")
	}
	if err := s.requireSentinelQuorum(ctx); err != nil {
		return err
	}
	// A dedicated connection is required so WAIT observes this script's
	// replication offset instead of an unrelated pooled connection.
	connection := s.client.Conn()
	defer connection.Close()
	value, err := createFamilyScript.Run(ctx, connection,
		[]string{
			familyKey(initial.FamilyID),
			accessKey(initial.AccessHash),
		},
		familyFingerprint(initial.RefreshHash), initial.ClientID, initial.Resource, string(initial.Grant),
		initial.FamilyTTL.Milliseconds(), initial.AccessTTL.Milliseconds(),
	).Int()
	if err != nil {
		return fmt.Errorf("atomic OAuth family creation: %w", err)
	}
	if value != 1 {
		return errors.New("OAuth family or token fingerprint collision")
	}
	if err := s.awaitReplication(ctx, connection); err != nil {
		return err
	}
	return s.requireSentinelQuorum(ctx)
}

func (s *Store) RotateFamily(ctx context.Context, item tokenstate.Rotation) (tokenstate.Result, error) {
	if !validFamilyID(item.FamilyID) || !validFingerprint(item.PresentedHash) ||
		item.ClientID == "" || item.Resource == "" || item.Generation < 1 || item.Generation > tokenstate.MaxGeneration {
		return tokenstate.Result{}, errors.New("invalid OAuth family key or binding")
	}
	if !item.PolicyDenied && item.Generation < tokenstate.MaxGeneration && (!validFingerprint(item.NextHash) || !validFingerprint(item.AccessHash) ||
		item.PresentedHash == item.NextHash || item.PresentedHash == item.AccessHash ||
		item.NextHash == item.AccessHash || item.AccessTTL.Milliseconds() < 1) {
		return tokenstate.Result{}, errors.New("invalid next OAuth token or TTL")
	}
	if err := s.requireSentinelQuorum(ctx); err != nil {
		return tokenstate.Result{}, err
	}
	connection := s.client.Conn()
	defer connection.Close()
	stage := s.ackReplicas > 0 || s.quorum != nil
	keys := []string{familyKey(item.FamilyID), pendingAccessKey(item.AccessHash), accessKey(item.AccessHash)}
	presented := familyFingerprint(item.PresentedHash)
	next := familyFingerprint(item.NextHash)
	reply, err := rotateFamilyScript.Run(ctx, connection, keys,
		presented, item.ClientID, item.Resource, item.Generation,
		next, item.AccessTTL.Milliseconds(), stage, item.ReplayGrace.Nanoseconds(), item.PolicyDenied,
	).Slice()
	if err != nil {
		return tokenstate.Result{}, fmt.Errorf("atomic OAuth family rotation: %w", err)
	}
	if len(reply) == 0 {
		return tokenstate.Result{}, errors.New("empty OAuth rotation reply")
	}
	code, ok := reply[0].(int64)
	if !ok {
		return tokenstate.Result{}, errors.New("invalid OAuth rotation reply")
	}
	switch code {
	case 0:
		return tokenstate.Result{Outcome: tokenstate.Invalid}, nil
	case 2, 4, 5:
		if code != 4 {
			if err := s.awaitReplication(ctx, connection); err != nil {
				return tokenstate.Result{}, err
			}
			if err := s.requireSentinelQuorum(ctx); err != nil {
				return tokenstate.Result{}, err
			}
		}
		if code == 5 {
			return tokenstate.Result{Outcome: tokenstate.PolicyRevoked}, nil
		}
		if len(reply) != 2 {
			return tokenstate.Result{}, errors.New("missing replay grant")
		}
		grant, ok := reply[1].(string)
		if !ok {
			return tokenstate.Result{}, errors.New("invalid replay grant")
		}
		outcome := tokenstate.Replay
		if code == 4 {
			outcome = tokenstate.ReplayTolerated
		}
		return tokenstate.Result{Outcome: outcome, Grant: []byte(grant)}, nil
	case 1:
		if len(reply) != 3 {
			return tokenstate.Result{}, errors.New("missing rotated grant or TTL")
		}
		grant, ok := reply[1].(string)
		publishedTTL, ttlOK := reply[2].(int64)
		if !ok || len(grant) == 0 || !ttlOK {
			return tokenstate.Result{}, errors.New("invalid rotated grant")
		}
		if err := s.awaitReplication(ctx, connection); err != nil {
			return tokenstate.Result{}, err
		}
		if err := s.requireSentinelQuorum(ctx); err != nil {
			return tokenstate.Result{}, err
		}
		if stage {
			confirmed, err := confirmRotationScript.Run(ctx, connection, keys,
				presented, next, item.Generation, item.AccessTTL.Milliseconds(),
			).Int64()
			if err != nil {
				return tokenstate.Result{}, fmt.Errorf("confirm OAuth rotation: %w", err)
			}
			if confirmed <= 0 {
				return tokenstate.Result{}, errors.New("OAuth rotation was replaced or expired before confirmation")
			}
			publishedTTL = confirmed
			if err := s.awaitReplication(ctx, connection); err != nil {
				return tokenstate.Result{}, err
			}
			if err := s.requireSentinelQuorum(ctx); err != nil {
				return tokenstate.Result{}, err
			}
		}
		return tokenstate.Result{Outcome: tokenstate.Rotated, Grant: []byte(grant), AccessTTL: time.Duration(publishedTTL) * time.Millisecond}, nil
	default:
		return tokenstate.Result{}, errors.New("atomic OAuth rotation rejected token collision or invalid state")
	}
}

// awaitReplication requires at least the configured replica ACK count for
// all preceding writes on THIS connection. WAIT lowers failover-loss risk,
// but cannot provide consensus or strong write durability.
func (s *Store) awaitReplication(ctx context.Context, connection *redis.Conn) error {
	if s.ackReplicas <= 0 {
		return nil
	}
	timeoutMS := s.ackTimeout.Milliseconds()
	if timeoutMS < 1 {
		timeoutMS = 1
	}
	acks, err := connection.Do(ctx, "WAIT", s.ackReplicas, timeoutMS).Int()
	if err != nil {
		return fmt.Errorf("OAuth state replication could not be confirmed: %w", err)
	}
	if acks < s.ackReplicas {
		return fmt.Errorf("OAuth state replication not confirmed: got %d/%d replica acknowledgments", acks, s.ackReplicas)
	}
	return nil
}

func (s *Store) ReadRefreshGrant(ctx context.Context, binding tokenstate.RefreshBinding) (string, []byte, error) {
	if !validFamilyID(binding.FamilyID) || !validFingerprint(binding.PresentedHash) ||
		binding.ClientID == "" || binding.Generation < 1 || binding.Generation > tokenstate.MaxGeneration {
		return "", nil, errors.New("invalid OAuth family key or binding")
	}
	reply, err := readRefreshGrantScript.Run(ctx, s.client,
		[]string{familyKey(binding.FamilyID)},
		familyFingerprint(binding.PresentedHash), binding.ClientID, binding.Resource, binding.Generation,
	).StringSlice()
	if err != nil {
		return "", nil, fmt.Errorf("read OAuth refresh grant: %w", err)
	}
	switch len(reply) {
	case 0:
		return "", nil, nil
	case 2:
		return reply[0], []byte(reply[1]), nil
	default:
		return "", nil, errors.New("invalid OAuth refresh grant reply")
	}
}

func (s *Store) ReadAccess(ctx context.Context, fingerprint string) ([]byte, error) {
	if !validFingerprint(fingerprint) {
		return nil, errors.New("invalid OAuth access fingerprint")
	}
	value, err := s.client.Get(ctx, accessKey(fingerprint)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	return value, err
}

func (s *Store) FamilyActive(ctx context.Context, familyID string) (bool, error) {
	if !validFamilyID(familyID) {
		return false, errors.New("invalid OAuth family ID")
	}
	value, err := s.client.HGet(ctx, familyKey(familyID), "status").Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	return value == "active", err
}

// Keep a compile-time contract so storage implementations can never silently
// fall back to non-atomic multi-command refresh rotation.
var _ tokenstate.Families = (*Store)(nil)
