package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
	"github.com/redis/go-redis/v9"
)

const oauthPrefix = "panda:mcp:"

// All changes to the family state, spent-token indexes and issued access
// tokens happen in one Lua operation on the current Valkey primary.
// Atomic execution does NOT imply that a promoted Sentinel replica retained
// that operation: Valkey replication is asynchronous.
var createFamilyScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[1], KEYS[2], KEYS[3]) ~= 0 then
  return 0
end
redis.call('HSET', KEYS[1], 'status', 'active', 'current', ARGV[1],
  'client', ARGV[2], 'resource', ARGV[3], 'grant', ARGV[4])
redis.call('PEXPIRE', KEYS[1], ARGV[5])
redis.call('SET', KEYS[2], ARGV[6], 'PX', ARGV[5])
redis.call('SET', KEYS[3], ARGV[4], 'PX', ARGV[7])
return 1
`)

// Both the read and the mutation verify membership, including the exclusion
// of staged tokens. Rotation checks again on the primary that will write.
const checkRefreshBinding = `
local function bound_resource()
  if redis.call('GET', KEYS[2]) ~= ARGV[1] or
     redis.call('HGET', KEYS[1], 'status') ~= 'active' or
     redis.call('HGET', KEYS[1], 'client') ~= ARGV[3] or
     redis.call('HGET', KEYS[1], 'pending_refresh') == KEYS[2] then
    return nil
  end
  local resource = redis.call('HGET', KEYS[1], 'resource')
  if resource and (ARGV[4] == '' or resource == ARGV[4]) then
    return resource
  end
end
`

var readRefreshGrantScript = redis.NewScript(checkRefreshBinding + `
local resource = bound_resource()
if not resource or redis.call('PTTL', KEYS[1]) <= 0 then
  return {}
end
local grant = redis.call('HGET', KEYS[1], 'grant')
if not grant then
  return redis.error_reply('missing OAuth family grant')
end
return {resource, grant}
`)

var rotateFamilyScript = redis.NewScript(checkRefreshBinding + `
if not bound_resource() then
  return {0}
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl <= 0 then
  return {0}
end
if redis.call('HGET', KEYS[1], 'current') ~= ARGV[2] then
  -- Only the latest predecessor is eligible; legacy tombstones fail closed.
  local spent_at = tonumber(redis.call('HGET', KEYS[1], 'spent_at'))
  local grace = tonumber(ARGV[8])
  if grace and grace > 0 and spent_at and
     redis.call('HGET', KEYS[1], 'previous') == ARGV[2] and
     redis.call('HGET', KEYS[1], 'spent_successor') == redis.call('HGET', KEYS[1], 'current') then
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
if redis.call('EXISTS', KEYS[3], KEYS[4], KEYS[5]) ~= 0 then
  return {3}
end
local grant = redis.call('HGET', KEYS[1], 'grant')
if not grant then
  return {3}
end
local access_ttl = tonumber(ARGV[6])
if not access_ttl or access_ttl < 1 then
  return {3}
end
if access_ttl > ttl then
  access_ttl = ttl
end
local pending_refresh = redis.call('HGET', KEYS[1], 'pending_refresh')
if pending_refresh then
  redis.call('DEL', pending_refresh, redis.call('HGET', KEYS[1], 'pending_access'))
end
if ARGV[7] == '1' then
  redis.call('HSET', KEYS[1], 'pending_refresh', KEYS[3], 'pending_access', KEYS[4])
else
  local clock = redis.call('TIME')
  redis.call('HSET', KEYS[1], 'current', ARGV[5], 'previous', ARGV[2], 'spent_successor', ARGV[5],
    'spent_at', string.format('%.0f', tonumber(clock[1]) * 1000000 + tonumber(clock[2])))
  redis.call('HDEL', KEYS[1], 'pending_refresh', 'pending_access')
end
redis.call('SET', KEYS[3], ARGV[1], 'PX', ttl)
redis.call('SET', KEYS[4], grant, 'PX', access_ttl)
return {1, grant}
`)

// Publish the staged pair only if it is still this connection's rotation.
// A retry may have replaced the stage while the first request awaited ACKs.
var confirmRotationScript = redis.NewScript(`
if redis.call('HGET', KEYS[1], 'status') ~= 'active' or
   redis.call('HGET', KEYS[1], 'current') ~= ARGV[1] or
   redis.call('HGET', KEYS[1], 'pending_refresh') ~= KEYS[2] or
   redis.call('HGET', KEYS[1], 'pending_access') ~= KEYS[3] or
   redis.call('EXISTS', KEYS[2], KEYS[3]) ~= 2 or
   redis.call('EXISTS', KEYS[4]) ~= 0 then
  return 0
end
redis.call('RENAME', KEYS[3], KEYS[4])
local clock = redis.call('TIME')
redis.call('HSET', KEYS[1], 'current', ARGV[2], 'previous', ARGV[1], 'spent_successor', ARGV[2],
  'spent_at', string.format('%.0f', tonumber(clock[1]) * 1000000 + tonumber(clock[2])))
redis.call('HDEL', KEYS[1], 'pending_refresh', 'pending_access')
return 1
`)

func familyKey(id string) string {
	return oauthPrefix + "family:" + id
}

func refreshKey(fingerprint string) string {
	return oauthPrefix + "refresh-index:" + fingerprint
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
			refreshKey(initial.RefreshHash),
			accessKey(initial.AccessHash),
		},
		initial.RefreshHash, initial.ClientID, initial.Resource, string(initial.Grant),
		initial.FamilyTTL.Milliseconds(), initial.FamilyID, initial.AccessTTL.Milliseconds(),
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
		item.ClientID == "" || item.Resource == "" {
		return tokenstate.Result{}, errors.New("invalid OAuth family key or binding")
	}
	if !item.PolicyDenied && (!validFingerprint(item.NextHash) || !validFingerprint(item.AccessHash) ||
		item.PresentedHash == item.NextHash || item.PresentedHash == item.AccessHash ||
		item.NextHash == item.AccessHash || item.AccessTTL.Milliseconds() < 1) {
		return tokenstate.Result{}, errors.New("invalid next OAuth token or TTL")
	}
	if err := s.requireSentinelQuorum(ctx); err != nil {
		return tokenstate.Result{}, err
	}
	connection := s.client.Conn()
	defer connection.Close()
	stage := 0
	issuedAccess := accessKey(item.AccessHash)
	if s.ackReplicas > 0 || s.quorum != nil {
		stage = 1
		issuedAccess = pendingAccessKey(item.AccessHash)
	}
	keys := []string{familyKey(item.FamilyID), refreshKey(item.PresentedHash)}
	policyDenied := 0
	if item.PolicyDenied {
		policyDenied = 1
	} else {
		keys = append(keys, refreshKey(item.NextHash), issuedAccess, accessKey(item.AccessHash))
	}
	reply, err := rotateFamilyScript.Run(ctx, connection, keys,
		item.FamilyID, item.PresentedHash, item.ClientID, item.Resource,
		item.NextHash, item.AccessTTL.Milliseconds(), stage, item.ReplayGrace.Nanoseconds(), policyDenied,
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
		if len(reply) != 2 {
			return tokenstate.Result{}, errors.New("missing rotated grant")
		}
		grant, ok := reply[1].(string)
		if !ok || len(grant) == 0 {
			return tokenstate.Result{}, errors.New("invalid rotated grant")
		}
		if err := s.awaitReplication(ctx, connection); err != nil {
			return tokenstate.Result{}, err
		}
		if err := s.requireSentinelQuorum(ctx); err != nil {
			return tokenstate.Result{}, err
		}
		if stage == 1 {
			confirmed, err := confirmRotationScript.Run(ctx, connection,
				[]string{familyKey(item.FamilyID), refreshKey(item.NextHash), issuedAccess, accessKey(item.AccessHash)},
				item.PresentedHash, item.NextHash,
			).Int()
			if err != nil {
				return tokenstate.Result{}, fmt.Errorf("confirm OAuth rotation: %w", err)
			}
			if confirmed != 1 {
				return tokenstate.Result{}, errors.New("OAuth rotation was replaced or expired before confirmation")
			}
			if err := s.awaitReplication(ctx, connection); err != nil {
				return tokenstate.Result{}, err
			}
			if err := s.requireSentinelQuorum(ctx); err != nil {
				return tokenstate.Result{}, err
			}
		}
		return tokenstate.Result{Outcome: tokenstate.Rotated, Grant: []byte(grant)}, nil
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
		binding.ClientID == "" {
		return "", nil, errors.New("invalid OAuth family key or binding")
	}
	reply, err := readRefreshGrantScript.Run(ctx, s.client,
		[]string{familyKey(binding.FamilyID), refreshKey(binding.PresentedHash)},
		binding.FamilyID, binding.PresentedHash, binding.ClientID, binding.Resource,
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
