// Package testutil provides a synchronized in-memory family store for
// in-process OAuth tests. Production always uses Valkey Lua scripts.
package testutil

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
)

type family struct {
	current    string
	generation uint64
	idleTTL    time.Duration
	previous   string
	spentAt    time.Time
	clientID   string
	resource   string
	grant      []byte
	expires    time.Time
	revoked    bool
}

type accessRecord struct {
	grant   []byte
	expires time.Time
}

type Memory struct {
	now      func() time.Time
	mu       sync.Mutex
	families map[string]*family
	access   map[string]accessRecord
}

func New() *Memory {
	return NewWithClock(time.Now)
}

func NewWithClock(now func() time.Time) *Memory {
	return &Memory{
		now:      now,
		families: map[string]*family{},
		access:   map[string]accessRecord{},
	}
}

func (m *Memory) CreateFamily(_ context.Context, item tokenstate.Initial) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if item.FamilyTTL <= 0 || item.AccessTTL <= 0 ||
		m.families[item.FamilyID] != nil ||
		m.access[item.AccessHash].grant != nil {
		return errors.New("invalid or duplicate family")
	}
	now := m.now()
	f := &family{
		current: item.RefreshHash, generation: 1, idleTTL: item.FamilyTTL, clientID: item.ClientID, resource: item.Resource,
		grant: append([]byte(nil), item.Grant...), expires: now.Add(item.FamilyTTL),
	}
	m.families[item.FamilyID] = f
	m.access[item.AccessHash] = accessRecord{append([]byte(nil), item.Grant...), now.Add(min(item.FamilyTTL, item.AccessTTL))}
	return nil
}

func (m *Memory) RotateFamily(_ context.Context, item tokenstate.Rotation) (tokenstate.Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	f := m.families[item.FamilyID]
	if f == nil || !now.Before(f.expires) ||
		!f.contains(item.PresentedHash, item.Generation) ||
		f.clientID != item.ClientID || f.resource != item.Resource || f.revoked {
		return tokenstate.Result{Outcome: tokenstate.Invalid}, nil
	}
	if item.Generation < f.generation {
		if item.ReplayGrace > 0 &&
			f.previous == item.PresentedHash &&
			item.Generation == f.generation-1 &&
			!f.spentAt.IsZero() &&
			!now.Before(f.spentAt) &&
			now.Sub(f.spentAt) <= item.ReplayGrace {
			return tokenstate.Result{Outcome: tokenstate.ReplayTolerated, Grant: append([]byte(nil), f.grant...)}, nil
		}
		f.revoked = true
		return tokenstate.Result{Outcome: tokenstate.Replay, Grant: append([]byte(nil), f.grant...)}, nil
	}
	if item.PolicyDenied {
		f.revoked = true
		return tokenstate.Result{Outcome: tokenstate.PolicyRevoked}, nil
	}
	if f.generation == tokenstate.MaxGeneration {
		return tokenstate.Result{Outcome: tokenstate.Invalid}, nil
	}
	if m.access[item.AccessHash].grant != nil {
		return tokenstate.Result{}, errors.New("duplicate token fingerprint")
	}
	f.previous = item.PresentedHash
	f.spentAt = now
	f.current = item.NextHash
	f.generation++
	f.expires = now.Add(f.idleTTL)
	publishedTTL := min(item.AccessTTL, f.idleTTL)
	m.access[item.AccessHash] = accessRecord{append([]byte(nil), f.grant...), now.Add(publishedTTL)}
	return tokenstate.Result{Outcome: tokenstate.Rotated, Grant: append([]byte(nil), f.grant...), AccessTTL: publishedTTL}, nil
}

func (m *Memory) ReadRefreshGrant(_ context.Context, binding tokenstate.RefreshBinding) (string, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.families[binding.FamilyID]
	if f == nil || f.revoked || !m.now().Before(f.expires) ||
		!f.contains(binding.PresentedHash, binding.Generation) || f.clientID != binding.ClientID ||
		(binding.Resource != "" && f.resource != binding.Resource) {
		return "", nil, nil
	}
	return f.resource, append([]byte{}, f.grant...), nil
}

func (m *Memory) ReadAccess(_ context.Context, hash string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	record := m.access[hash]
	if !m.now().Before(record.expires) {
		return nil, nil
	}
	return append([]byte(nil), record.grant...), nil
}

func (m *Memory) FamilyActive(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.families[id]
	return f != nil && !f.revoked && m.now().Before(f.expires), nil
}

func (f *family) contains(hash string, generation uint64) bool {
	return generation > 0 && (generation < f.generation || (generation == f.generation && hash == f.current))
}
