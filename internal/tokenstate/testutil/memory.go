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
	current        string
	previous       string
	spentSuccessor string
	spentAt        time.Time
	clientID       string
	resource       string
	grant          []byte
	expires        time.Time
	revoked        bool
}

type Memory struct {
	mu       sync.Mutex
	families map[string]*family
	lookup   map[string]string
	access   map[string][]byte
}

func New() *Memory {
	return &Memory{
		families: map[string]*family{},
		lookup:   map[string]string{},
		access:   map[string][]byte{},
	}
}

func (m *Memory) CreateFamily(_ context.Context, item tokenstate.Initial) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if item.FamilyTTL <= 0 || item.AccessTTL <= 0 ||
		m.families[item.FamilyID] != nil || m.lookup[item.RefreshHash] != "" ||
		m.access[item.AccessHash] != nil {
		return errors.New("invalid or duplicate family")
	}
	m.families[item.FamilyID] = &family{
		current: item.RefreshHash, clientID: item.ClientID, resource: item.Resource,
		grant: append([]byte(nil), item.Grant...), expires: time.Now().Add(item.FamilyTTL),
	}
	m.lookup[item.RefreshHash] = item.FamilyID
	m.access[item.AccessHash] = append([]byte(nil), item.Grant...)
	return nil
}

func (m *Memory) RotateFamily(_ context.Context, item tokenstate.Rotation) (tokenstate.Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	f := m.families[item.FamilyID]
	if f == nil || !now.Before(f.expires) ||
		m.lookup[item.PresentedHash] != item.FamilyID ||
		f.clientID != item.ClientID || f.resource != item.Resource || f.revoked {
		return tokenstate.Result{Outcome: tokenstate.Invalid}, nil
	}
	if f.current != item.PresentedHash {
		if item.ReplayGrace > 0 &&
			f.previous == item.PresentedHash &&
			f.spentSuccessor == f.current &&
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
	if m.lookup[item.NextHash] != "" || m.access[item.AccessHash] != nil {
		return tokenstate.Result{}, errors.New("duplicate token fingerprint")
	}
	f.previous = item.PresentedHash
	f.spentSuccessor = item.NextHash
	f.spentAt = now
	f.current = item.NextHash
	m.lookup[item.NextHash] = item.FamilyID
	m.access[item.AccessHash] = append([]byte(nil), f.grant...)
	return tokenstate.Result{Outcome: tokenstate.Rotated, Grant: append([]byte(nil), f.grant...)}, nil
}

func (m *Memory) ReadRefreshGrant(_ context.Context, binding tokenstate.RefreshBinding) (string, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.families[binding.FamilyID]
	if f == nil || f.revoked || !time.Now().Before(f.expires) ||
		m.lookup[binding.PresentedHash] != binding.FamilyID || f.clientID != binding.ClientID ||
		(binding.Resource != "" && f.resource != binding.Resource) {
		return "", nil, nil
	}
	return f.resource, append([]byte{}, f.grant...), nil
}

func (m *Memory) ReadAccess(_ context.Context, hash string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.access[hash]...), nil
}

func (m *Memory) FamilyActive(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.families[id]
	return f != nil && !f.revoked && time.Now().Before(f.expires), nil
}
