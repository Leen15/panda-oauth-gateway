package tokenstate

import (
	"context"
	"time"
)

// MaxGeneration is the largest integer represented exactly by Valkey Lua.
const MaxGeneration = 1<<53 - 1

// Initial binds an entire refresh-token family to a single OAuth grant.
// Fingerprints are SHA-256 hashes of opaque tokens.
type Initial struct {
	FamilyID    string
	RefreshHash string
	AccessHash  string
	ClientID    string
	Resource    string
	Grant       []byte
	FamilyTTL   time.Duration // Idle window, stored with the family at generation 1.
	AccessTTL   time.Duration
}

type RefreshBinding struct {
	Generation    uint64 // The authenticated generation, starting at 1.
	FamilyID      string
	PresentedHash string
	ClientID      string
	Resource      string // Optional for ReadRefreshGrant.
}

type Rotation struct {
	Generation    uint64 // The authenticated generation, starting at 1.
	FamilyID      string
	PresentedHash string
	NextHash      string
	AccessHash    string
	ClientID      string
	Resource      string
	AccessTTL     time.Duration
	ReplayGrace   time.Duration
	PolicyDenied  bool
}

type Outcome string

const (
	Rotated         Outcome = "rotated"
	PolicyRevoked   Outcome = "policy_revoked"
	Replay          Outcome = "replay"
	Invalid         Outcome = "invalid"
	ReplayTolerated Outcome = "replay_tolerated"
)

type Result struct {
	Outcome   Outcome
	AccessTTL time.Duration // Lifetime assigned at publication.
	// Grant is returned on rotation and authenticated replay for auditing.
	Grant []byte
}

// Families performs all multi-key transitions atomically on the current
// primary. Implementations revoke on authenticated reuse outside the
// latest-predecessor grace window and report success only after publication.
// Sentinel promotion can lose an acknowledged primary write.
type Families interface {
	CreateFamily(ctx context.Context, initial Initial) error
	RotateFamily(ctx context.Context, rotation Rotation) (Result, error)
	// ReadRefreshGrant returns the binding and immutable grant for a verified
	// current or spent refresh token. An unrecognized request returns nil grant.
	ReadRefreshGrant(ctx context.Context, binding RefreshBinding) (resource string, grant []byte, err error)
	ReadAccess(ctx context.Context, fingerprint string) ([]byte, error)
	FamilyActive(ctx context.Context, familyID string) (bool, error)
}
