package tokenstate

import (
	"context"
	"time"
)

// Initial binds an entire refresh-token family to a single OAuth grant.
// Fingerprints are SHA-256 hashes of random opaque tokens, not raw secrets.
type Initial struct {
	FamilyID    string
	RefreshHash string
	AccessHash  string
	ClientID    string
	Resource    string
	Grant       []byte
	FamilyTTL   time.Duration
	AccessTTL   time.Duration
}

type RefreshBinding struct {
	FamilyID      string
	PresentedHash string
	ClientID      string
	Resource      string // Optional for ReadRefreshGrant.
}

type Rotation struct {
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
	Outcome Outcome
	// Grant is returned on rotation and authenticated replay for auditing.
	Grant []byte
}

// Families performs all multi-key transitions atomically on the current
// primary. Implementations must retain spent-token fingerprints until the
// family expires, revoke on authenticated reuse outside the latest-predecessor
// grace window, and never issue tokens when an atomic operation fails. Sentinel failover durability is a separate
// concern: an acknowledged primary write can be lost after promotion.
type Families interface {
	CreateFamily(ctx context.Context, initial Initial) error
	RotateFamily(ctx context.Context, rotation Rotation) (Result, error)
	// ReadRefreshGrant returns the binding and immutable grant for a verified
	// current or spent refresh token. An unrecognized request returns nil grant.
	ReadRefreshGrant(ctx context.Context, binding RefreshBinding) (resource string, grant []byte, err error)
	ReadAccess(ctx context.Context, fingerprint string) ([]byte, error)
	FamilyActive(ctx context.Context, familyID string) (bool, error)
}
