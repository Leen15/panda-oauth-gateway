package testutil

import (
	"context"
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/tokenstate"
)

func TestReplayGrace(t *testing.T) {
	for _, name := range []string{"tolerated", "outside", "older", "disabled", "wrong-client", "wrong-resource", "legacy", "stale-successor", "expired", "revoked"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			m := New()
			if err := m.CreateFamily(ctx, tokenstate.Initial{
				FamilyID: "family", RefreshHash: "first", AccessHash: "initial-access",
				ClientID: "client", Resource: "resource", Grant: []byte("grant"),
				FamilyTTL: time.Hour, AccessTTL: time.Minute,
			}); err != nil {
				t.Fatal(err)
			}
			r := tokenstate.Rotation{FamilyID: "family", PresentedHash: "first", NextHash: "second", AccessHash: "second-access", ClientID: "client", Resource: "resource", AccessTTL: time.Minute, ReplayGrace: 15 * time.Minute}
			if result, err := m.RotateFamily(ctx, r); err != nil || result.Outcome != tokenstate.Rotated {
				t.Fatalf("rotation: %+v %v", result, err)
			}
			f := m.families["family"]
			want := tokenstate.Replay
			active := false
			switch name {
			case "tolerated":
				want, active = tokenstate.ReplayTolerated, true
			case "outside":
				f.spentAt = time.Now().Add(-16 * time.Minute)
			case "older":
				next := r
				next.PresentedHash, next.NextHash, next.AccessHash = "second", "third", "third-access"
				if result, err := m.RotateFamily(ctx, next); err != nil || result.Outcome != tokenstate.Rotated {
					t.Fatalf("second rotation: %+v %v", result, err)
				}
			case "disabled":
				r.ReplayGrace = 0
			case "wrong-client":
				r.ClientID = "other"
				want, active = tokenstate.Invalid, true
			case "wrong-resource":
				r.Resource = "other"
				want, active = tokenstate.Invalid, true
			case "legacy":
				f.spentAt = time.Time{}
				f.previous = ""
			case "stale-successor":
				f.spentSuccessor = "old-current"
			case "expired":
				f.expires = time.Now().Add(-time.Second)
				want = tokenstate.Invalid
			case "revoked":
				f.revoked = true
				want = tokenstate.Invalid
			}
			expires, spentAt := f.expires, f.spentAt
			r.NextHash, r.AccessHash = "replay-refresh", "replay-access"
			for range 2 {
				result, err := m.RotateFamily(ctx, r)
				if err != nil || result.Outcome != want {
					t.Fatalf("replay: %+v %v, want %s", result, err, want)
				}
				if want == tokenstate.Replay {
					want = tokenstate.Invalid
				}
			}
			if got, err := m.FamilyActive(ctx, "family"); err != nil || got != active {
				t.Fatalf("active=%v %v", got, err)
			}
			if !f.expires.Equal(expires) || !f.spentAt.Equal(spentAt) || m.lookup[r.NextHash] != "" || m.access[r.AccessHash] != nil {
				t.Fatal("replay extended state or issued credentials")
			}
			if name == "tolerated" {
				r.PresentedHash = "second"
				if result, err := m.RotateFamily(ctx, r); err != nil || result.Outcome != tokenstate.Rotated {
					t.Fatalf("current token unusable: %+v %v", result, err)
				}
			}
		})
	}
}
