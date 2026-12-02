package storage

import (
	"testing"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/config"
)

func TestSentinelAuthenticationOptions(t *testing.T) {
	for _, username := range []string{"", "sentinel"} {
		t.Run("username="+username, func(t *testing.T) {
			cfg := config.ValkeyConfig{
				Mode: "sentinel", MasterName: "mymaster",
				Sentinels:        []string{"localhost:26379", "localhost:26380", "localhost:26381"},
				SentinelUsername: username, SentinelPassword: "sentinel-test-password",
				Password: "data-test-password", Timeout: time.Second,
			}
			opts := sentinelFailoverOptions(cfg)
			if opts.SentinelUsername != username || opts.SentinelPassword != cfg.SentinelPassword {
				t.Fatal("failover options did not preserve Sentinel credentials")
			}
			if opts.Username != "" || opts.Password != cfg.Password {
				t.Fatal("failover options changed data-node authentication")
			}
			store, err := NewStore(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := store.Close(); err != nil {
					t.Error(err)
				}
			})
			if store.client.Options().Username != "" || store.client.Options().Password != cfg.Password {
				t.Fatal("data client authentication changed")
			}
			if store.quorum == nil || len(store.quorum.clients) != len(cfg.Sentinels) {
				t.Fatal("missing Sentinel quorum clients")
			}
			for i, client := range store.quorum.clients {
				opts := client.Options()
				if opts.Addr != cfg.Sentinels[i] || opts.Username != username || opts.Password != cfg.SentinelPassword {
					t.Fatalf("quorum client %d did not receive Sentinel address and credentials", i)
				}
			}
		})
	}
}
