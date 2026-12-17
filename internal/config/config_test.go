package config

import (
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	t.Setenv("GATEWAY_LISTEN_ADDR", "")
	t.Setenv("GATEWAY_PUBLIC_URL", "")
	t.Setenv("VALKEY_MODE", "")
	t.Setenv("VALKEY_TIMEOUT", "")
	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Valkey.Mode != "direct" || cfg.ListenAddr != ":8080" {
		t.Fatalf("unexpected defaults: %#v", cfg)
	}
}

func TestSentinelRequiresHosts(t *testing.T) {
	t.Setenv("VALKEY_MODE", "sentinel")
	t.Setenv("VALKEY_SENTINELS", "")
	if _, err := FromEnv(); err == nil {
		t.Fatal("expected missing sentinel hosts error")
	}
}

func TestIdentitySigningKeyPathIsOptional(t *testing.T) {
	t.Setenv("GATEWAY_IDENTITY_SIGNING_KEY_FILE", "")
	cfg, err := FromEnv()
	if err != nil || cfg.IdentitySigningKeyFile != "" {
		t.Fatalf("expected disabled signing by default, config=%+v err=%v", cfg, err)
	}
	t.Setenv("GATEWAY_IDENTITY_SIGNING_KEY_FILE", "/run/secrets/panda-identity.pem")
	cfg, err = FromEnv()
	if err != nil || cfg.IdentitySigningKeyFile != "/run/secrets/panda-identity.pem" {
		t.Fatalf("identity signing file not loaded from environment: %+v err=%v", cfg, err)
	}
}

func TestRefreshReplicaAcknowledgmentConfig(t *testing.T) {
	t.Setenv("VALKEY_MODE", "direct")
	t.Setenv("VALKEY_REFRESH_MIN_REPLICA_ACKS", "")
	t.Setenv("VALKEY_REFRESH_REPLICA_ACK_TIMEOUT", "")
	cfg, err := FromEnv()
	if err != nil || cfg.Valkey.RefreshReplicaACKs != 0 || cfg.Valkey.ReplicaACKTimeout != 500*time.Millisecond {
		t.Fatalf("direct mode should not require a replica: %+v %v", cfg.Valkey, err)
	}
	t.Setenv("VALKEY_MODE", "sentinel")
	t.Setenv("VALKEY_SENTINELS", "localhost:26379")
	cfg, err = FromEnv()
	if err != nil || cfg.Valkey.RefreshReplicaACKs != 1 {
		t.Fatalf("Sentinel mode must require one replica ACK by default: %+v %v", cfg.Valkey, err)
	}
	for _, invalid := range []string{"-1", "3", "abc"} {
		t.Setenv("VALKEY_REFRESH_MIN_REPLICA_ACKS", invalid)
		if _, err := FromEnv(); err == nil {
			t.Fatalf("invalid replica ACK count accepted: %q", invalid)
		}
	}
	t.Setenv("VALKEY_REFRESH_MIN_REPLICA_ACKS", "1")
	t.Setenv("VALKEY_REFRESH_REPLICA_ACK_TIMEOUT", "10s")
	if _, err := FromEnv(); err == nil {
		t.Fatal("excessive replication acknowledgment timeout accepted")
	}
	t.Setenv("VALKEY_REFRESH_REPLICA_ACK_TIMEOUT", "900ms")
	t.Setenv("VALKEY_TIMEOUT", "1s")
	if _, err := FromEnv(); err == nil {
		t.Fatal("replica acknowledgment timeout exceeds permitted read timeout budget")
	}
}

func TestDCRDefaultsWithClientDomainAllowlist(t *testing.T) {
	t.Setenv("MCP_ALLOWED_CLIENT_ID_DOMAINS", "")
	t.Setenv("MCP_DCR_ENABLED", "")
	cfg, err := FromEnv()
	if err != nil || cfg.MCPDCRDisabled {
		t.Fatalf("DCR should be enabled without an allowlist: %v", err)
	}
	t.Setenv("MCP_ALLOWED_CLIENT_ID_DOMAINS", "client.example.com")
	cfg, err = FromEnv()
	if err != nil || !cfg.MCPDCRDisabled {
		t.Fatalf("DCR should be disabled with an allowlist: %v", err)
	}
	t.Setenv("MCP_DCR_ENABLED", "true")
	cfg, err = FromEnv()
	if err != nil || cfg.MCPDCRDisabled {
		t.Fatalf("explicit DCR enable should override the default: %v", err)
	}
	t.Setenv("MCP_DCR_ENABLED", "invalid")
	if _, err := FromEnv(); err == nil {
		t.Fatal("accepted an invalid DCR setting")
	}
}

func TestRefreshReplayGraceConfig(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    time.Duration
		invalid bool
	}{
		{"", 15 * time.Minute, false},
		{"0", 0, false},
		{"1h", time.Hour, false},
		{"-1s", 0, true},
		{"1h1ns", 0, true},
		{"invalid", 0, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("MCP_REFRESH_REPLAY_GRACE", tc.value)
			cfg, err := FromEnv()
			if (err != nil) != tc.invalid {
				t.Fatalf("error=%v, invalid=%v", err, tc.invalid)
			}
			if !tc.invalid && cfg.MCPRefreshReplayGrace != tc.want {
				t.Fatalf("grace=%v, want %v", cfg.MCPRefreshReplayGrace, tc.want)
			}
		})
	}
}

func TestDCRMaxRegistrationsConfig(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  int
	}{
		{"", DefaultDCRMaxRegistrations},
		{"250", 250},
		{"0", 0},
		{"-1", 0},
		{"2147483648", 0},
		{"invalid", 0},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("MCP_DCR_MAX_REGISTRATIONS", tc.value)
			cfg, err := FromEnv()
			if (err != nil) != (tc.want == 0) || cfg.MCPDCRMaxRegistrations != tc.want {
				t.Fatalf("limit=%d, error=%v, want %d", cfg.MCPDCRMaxRegistrations, err, tc.want)
			}
		})
	}
}

func TestSentinelAuthenticationConfig(t *testing.T) {
	for _, tc := range []struct {
		name, mode, username, password, wantUsername string
		invalid                                      bool
	}{
		{name: "no authentication", mode: "sentinel"},
		{name: "default user", mode: "sentinel", password: "sentinel-test-password"},
		{name: "ACL user", mode: "sentinel", username: "sentinel", password: "sentinel-test-password", wantUsername: "sentinel"},
		{name: "trim username", mode: "sentinel", username: " sentinel ", password: "sentinel-test-password", wantUsername: "sentinel"},
		{name: "blank username", mode: "sentinel", username: "  "},
		{name: "missing password", mode: "sentinel", username: "sentinel", invalid: true},
		{name: "unused in direct mode", mode: "direct", username: "sentinel", wantUsername: "sentinel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("VALKEY_MODE", tc.mode)
			t.Setenv("VALKEY_SENTINELS", "localhost:26379")
			t.Setenv("VALKEY_SENTINEL_USERNAME", tc.username)
			t.Setenv("VALKEY_SENTINEL_PASSWORD", tc.password)
			t.Setenv("VALKEY_PASSWORD", "data-test-password")
			cfg, err := FromEnv()
			if tc.invalid {
				if err == nil || err.Error() != "VALKEY_SENTINEL_PASSWORD required when VALKEY_SENTINEL_USERNAME is set in sentinel mode" {
					t.Fatalf("expected missing Sentinel password error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Valkey.SentinelUsername != tc.wantUsername || cfg.Valkey.SentinelPassword != tc.password {
				t.Fatal("Sentinel authentication configuration not preserved")
			}
			if cfg.Valkey.Password != "data-test-password" {
				t.Fatal("data-node password changed")
			}
		})
	}
}

func TestBrowserSessionTTLConfig(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    time.Duration
		invalid bool
	}{
		{"", 8 * time.Hour, false},
		{"720h", 720 * time.Hour, false},
		{"5m", 5 * time.Minute, false},
		{"2160h", 2160 * time.Hour, false},
		{"invalid", 0, true},
		{"90d", 0, true},
		{"0", 0, true},
		{"-1h", 0, true},
		{"4m59s", 0, true},
		{"2160h1ns", 0, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("GATEWAY_BROWSER_SESSION_TTL", tc.value)
			cfg, err := FromEnv()
			if (err != nil) != tc.invalid {
				t.Fatalf("error=%v, invalid=%v", err, tc.invalid)
			}
			if !tc.invalid && cfg.BrowserSessionTTL != tc.want {
				t.Fatalf("TTL=%v, want %v", cfg.BrowserSessionTTL, tc.want)
			}
		})
	}
}

func TestRefreshIdleConfig(t *testing.T) {
	for _, tc := range []struct {
		name, ttl string
		wantTTL   time.Duration
		invalid   bool
	}{
		{name: "default", wantTTL: 720 * time.Hour},
		{name: "custom", ttl: "48h", wantTTL: 48 * time.Hour},
		{name: "millisecond resolution", ttl: "2500us", wantTTL: 2 * time.Millisecond},
		{name: "zero", ttl: "0", invalid: true},
		{name: "negative", ttl: "-1h", invalid: true},
		{name: "below minimum", ttl: "999us", invalid: true},
		{name: "invalid duration", ttl: "30d", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MCP_REFRESH_IDLE_TTL", tc.ttl)
			cfg, err := FromEnv()
			if (err != nil) != tc.invalid {
				t.Fatalf("unexpected configuration result: %v", err)
			}
			if !tc.invalid && cfg.MCPRefreshIdleTTL != tc.wantTTL {
				t.Fatalf("idle TTL = %v, want %v", cfg.MCPRefreshIdleTTL, tc.wantTTL)
			}
		})
	}
}

func TestMCPRefreshRequiresSharedSecretWhenEnabled(t *testing.T) {
	t.Setenv("GOOGLE_OIDC_CLIENT_ID", "")
	t.Setenv("GOOGLE_OIDC_CLIENT_SECRET", "")
	t.Setenv("GATEWAY_SHARED_SECRET", "")
	if _, err := FromEnv(); err != nil {
		t.Fatalf("MCP OAuth disabled: %v", err)
	}
	t.Setenv("GOOGLE_OIDC_CLIENT_ID", "test-client")
	t.Setenv("GOOGLE_OIDC_CLIENT_SECRET", "test-oidc-secret")
	if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), "GATEWAY_SHARED_SECRET is required when MCP OAuth is enabled") {
		t.Fatalf("expected explicit missing shared secret error, got %v", err)
	}
	t.Setenv("GATEWAY_SHARED_SECRET", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if _, err := FromEnv(); err != nil {
		t.Fatalf("MCP OAuth with shared secret: %v", err)
	}
}
