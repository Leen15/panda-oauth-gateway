package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultDCRMaxRegistrations = 10_000
	DefaultMCPRefreshIdleTTL   = 720 * time.Hour
)

type ValkeyConfig struct {
	Mode               string
	Addr               string
	Password           string
	SentinelUsername   string
	SentinelPassword   string
	MasterName         string
	Sentinels          []string
	Timeout            time.Duration
	RefreshReplicaACKs int
	ReplicaACKTimeout  time.Duration
}

type Config struct {
	ListenAddr                  string
	PublicURL                   string
	RoutesFile                  string
	TrustedProxyCIDRs           []netip.Prefix
	IdentitySharedSecret        string
	GoogleClientID              string
	GoogleClientSecret          string
	IdentitySigningKeyFile      string
	IdentityES256SigningKeyFile string
	IdentityES256JWKSPath       string
	StripIdentityHeaders        []string
	MCPAllowedClientDomains     []string
	MCPDCRDisabled              bool
	MCPDCRMaxRegistrations      int
	MCPRefreshReplayGrace       time.Duration
	MCPRefreshIdleTTL           time.Duration
	BrowserSessionTTL           time.Duration
	Valkey                      ValkeyConfig
}

func (c Config) GoogleEnabled() bool {
	return c.GoogleClientID != "" && c.GoogleClientSecret != ""
}

func FromEnv() (Config, error) {
	cfg := Config{
		ListenAddr:                  env("GATEWAY_LISTEN_ADDR", ":8080"),
		PublicURL:                   env("GATEWAY_PUBLIC_URL", "http://localhost:8080"),
		RoutesFile:                  strings.TrimSpace(os.Getenv("GATEWAY_ROUTES_FILE")),
		GoogleClientID:              strings.TrimSpace(os.Getenv("GOOGLE_OIDC_CLIENT_ID")),
		GoogleClientSecret:          os.Getenv("GOOGLE_OIDC_CLIENT_SECRET"),
		IdentitySigningKeyFile:      strings.TrimSpace(os.Getenv("GATEWAY_IDENTITY_SIGNING_KEY_FILE")),
		IdentityES256SigningKeyFile: strings.TrimSpace(os.Getenv("GATEWAY_IDENTITY_ES256_SIGNING_KEY_FILE")),
		IdentityES256JWKSPath:       strings.TrimSpace(os.Getenv("GATEWAY_IDENTITY_ES256_JWKS_PATH")),
		StripIdentityHeaders:        splitCSV(os.Getenv("GATEWAY_STRIP_IDENTITY_HEADERS")),
		MCPAllowedClientDomains:     splitCSV(os.Getenv("MCP_ALLOWED_CLIENT_ID_DOMAINS")),
		IdentitySharedSecret:        os.Getenv("GATEWAY_SHARED_SECRET"),
		Valkey: ValkeyConfig{
			Mode:             env("VALKEY_MODE", "direct"),
			Addr:             env("VALKEY_ADDR", "valkey:6379"),
			Password:         os.Getenv("VALKEY_PASSWORD"),
			SentinelUsername: strings.TrimSpace(os.Getenv("VALKEY_SENTINEL_USERNAME")),
			SentinelPassword: os.Getenv("VALKEY_SENTINEL_PASSWORD"),
			MasterName:       env("VALKEY_MASTER_NAME", "mymaster"),
			Sentinels:        splitCSV(os.Getenv("VALKEY_SENTINELS")),
		},
	}
	for _, raw := range splitCSV(os.Getenv("GATEWAY_TRUSTED_PROXY_CIDRS")) {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return Config{}, fmt.Errorf("GATEWAY_TRUSTED_PROXY_CIDRS contains an invalid or unrestricted CIDR: %q", raw)
		}
		cfg.TrustedProxyCIDRs = append(cfg.TrustedProxyCIDRs, prefix.Masked())
	}
	switch strings.TrimSpace(os.Getenv("MCP_DCR_ENABLED")) {
	case "":
		cfg.MCPDCRDisabled = len(cfg.MCPAllowedClientDomains) > 0
	case "true":
	case "false":
		cfg.MCPDCRDisabled = true
	default:
		return Config{}, errors.New("MCP_DCR_ENABLED must be true or false")
	}
	maxRegistrations, err := strconv.ParseInt(env("MCP_DCR_MAX_REGISTRATIONS", strconv.Itoa(DefaultDCRMaxRegistrations)), 10, 32)
	if err != nil || maxRegistrations <= 0 {
		return Config{}, errors.New("MCP_DCR_MAX_REGISTRATIONS must be a positive 32-bit integer")
	}
	cfg.MCPDCRMaxRegistrations = int(maxRegistrations)
	grace, err := time.ParseDuration(env("MCP_REFRESH_REPLAY_GRACE", "15m"))
	if err != nil || grace < 0 || grace > time.Hour {
		return Config{}, errors.New("MCP_REFRESH_REPLAY_GRACE must be between 0 and 1h")
	}
	cfg.MCPRefreshReplayGrace = grace
	cfg.MCPRefreshIdleTTL, err = time.ParseDuration(env("MCP_REFRESH_IDLE_TTL", DefaultMCPRefreshIdleTTL.String()))
	if err != nil || cfg.MCPRefreshIdleTTL < time.Millisecond {
		return Config{}, errors.New("MCP_REFRESH_IDLE_TTL must be a Go duration of at least 1ms")
	}
	// Align the configured window and the advertised lifetime with Valkey's resolution.
	cfg.MCPRefreshIdleTTL = cfg.MCPRefreshIdleTTL.Truncate(time.Millisecond)
	cfg.BrowserSessionTTL, err = time.ParseDuration(env("GATEWAY_BROWSER_SESSION_TTL", "8h"))
	if err != nil || cfg.BrowserSessionTTL < 5*time.Minute || cfg.BrowserSessionTTL > 90*24*time.Hour {
		return Config{}, errors.New("GATEWAY_BROWSER_SESSION_TTL must be a Go duration between 5m and 2160h")
	}
	parsed, err := url.Parse(cfg.PublicURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" {
		return Config{}, errors.New("GATEWAY_PUBLIC_URL must be an absolute HTTP(S) origin with no path")
	}
	if (cfg.GoogleClientID == "") != (cfg.GoogleClientSecret == "") {
		return Config{}, errors.New("GOOGLE_OIDC_CLIENT_ID and GOOGLE_OIDC_CLIENT_SECRET must be configured together")
	}
	if cfg.GoogleEnabled() && cfg.IdentitySharedSecret == "" {
		return Config{}, errors.New("GATEWAY_SHARED_SECRET is required when MCP OAuth is enabled")
	}
	cfg.Valkey.Timeout, err = time.ParseDuration(env("VALKEY_TIMEOUT", "2s"))
	if err != nil || cfg.Valkey.Timeout <= 0 {
		return Config{}, fmt.Errorf("VALKEY_TIMEOUT must be a positive duration")
	}
	if cfg.Valkey.Mode != "direct" && cfg.Valkey.Mode != "sentinel" {
		return Config{}, fmt.Errorf("VALKEY_MODE must be direct or sentinel")
	}
	defaultACKs := "0"
	if cfg.Valkey.Mode == "sentinel" {
		defaultACKs = "1"
	}
	cfg.Valkey.RefreshReplicaACKs, err = strconv.Atoi(env("VALKEY_REFRESH_MIN_REPLICA_ACKS", defaultACKs))
	if err != nil || cfg.Valkey.RefreshReplicaACKs < 0 || cfg.Valkey.RefreshReplicaACKs > 2 {
		return Config{}, errors.New("VALKEY_REFRESH_MIN_REPLICA_ACKS must be 0, 1 or 2")
	}
	cfg.Valkey.ReplicaACKTimeout, err = time.ParseDuration(env("VALKEY_REFRESH_REPLICA_ACK_TIMEOUT", "500ms"))
	if err != nil || cfg.Valkey.ReplicaACKTimeout <= 0 || cfg.Valkey.ReplicaACKTimeout > 5*time.Second {
		return Config{}, errors.New("VALKEY_REFRESH_REPLICA_ACK_TIMEOUT must be between 1ns and 5s")
	}
	if cfg.Valkey.RefreshReplicaACKs > 0 &&
		cfg.Valkey.ReplicaACKTimeout+250*time.Millisecond >= cfg.Valkey.Timeout {
		return Config{}, errors.New("VALKEY_TIMEOUT must exceed VALKEY_REFRESH_REPLICA_ACK_TIMEOUT by at least 250ms when acknowledgments are enabled")
	}
	if cfg.Valkey.Mode == "sentinel" && len(cfg.Valkey.Sentinels) == 0 {
		return Config{}, errors.New("VALKEY_SENTINELS required in sentinel mode")
	}
	if cfg.Valkey.Mode == "sentinel" && cfg.Valkey.SentinelUsername != "" && cfg.Valkey.SentinelPassword == "" {
		return Config{}, errors.New("VALKEY_SENTINEL_PASSWORD required when VALKEY_SENTINEL_USERNAME is set in sentinel mode")
	}
	return cfg, nil
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func splitCSV(value string) []string {
	var items []string
	for _, item := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			items = append(items, trimmed)
		}
	}
	return items
}
