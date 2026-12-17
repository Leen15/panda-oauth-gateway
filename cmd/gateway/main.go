package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Leen15/panda-oauth-gateway/internal/browser"
	"github.com/Leen15/panda-oauth-gateway/internal/config"
	"github.com/Leen15/panda-oauth-gateway/internal/identity"
	"github.com/Leen15/panda-oauth-gateway/internal/mcpoauth"
	"github.com/Leen15/panda-oauth-gateway/internal/routing"
	"github.com/Leen15/panda-oauth-gateway/internal/server"
	"github.com/Leen15/panda-oauth-gateway/internal/storage"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		listenAddr := strings.TrimSpace(os.Getenv("GATEWAY_LISTEN_ADDR"))
		if listenAddr == "" {
			listenAddr = ":8080"
		}
		if err := runHealthcheck(listenAddr); err != nil {
			fmt.Fprintln(os.Stderr, "gateway readiness check failed:", err)
			os.Exit(1)
		}
		return
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)
	cfg, err := config.FromEnv()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}

	var routes []routing.Route
	if cfg.RoutesFile != "" {
		routes, err = routing.LoadFile(cfg.RoutesFile)
		if err != nil {
			logger.Error("invalid routes", "error", err)
			os.Exit(1)
		}
	}
	if err := routing.ValidateIssuerHost(routes, cfg.PublicURL); err != nil {
		logger.Error("invalid routes", "error", err)
		os.Exit(1)
	}
	publicScheme, err := server.PublicSchemeFromURL(cfg.PublicURL)
	if err != nil {
		logger.Error("invalid public URL", "error", err)
		os.Exit(1)
	}
	store, err := storage.NewStore(cfg.Valkey)
	if err != nil {
		logger.Error("storage initialization failed", "error", err)
		os.Exit(1)
	}
	defer store.Close()

	options := server.Options{
		Routes: routes, PublicScheme: publicScheme, TrustedProxyCIDRs: cfg.TrustedProxyCIDRs,
		IdentityES256JWKSPath: cfg.IdentityES256JWKSPath, StripIdentityHeaders: cfg.StripIdentityHeaders,
	}
	if cfg.IdentitySigningKeyFile != "" {
		keyPEM, err := os.ReadFile(cfg.IdentitySigningKeyFile)
		if err != nil {
			logger.Error("identity signing key could not be loaded", "error", err)
			os.Exit(1)
		}
		options.Identity, err = identity.New(cfg.PublicURL, keyPEM)
		if err != nil {
			logger.Error("invalid identity signing key", "error", err)
			os.Exit(1)
		}
	}
	if cfg.IdentityES256SigningKeyFile != "" {
		keyPEM, err := os.ReadFile(cfg.IdentityES256SigningKeyFile)
		if err != nil {
			logger.Error("ES256 key could not be loaded", "error", err)
			os.Exit(1)
		}
		options.IdentityES256, err = identity.New(cfg.PublicURL, keyPEM)
		if err != nil || options.IdentityES256.Algorithm() != "ES256" {
			logger.Error("invalid ES256 identity signing key", "error", err)
			os.Exit(1)
		}
	}
	// Derive stable identity signers when no explicit PEM key was supplied.
	// The same persistent shared secret must be configured on every replica.
	if sharedSecret := cfg.IdentitySharedSecret; sharedSecret != "" {
		if options.Identity == nil {
			options.Identity, err = identity.Derive(cfg.PublicURL, sharedSecret, "EdDSA")
			if err != nil {
				logger.Error("invalid shared secret for EdDSA identity", "error", err)
				os.Exit(1)
			}
		}
		if options.IdentityES256 == nil {
			options.IdentityES256, err = identity.Derive(cfg.PublicURL, sharedSecret, "ES256")
			if err != nil {
				logger.Error("invalid shared secret for ES256 identity", "error", err)
				os.Exit(1)
			}
		}
	}
	if cfg.GoogleEnabled() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		provider, err := browser.NewGoogleProvider(ctx, cfg.GoogleClientID, cfg.GoogleClientSecret, cfg.PublicURL+"/auth/callback")
		if err != nil {
			logger.Error("OIDC discovery failed", "error", err)
			os.Exit(1)
		}
		options.Browser, err = browser.New(browser.Config{
			PublicURL: cfg.PublicURL, Routes: routes, Provider: provider, Store: store, Limiter: store,
			SessionTTL: cfg.BrowserSessionTTL,
		})
		if err != nil {
			logger.Error("browser SSO configuration failed", "error", err)
			os.Exit(1)
		}
		options.MCP, err = mcpoauth.New(mcpoauth.Config{
			Issuer: cfg.PublicURL, Routes: routes, Store: store, Families: store, Provider: provider,
			AllowedClientDomains: cfg.MCPAllowedClientDomains,
			DCRDisabled:          cfg.MCPDCRDisabled,
			DCRMaxRegistrations:  cfg.MCPDCRMaxRegistrations,
			RefreshReplayGrace:   cfg.MCPRefreshReplayGrace,
			RefreshIdleTTL:       cfg.MCPRefreshIdleTTL,
			SharedSecret:         cfg.IdentitySharedSecret,
		})
		if err != nil {
			logger.Error("MCP OAuth configuration failed", "error", err)
			os.Exit(1)
		}
	}
	handler, err := server.NewHandlerWithOptions(store, options)
	if err != nil {
		logger.Error("gateway initialization failed", "error", err)
		os.Exit(1)
	}

	httpServer := &http.Server{
		Addr: cfg.ListenAddr, Handler: handler,
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("shutdown failed", "error", err)
		}
	}()
	logger.Info("gateway initialized", "address", cfg.ListenAddr, "configured_routes", len(routes),
		"browser_oidc_enabled", cfg.GoogleEnabled(), "mcp_oauth_enabled", cfg.GoogleEnabled(), "identity_jwks_enabled", options.Identity != nil)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
}

// healthcheckTarget probes the local listener, never the public OAuth URL.
func healthcheckTarget(listenAddr string) (string, error) {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		return "", fmt.Errorf("invalid gateway listen address %q", listenAddr)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/readyz", nil
}

func runHealthcheck(listenAddr string) error {
	target, err := healthcheckTarget(listenAddr)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 4 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("construct readiness request: %w", err)
	}
	request.Host = server.ProbeHost
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("readiness request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("readiness returned HTTP %d", response.StatusCode)
	}
	return nil
}
