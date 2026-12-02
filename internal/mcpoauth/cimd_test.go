package mcpoauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testCIMDID = "https://client.example.com/oauth/metadata.json"
const testCIMDRedirect = "http://127.0.0.1:4567/callback"
const testCIMDJSON = `{"client_id":"https://client.example.com/oauth/metadata.json","client_name":"Remote MCP Client","redirect_uris":["http://127.0.0.1:4567/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]}`

func cimdTLSServer(t *testing.T, handler http.HandlerFunc) *cimdFetcher {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"client.example.com"},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	fetcher := newCIMDFetcher()
	fetcher.roots = roots
	fetcher.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	fetcher.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	return fetcher
}

func TestCIMDURLValidationAndSSRF(t *testing.T) {
	for _, value := range []string{testCIMDID, "https://client.example.com:443/oauth/metadata.json"} {
		if _, err := parseCIMDURL(value); err != nil {
			t.Fatalf("valid CIMD URL rejected: %q: %v", value, err)
		}
	}
	for _, value := range []string{
		"", "https://client.example.com", "https://client.example.com/",
		"http://client.example.com/doc.json", "https://client.example.com:8443/doc.json",
		"https://127.0.0.1/doc.json", "https://[::1]/doc.json",
		"https://localhost/doc.json", "https://metadata.google.internal/doc.json",
		"https://client.example.com@127.0.0.1/doc.json",
		"https://user:pass@client.example.com/doc.json",
		"https://client.example.com/doc.json#fragment",
		"https://client.example.com/doc.json?secret=1",
		"https://client.example.com/%2e%2e/private",
		"https://client.example.com/a/../b.json",
		"https://client.example.com//admin",
		"https://client.example.com/doc%2fhidden",
		"https://CLIENT.EXAMPLE.COM/doc.json",
		"https://client.example.test/doc.json",
		"https://client_example.com/doc.json",
	} {
		if _, err := parseCIMDURL(value); err == nil {
			t.Errorf("unsafe CIMD URL accepted: %q", value)
		}
	}
	for _, ip := range []string{
		"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
		"172.16.0.1", "192.168.1.1", "192.0.2.1", "198.18.0.1",
		"198.51.100.1", "203.0.113.1", "224.0.0.1", "::1",
		"fd00::1", "fe80::1", "2001:db8::1", "::ffff:127.0.0.1",
		"64:ff9b::7f00:1",
	} {
		if publicCIMDAddress(net.ParseIP(ip)) {
			t.Errorf("nonpublic IP permitted: %s", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !publicCIMDAddress(net.ParseIP(ip)) {
			t.Errorf("public IP rejected: %s", ip)
		}
	}
}

func TestCIMDDocumentValidation(t *testing.T) {
	if item, err := validateCIMDDocument(testCIMDID, []byte(testCIMDJSON)); err != nil ||
		item.ID != testCIMDID || item.Name != "Remote MCP Client" || len(item.RedirectURIs) != 1 {
		t.Fatalf("valid CIMD rejected: %+v err=%v", item, err)
	}
	for _, value := range []string{
		"{}", "null", "[]",
		strings.Replace(testCIMDJSON, testCIMDID, "https://evil.example.com/doc.json", 1),
		strings.Replace(testCIMDJSON, "Remote MCP Client", "", 1),
		strings.Replace(testCIMDJSON, "none", "private_key_jwt", 1),
		strings.Replace(testCIMDJSON, testCIMDRedirect, "http://10.0.0.1/callback", 1),
		strings.Replace(testCIMDJSON, `"response_types":["code"]`, `"response_types":["token"]`, 1),
		strings.Replace(testCIMDJSON, `"grant_types":["authorization_code","refresh_token"]`, `"grant_types":["client_credentials"]`, 1),
		strings.Replace(testCIMDJSON, `"client_name":"Remote MCP Client"`, `"client_name":"A","client_name":"B"`, 1),
		testCIMDJSON + " {}",
	} {
		if _, err := validateCIMDDocument(testCIMDID, []byte(value)); err == nil {
			t.Errorf("invalid CIMD document accepted: %s", value)
		}
	}
}

func TestCIMDSecureFetchAndCaching(t *testing.T) {
	var calls atomic.Int32
	fetcher := cimdTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/oauth/metadata.json" || r.Header.Get("Accept") != "application/json" {
			t.Errorf("unexpected metadata request: %s", r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = w.Write([]byte(testCIMDJSON))
	})
	for i := 0; i < 2; i++ {
		if _, err := fetcher.fetch(context.Background(), testCIMDID); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("HTTP max-age cache ineffective: %d calls", calls.Load())
	}
	if cimdCacheAge("private, max-age=60") != 0 || cimdCacheAge("no-store, max-age=60") != 0 ||
		cimdCacheAge("max-age=0") != 0 || cimdCacheAge("max-age=900") != cimdMaxAge {
		t.Fatal("unsafe or incorrect cache age")
	}
}

func TestCIMDRejectsUnsafeFetchResponses(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://private.example.com/metadata", http.StatusFound)
		},
		"html": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(testCIMDJSON))
		},
		"oversized": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(strings.Repeat("X", cimdMaxBytes+1)))
		},
		"compressed": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte(testCIMDJSON))
		},
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			fetcher := cimdTLSServer(t, handler)
			if _, err := fetcher.fetch(context.Background(), testCIMDID); err == nil {
				t.Fatal("unsafe CIMD response accepted")
			}
		})
	}
}

func TestCIMDFetchRejectsPrivateAndMixedDNS(t *testing.T) {
	for _, records := range [][]net.IPAddr{
		{{IP: net.ParseIP("10.0.0.1")}},
		{{IP: net.ParseIP("8.8.8.8")}, {IP: net.ParseIP("127.0.0.1")}},
		{{IP: net.ParseIP("::ffff:169.254.169.254")}},
	} {
		fetcher := newCIMDFetcher()
		fetcher.lookup = func(context.Context, string) ([]net.IPAddr, error) { return records, nil }
		fetcher.dial = func(context.Context, string, string) (net.Conn, error) {
			t.Error("unsafe DNS record triggered outbound dialing")
			return nil, context.Canceled
		}
		if _, err := fetcher.fetch(context.Background(), testCIMDID); err == nil {
			t.Fatalf("unsafe DNS accepted: %+v", records)
		}
	}
}

func TestCIMDNegotiateTokenEndpointAuthMethod(t *testing.T) {
	cases := []struct {
		name      string
		preferred string
		supported string
		wantOK    bool
	}{
		{"preferred none", `"none"`, `["private_key_jwt","none"]`, true},
		{"negotiated none", `"private_key_jwt"`, `["private_key_jwt","none"]`, true},
		{"no common method", `"private_key_jwt"`, `["private_key_jwt","tls_client_auth"]`, false},
		{"missing supported methods", `"private_key_jwt"`, "", false},
		{"absent preference", "", "", true},
		{"empty preference", `""`, "", true},
		{"empty supported methods", `"private_key_jwt"`, `[]`, false},
		{"string instead of array", `"private_key_jwt"`, `"none"`, false},
		{"object instead of array", `"none"`, `{}`, false},
		{"null instead of array", `"none"`, `null`, false},
		{"numeric item", `"private_key_jwt"`, `["none",1]`, false},
		{"null item", `"none"`, `["none",null]`, false},
		{"boolean item", `"none"`, `[true,"none"]`, false},
		{"object item", `"none"`, `[{},"none"]`, false},
		{"nested array", `"none"`, `[["none"]]`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var metadata map[string]json.RawMessage
			if err := json.Unmarshal([]byte(testCIMDJSON), &metadata); err != nil {
				t.Fatal(err)
			}
			delete(metadata, "token_endpoint_auth_method")
			if tc.preferred != "" {
				metadata["token_endpoint_auth_method"] = json.RawMessage(tc.preferred)
			}
			if tc.supported != "" {
				metadata["token_endpoint_auth_methods_supported"] = json.RawMessage(tc.supported)
			}
			body, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal(err)
			}
			_, err = validateCIMDDocument(testCIMDID, body)
			if (err == nil) != tc.wantOK {
				t.Fatalf("accepted=%v, want %v: %v", err == nil, tc.wantOK, err)
			}
		})
	}
}

func TestCIMDChatGPTShapedDocument(t *testing.T) {
	const id = "https://chatgpt.com/oauth/example/client.json"
	const body = `{
		"client_id":"https://chatgpt.com/oauth/example/client.json",
		"client_name":"ChatGPT",
		"client_uri":"https://chatgpt.com",
		"logo_uri":"https://chatgpt.com/logo.png",
		"jwks_uri":"https://chatgpt.com/oauth/example/jwks.json",
		"token_endpoint_auth_signing_alg":"RS256",
		"token_endpoint_auth_method":"private_key_jwt",
		"token_endpoint_auth_methods_supported":["none","private_key_jwt"],
		"grant_types":["authorization_code","refresh_token"],
		"response_types":["code"],
		"redirect_uris":["https://chatgpt.com/oauth/callback"]
	}`
	item, err := validateCIMDDocument(id, []byte(body))
	if err != nil || item.ID != id || item.Name != "ChatGPT" || len(item.RedirectURIs) != 1 {
		t.Fatalf("ChatGPT-shaped public client rejected: %+v, %v", item, err)
	}
}

func TestCIMDResolutionRejectionLogs(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	defer slog.SetDefault(previous)

	server := testServer(t)
	fetcher := newCIMDFetcher()
	fetcher.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return nil, context.DeadlineExceeded
	}
	invalidMetadata := cimdTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(strings.Replace(testCIMDJSON, `"none"`, `"private_key_jwt"`, 1)))
	})
	unsafeErrorFetcher := newCIMDFetcher()
	unsafeErrorFetcher.lookup = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	unsafeErrorFetcher.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("untrusted response secret-response-body?code=secret-code")
	}
	cases := []struct {
		name    string
		fetcher *cimdFetcher
		id      string
		domains []string
		reason  string
	}{
		{"fetch", fetcher, testCIMDID, nil, "CIMD DNS lookup failed"},
		{"transport", unsafeErrorFetcher, testCIMDID, nil, "CIMD retrieval failed"},
		{"validation", invalidMetadata, testCIMDID, nil, "CIMD client does not support public token endpoint authentication (none)"},
		{"domain", fetcher, testCIMDID, []string{"other.example.com"}, "CIMD client domain is not allowed"},
		{"unavailable", nil, testCIMDID, nil, "CIMD resolution is unavailable"},
		{"query", fetcher, testCIMDID + "?code=secret-code", nil, "invalid CIMD URL"},
		{"credentials", fetcher, "https://user:secret-password@client.example.com/oauth/metadata.json", nil, "invalid CIMD URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			output.Reset()
			server.cimd = tc.fetcher
			server.allowedClientDomains = tc.domains
			request := httptest.NewRequest(http.MethodGet, "https://authenticate.example.test/oauth/authorize?state=secret-state", nil)
			response := httptest.NewRecorder()
			response.Header().Set("X-Request-ID", "test-request-id")
			if _, ok := server.resolveClient(response, request, tc.id); ok {
				t.Fatal("invalid CIMD client accepted")
			}
			var entry map[string]any
			if err := json.Unmarshal(output.Bytes(), &entry); err != nil {
				t.Fatal(err)
			}
			wantID := tc.id
			if _, err := parseCIMDURL(tc.id); err != nil {
				wantID = ""
			}
			if entry["msg"] != "oauth_cimd_client_rejected" || entry["request_id"] != "test-request-id" ||
				entry["client_id"] != wantID || entry["reason"] != tc.reason || entry["level"] != "WARN" {
				t.Fatalf("unexpected rejection log: %s", output.String())
			}
			for _, sensitive := range []string{"secret-code", "secret-password", "secret-state", "secret-response-body", "redirect_uris"} {
				if strings.Contains(output.String(), sensitive) {
					t.Fatalf("sensitive data in rejection log: %s", sensitive)
				}
			}
		})
	}
}

func TestCIMDClaudeDocument(t *testing.T) {
	const id = "https://claude.ai/oauth/mcp-oauth-client-metadata"
	const body = `{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata","client_name":"Claude","client_uri":"https://claude.ai","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"],"token_endpoint_auth_method":"none"}`
	item, err := validateCIMDDocument(id, []byte(body))
	if err != nil || item.ID != id || item.Name != "Claude" || len(item.RedirectURIs) != 1 || item.RedirectURIs[0] != "https://claude.ai/api/mcp/auth_callback" {
		t.Fatalf("Claude document rejected: %+v, %v", item, err)
	}
}

func TestCIMDGrantTypes(t *testing.T) {
	cases := []struct {
		name   string
		grants string
		wantOK bool
	}{
		{"absent", "", true},
		{"empty", `[]`, true},
		{"authorization code", `["authorization_code"]`, true},
		{"additional grants", `["urn:ietf:params:oauth:grant-type:jwt-bearer","authorization_code","refresh_token","client_credentials"]`, true},
		{"duplicates remain accepted", `["authorization_code","authorization_code"]`, true},
		{"refresh only", `["refresh_token"]`, false},
		{"jwt bearer only", `["urn:ietf:params:oauth:grant-type:jwt-bearer"]`, false},
		{"string", `"authorization_code"`, false},
		{"null", `null`, false},
		{"object", `{}`, false},
		{"null item", `["authorization_code",null]`, false},
		{"number item", `["authorization_code",1]`, false},
		{"boolean item", `["authorization_code",true]`, false},
		{"object item", `["authorization_code",{}]`, false},
		{"array item", `["authorization_code",[]]`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var metadata map[string]json.RawMessage
			if err := json.Unmarshal([]byte(testCIMDJSON), &metadata); err != nil {
				t.Fatal(err)
			}
			delete(metadata, "grant_types")
			if tc.grants != "" {
				metadata["grant_types"] = json.RawMessage(tc.grants)
			}
			body, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal(err)
			}
			_, err = validateCIMDDocument(testCIMDID, body)
			if (err == nil) != tc.wantOK {
				t.Fatalf("accepted=%v, want %v: %v", err == nil, tc.wantOK, err)
			}
		})
	}
}
