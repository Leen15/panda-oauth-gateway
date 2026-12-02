package mcpoauth

import (
	"bytes"
	"errors"
	"html"
	"strings"
	"testing"
)

func TestConsentPageMarkup(t *testing.T) {
	data := consentPageData{
		ClientName:  "Example MCP Client",
		Email:       "owner@example.test",
		Resource:    "https://mcp.example.test/tools",
		RedirectURI: "http://localhost:4567/callback",
		RequestID:   strings.Repeat("a", 43),
	}
	var page bytes.Buffer
	if err := renderConsent(&page, data); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`<html lang="en">`,
		`<meta name="viewport" content="width=device-width, initial-scale=1">`,
		`<h1 id="consent-title">Authorize access</h1>`,
		`<p class="client">` + data.ClientName + `</p>`,
		`<!--email_off-->` + data.Email + `<!--/email_off-->`,
		`<code>` + data.Resource + `</code>`,
		`<code>` + data.RedirectURI + `</code>`,
		`MCP tools (mcp:tools)`,
		`<form method="post" action="/oauth/consent">`,
		`<input type="hidden" name="request" value="` + data.RequestID + `">`,
		`type="submit" name="approve" value="yes">Allow</button>`,
		`type="submit" name="approve" value="no">Deny</button>`,
		`@media (prefers-color-scheme: dark)`,
		`overflow-wrap: anywhere`,
	} {
		if !strings.Contains(page.String(), want) {
			t.Errorf("consent page missing %q", want)
		}
	}
	for _, forbidden := range []string{`<script`, `style=`, `src=`, `@import`, `url(`} {
		if strings.Contains(page.String(), forbidden) {
			t.Errorf("consent page contains forbidden markup %q", forbidden)
		}
	}
}

func TestConsentPageEscapesUntrustedValues(t *testing.T) {
	malicious := `<script>alert("x")</script>&'<!--/email_off-->@example.test`
	data := consentPageData{
		ClientName: malicious, Email: malicious, Resource: malicious,
		RedirectURI: malicious, RequestID: `"><script>alert(1)</script>`,
	}
	var page bytes.Buffer
	if err := renderConsent(&page, data); err != nil {
		t.Fatal(err)
	}
	body := page.String()
	if strings.Contains(body, malicious) || strings.Contains(body, "<script>") {
		t.Fatal("unescaped input in consent page")
	}
	for _, want := range []string{
		`<p class="client">` + html.EscapeString(malicious) + `</p>`,
		`<!--email_off-->` + html.EscapeString(malicious) + `<!--/email_off-->`,
		`<code>` + html.EscapeString(malicious) + `</code>`,
		`name="request" value="` + html.EscapeString(data.RequestID) + `">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing escaped value %q", want)
		}
	}
	if strings.Count(body, "<!--email_off-->") != 1 || strings.Count(body, "<!--/email_off-->") != 1 {
		t.Fatal("untrusted values altered email obfuscation markers")
	}
}

type failingConsentWriter struct{}

func (failingConsentWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestConsentPageRenderError(t *testing.T) {
	if err := renderConsent(failingConsentWriter{}, consentPageData{}); err == nil {
		t.Fatal("expected rendering error")
	}
}
