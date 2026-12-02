package mcpoauth

import (
	"fmt"
	"html/template"
	"io"

	"github.com/Leen15/panda-oauth-gateway/internal/webui"
)

type consentPageData struct {
	ClientName  string
	Email       string
	Resource    string
	RedirectURI string
	RequestID   string
}

func renderConsent(w io.Writer, data consentPageData) error {
	page, err := template.New("consent").Funcs(template.FuncMap{
		// Only these static comments bypass escaping; account data never does.
		"emailOff": func() template.HTML { return template.HTML("<!--email_off-->") },
		"emailOn":  func() template.HTML { return template.HTML("<!--/email_off-->") },
	}).Parse(consentPageHTML)
	if err != nil {
		return fmt.Errorf("parse consent template: %w", err)
	}
	if err := page.Execute(w, data); err != nil {
		return fmt.Errorf("render consent template: %w", err)
	}
	return nil
}

const consentPageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize access</title>
<style>
` + webui.Style + `</style>
</head>
<body>
<main aria-labelledby="consent-title">
<p class="eyebrow">MCP authorization</p>
<h1 id="consent-title">Authorize access</h1>
<p class="client">{{.ClientName}}</p>
<dl>
<div><dt>Google account</dt><dd>{{emailOff}}{{.Email}}{{emailOn}}</dd></div>
<div><dt>Resource</dt><dd><code>{{.Resource}}</code></dd></div>
<div><dt>Redirect URI</dt><dd><code>{{.RedirectURI}}</code></dd></div>
<div><dt>Requested permission</dt><dd>MCP tools (mcp:tools)</dd></div>
</dl>
<p class="explanation">Allowing access lets this client call MCP tools on this resource as the Google account shown above.</p>
<form method="post" action="/oauth/consent">
<input type="hidden" name="request" value="{{.RequestID}}">
<button class="primary" type="submit" name="approve" value="yes">Allow</button>
<button type="submit" name="approve" value="no">Deny</button>
</form>
</main>
</body>
</html>
`
