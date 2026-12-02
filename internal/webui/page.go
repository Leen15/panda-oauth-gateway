// Package webui shares the gateway's HTML presentation and form protections.
package webui

import "net/http"

// FormHeaders preserves Origin on same-origin browser submissions.
func FormHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
}

const Style = `:root {
  color-scheme: light dark;
  --background: #f3f5f8;
  --surface: #ffffff;
  --text: #182230;
  --muted: #526174;
  --border: #d9e0e9;
  --accent: #2457d6;
  --accent-hover: #1945b5;
  --focus: #6a91f2;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  min-height: 100svh;
  display: grid;
  place-items: center;
  padding: 32px 16px;
  background: var(--background);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  line-height: 1.6;
}
main {
  width: 100%;
  max-width: 560px;
  padding: clamp(24px, 6vw, 40px);
  border: 1px solid var(--border);
  border-radius: 20px;
  background: var(--surface);
  box-shadow: 0 12px 40px rgb(15 23 42 / 6%);
}
.eyebrow { margin: 0 0 8px; color: var(--muted); font-size: .75rem; font-weight: 650; letter-spacing: .12em; text-transform: uppercase; }
h1 { margin: 0; font-size: clamp(1.7rem, 5vw, 2rem); line-height: 1.25; letter-spacing: -.03em; }
.client { margin: 16px 0 24px; font-size: 1.25rem; font-weight: 650; overflow-wrap: anywhere; }
dl { margin: 0; border-top: 1px solid var(--border); }
dl > div { padding: 14px 0; border-bottom: 1px solid var(--border); }
dt { color: var(--muted); font-size: .8rem; font-weight: 600; }
dd { margin: 4px 0 0; overflow-wrap: anywhere; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: .85rem; }
.explanation { margin: 24px 0; color: var(--muted); font-size: .9rem; }
form { display: flex; gap: 12px; }
button {
  flex: 1;
  min-width: 0;
  min-height: 48px;
  padding: 10px 16px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface);
  color: var(--text);
  font: inherit;
  font-weight: 650;
  cursor: pointer;
}
button:hover { background: var(--background); }
button.primary { border-color: var(--accent); background: var(--accent); color: #fff; }
button.primary:hover { border-color: var(--accent-hover); background: var(--accent-hover); }
button:focus-visible { outline: 3px solid var(--focus); outline-offset: 3px; }
@media (prefers-color-scheme: dark) {
  :root {
    --background: #10151e;
    --surface: #1a2230;
    --text: #edf2fa;
    --muted: #b1bfd2;
    --border: #38465b;
    --accent: #345fce;
    --accent-hover: #416ddf;
    --focus: #9cb8ff;
  }
}
`
