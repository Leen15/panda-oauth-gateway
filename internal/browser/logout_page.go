package browser

import (
	"io"
	"log/slog"
	"net/http"

	"github.com/Leen15/panda-oauth-gateway/internal/webui"
)

func (b *Browser) logoutPage(w http.ResponseWriter, r *http.Request, ended bool) {
	webui.FormHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	message := `<h1>Log out</h1><p class="explanation">End all your browser gateway sessions on every host.</p><form method="post" action="/logout"><button class="primary" type="submit">Log out everywhere</button></form>`
	if ended {
		message = `<h1>Logged out</h1><p class="explanation">All your browser gateway sessions have ended.</p>`
	}
	if _, err := io.WriteString(w, logoutPageStart+message+`</main></body></html>`); err != nil {
		slog.WarnContext(r.Context(), "logout_response_write_failed", "request_id", w.Header().Get("X-Request-ID"))
	}
}

const logoutPageStart = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Log out</title><style>` + webui.Style + `</style></head><body><main><p class="eyebrow">Panda Gateway</p>`
