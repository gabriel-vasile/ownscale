// Package errorpage renders errors for people who opened a URL in their
// browser, rather than for code that called an API.
package errorpage

import (
	"html/template"
	"net/http"
)

// Page is what an error page says. All fields are plain text.
type Page struct {
	Title, Message string
	// Note introduces the link. It may be empty.
	Note              string
	LinkText, LinkURL string
}

var page = template.Must(template.New("error").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
body { font-family: system-ui, sans-serif; margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f5f5f5; color: #222; overflow-wrap: anywhere; }
main { max-width: 32rem; padding: 2rem; text-align: center; }
.brand { display: inline-flex; align-items: center; gap: .5rem; margin-bottom: 1.5rem; font-weight: 600; font-size: 1.125rem; color: #111827; text-decoration: none; }
.brand svg { width: 1.75rem; height: 1.75rem; }
h1 { font-size: 1.5rem; margin: 0 0 .5rem; }
p { margin: 0 0 .75rem; color: #555; }
a { color: #2563eb; }
</style>
</head>
<body>
<main>
<a class="brand" href="https://github.com/gabriel-vasile/ownscale">
<svg viewBox="0 0 64 64" aria-hidden="true"><g fill="currentColor"><circle cx="12" cy="12" r="8"/><circle cx="32" cy="12" r="8"/><circle cx="52" cy="12" r="8"/><circle cx="12" cy="32" r="8"/><circle cx="52" cy="32" r="8"/><circle cx="12" cy="52" r="8"/><circle cx="32" cy="52" r="8"/><circle cx="52" cy="52" r="8"/></g><circle cx="32" cy="32" r="8" fill="currentColor" opacity="0.4"/></svg>
ownscale
</a>
<h1>{{.Title}}</h1>
<p>{{.Message}}</p>
<p>{{with .Note}}{{.}} {{end}}<a href="{{.LinkURL}}">{{.LinkText}}</a></p>
</main>
</body>
</html>
`))

// Write responds to a request with p and status.
func Write(w http.ResponseWriter, status int, p Page) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	// Locks the page down to its own inline <style>.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_ = page.Execute(w, p)
}
