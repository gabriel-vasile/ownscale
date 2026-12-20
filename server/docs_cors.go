package server

import "net/http"

// docsCORS lets the docs site at baseDomain read next's responses with the
// visitor's console session, to fill in their own values. Only the docs
// origin is allowed: funnels on sibling hosts serve other people's content.
// Wrap only read-only routes with it.
func docsCORS(baseDomain string, next http.HandlerFunc) http.HandlerFunc {
	docsOrigin := "https://" + baseDomain
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")
		if baseDomain != "" && r.Header.Get("Origin") == docsOrigin {
			h.Set("Access-Control-Allow-Origin", docsOrigin)
			h.Set("Access-Control-Allow-Credentials", "true")
		}
		next(w, r)
	}
}
