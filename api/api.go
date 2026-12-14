// Package api holds the console API's OpenAPI document, api/openapi.yaml,
// made from the operations handlers.Handlers registers. The Go client
// (api/client) and the frontend's types (frontend/src/api.gen.ts) are
// generated from it: run `make api` after changing an operation.
package api

import (
	"net/http"

	"github.com/gabriel-vasile/ownscale/handlers"
)

// specVersion is info.version of the committed document; a served document
// carries the server's version.
const specVersion = "dev"

// Spec returns the OpenAPI document that is committed as api/openapi.yaml.
func Spec() ([]byte, error) {
	// No operation runs, so the zero Handlers and a nil guard do.
	return (&handlers.Handlers{}).NewAPI(http.NewServeMux(), nil, specVersion).OpenAPI().YAML()
}
