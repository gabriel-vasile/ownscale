package handlers

import (
	"net/http"
	"reflect"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

// errorBody is the body of huma's own errors (validation, size limits),
// as transform answers them: the same body as apiError's.
type errorBody struct {
	Error string `json:"error"`
}

func apiConfig(version string) huma.Config {
	c := huma.DefaultConfig("Ownscale console API", version)
	c.OpenAPIPath = "/api/openapi"
	c.DocsPath = ""
	c.SchemasPath = ""
	// $schema links in bodies point at SchemasPath, which isn't served.
	c.CreateHooks = nil
	c.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		cookieAuth: {Type: "apiKey", In: "cookie", Name: "_gothic_session"},
	}
	c.Transformers = append(c.Transformers, transform)
	return c
}

// transform turns huma's own error model into errorBody. It doesn't
// override huma.NewError: that is global, and headscale's API, in the same
// process, relies on it.
func transform(ctx huma.Context, _ string, v any) (any, error) {
	e, ok := v.(*huma.ErrorModel)
	if !ok {
		return v, nil
	}
	ctx.SetHeader("Content-Type", "application/json")
	var msg strings.Builder
	msg.WriteString(e.Detail)
	for _, d := range e.Errors {
		msg.WriteString("; " + d.Error())
	}
	return errorBody{Error: msg.String()}, nil
}

// NewAPI registers h's operations on mux, which also serves the API's
// OpenAPI document at /api/openapi.{json,yaml}. requireAuth guards the
// operations that need a signed-in session (see auth.RequireAuthAPI).
func (h *Handlers) NewAPI(mux *http.ServeMux, requireAuth func(http.HandlerFunc) http.HandlerFunc, version string) huma.API {
	a := humago.New(mux, apiConfig(version))
	h.registerAPI(a, requireAuth)
	oapi := a.OpenAPI()
	errorsAsBody(oapi)
	splitNotNull(oapi)
	nullableObjects(oapi)
	return a
}

// errorsAsBody makes the document describe errors as transform answers
// them: as errorBody, in application/json.
func errorsAsBody(oapi *huma.OpenAPI) {
	schemas := oapi.Components.Schemas
	if m, ok := schemas.Map()["ErrorModel"]; ok {
		*m = *huma.SchemaFromType(schemas, reflect.TypeFor[errorBody]())
	}
	for _, item := range oapi.Paths {
		for _, op := range []*huma.Operation{item.Get, item.Put, item.Post, item.Delete, item.Patch} {
			if op == nil {
				continue
			}
			for code, resp := range op.Responses {
				if strings.HasPrefix(code, "2") || strings.HasPrefix(code, "3") {
					continue
				}
				for ct, mt := range resp.Content {
					if strings.HasPrefix(ct, "application/problem+") {
						delete(resp.Content, ct)
						resp.Content["application/json"] = mt
					}
				}
			}
		}
	}
}

// splitNotNull marks the resolvers of a split DNS domain as never null,
// which a field tag can't say of a map's values.
func splitNotNull(oapi *huma.OpenAPI) {
	ns, ok := oapi.Components.Schemas.Map()["Nameservers"]
	if !ok {
		return
	}
	if values, ok := ns.Properties["split"].AdditionalProperties.(*huma.Schema); ok {
		values.Nullable = false
	}
}

// nullableObjects marks a field that points to a struct as able to be
// null, which huma's nullable tag refuses for objects.
func nullableObjects(oapi *huma.OpenAPI) {
	registry := oapi.Components.Schemas
	for name, schema := range registry.Map() {
		t := registry.TypeFromRef("#/components/schemas/" + name)
		if t == nil || t.Kind() != reflect.Struct {
			continue
		}
		for f := range t.Fields() {
			if f.Type.Kind() != reflect.Pointer || f.Type.Elem().Kind() != reflect.Struct {
				continue
			}
			jsonName, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			prop, ok := schema.Properties[jsonName]
			if !ok || prop.Ref == "" {
				continue
			}
			schema.Properties[jsonName] = &huma.Schema{
				Description: prop.Description,
				AnyOf:       []*huma.Schema{{Ref: prop.Ref}, {Type: "null"}},
			}
		}
	}
}
