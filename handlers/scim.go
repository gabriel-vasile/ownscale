package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rs/xid"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// SCIMPath is where company directories report their users, using SCIM 2.0
// (RFC 7643 and RFC 7644).
const SCIMPath = "/scim/v2"

const (
	scimUserSchema     = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimListSchema     = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimErrorSchema    = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimConfigSchema   = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	scimResourceSchema = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	scimSchemaSchema   = "urn:ietf:params:scim:schemas:core:2.0:Schema"
)

const (
	scimDefaultPageSize = 100
	scimMaxPageSize     = 200
	// scimMaxUsers keeps one organization from filling the disk.
	scimMaxUsers    = 50_000
	maxSCIMBodySize = 64 << 10
)

// scimError is an error reported to the directory.
type scimError struct {
	status   int
	scimType string
	detail   string
}

func (e *scimError) Error() string { return e.detail }

func scimInvalid(scimType, format string, args ...any) error {
	return &scimError{status: http.StatusBadRequest, scimType: scimType, detail: fmt.Sprintf(format, args...)}
}

var errSCIMNotFound = &scimError{status: http.StatusNotFound, detail: "user not found"}

type scimMeta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location"`
}

type scimName struct {
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

type scimEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type"`
	Primary bool   `json:"primary"`
}

type scimUser struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id"`
	ExternalID  string      `json:"externalId,omitempty"`
	UserName    string      `json:"userName"`
	Name        *scimName   `json:"name,omitempty"`
	DisplayName string      `json:"displayName,omitempty"`
	Emails      []scimEmail `json:"emails,omitempty"`
	Active      bool        `json:"active"`
	Meta        scimMeta    `json:"meta"`
}

func (h *Handlers) toSCIMUser(u sqlcgen.DirectoryUser) scimUser {
	res := scimUser{
		Schemas:     []string{scimUserSchema},
		ID:          u.ID,
		ExternalID:  u.DirectoryID,
		UserName:    u.UserName,
		DisplayName: u.DisplayName,
		Active:      u.Active != 0,
		Meta: scimMeta{
			ResourceType: "User",
			Created:      u.CreatedAt.UTC().Format(time.RFC3339),
			LastModified: u.UpdatedAt.UTC().Format(time.RFC3339),
			Location:     h.scimURL() + "/Users/" + u.ID,
		},
	}
	if u.GivenName != "" || u.FamilyName != "" {
		res.Name = &scimName{GivenName: u.GivenName, FamilyName: u.FamilyName}
	}
	if u.Email != "" {
		res.Emails = []scimEmail{{Value: u.Email, Type: "work", Primary: true}}
	}
	return res
}

func (h *Handlers) writeSCIM(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		h.logger.Error("encode scim response", "error", err)
	}
}

func (h *Handlers) writeSCIMError(w http.ResponseWriter, r *http.Request, err error) {
	scimErr, ok := errors.AsType[*scimError](err)
	if !ok {
		h.loggerFromContext(r.Context()).Error("scim request failed", "error", err)
		scimErr = &scimError{status: http.StatusInternalServerError, detail: "internal server error"}
	}
	body := map[string]any{
		"schemas": []string{scimErrorSchema},
		"status":  strconv.Itoa(scimErr.status),
		"detail":  scimErr.detail,
	}
	if scimErr.scimType != "" {
		body["scimType"] = scimErr.scimType
	}
	h.writeSCIM(w, scimErr.status, body)
}

// scimFunc handles a request from orgID's directory. It returns the status
// and body to respond with; a nil body sends none.
type scimFunc func(r *http.Request, orgID string) (status int, body any, err error)

// SCIMHandler serves the SCIM API under SCIMPath. Directories sign in with
// the token from CreateDirectoryToken, which picks the organization.
func (h *Handlers) SCIMHandler() http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, fn scimFunc) {
		method, path, _ := strings.Cut(pattern, " ")
		mux.HandleFunc(method+" "+SCIMPath+path, h.scimEndpoint(fn))
	}
	handle("GET /Users", h.listSCIMUsers)
	handle("POST /Users", h.createSCIMUser)
	handle("GET /Users/{id}", h.getSCIMUser)
	handle("PUT /Users/{id}", h.replaceSCIMUser)
	handle("PATCH /Users/{id}", h.patchSCIMUser)
	handle("DELETE /Users/{id}", h.deleteSCIMUser)
	handle("GET /ServiceProviderConfig", h.scimServiceProviderConfig)
	handle("GET /ResourceTypes", h.scimResourceTypes)
	handle("GET /ResourceTypes/User", h.scimResourceType)
	handle("GET /Schemas", h.scimSchemas)
	handle("GET /Schemas/{id}", h.scimSchema)
	mux.HandleFunc("/", h.scimEndpoint(func(*http.Request, string) (int, any, error) {
		return 0, nil, &scimError{status: http.StatusNotFound, detail: "not supported, only users are"}
	}))
	return mux
}

func (h *Handlers) scimEndpoint(fn scimFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || token == "" {
			token = ""
		}
		conn, err := h.queries.GetDirectoryConnectionByToken(r.Context(), hashDirectoryToken(strings.TrimSpace(token)))
		if errors.Is(err, sql.ErrNoRows) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			h.writeSCIMError(w, r, &scimError{status: http.StatusUnauthorized, detail: "invalid token"})
			return
		}
		if err != nil {
			h.writeSCIMError(w, r, err)
			return
		}
		org, err := h.queries.GetOrganization(r.Context(), conn.OrganizationID)
		if err != nil {
			h.writeSCIMError(w, r, err)
			return
		}
		r = r.WithContext(h.withOrgLogger(orgs.WithoutClient(r.Context()), org.Subdomain))
		r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBodySize)
		if err := h.queries.TouchDirectoryConnection(r.Context(), org.ID); err != nil {
			h.writeSCIMError(w, r, err)
			return
		}

		status, body, err := fn(r, org.ID)
		if err != nil {
			h.writeSCIMError(w, r, err)
			return
		}
		if body == nil {
			w.WriteHeader(status)
			return
		}
		if u, ok := body.(scimUser); ok {
			w.Header().Set("Location", u.Meta.Location)
		}
		h.writeSCIM(w, status, body)
	}
}

func scimList(resources any, total, startIndex, count int) map[string]any {
	return map[string]any{
		"schemas":      []string{scimListSchema},
		"totalResults": total,
		"startIndex":   startIndex,
		"itemsPerPage": count,
		"Resources":    resources,
	}
}

// scimFilterPattern matches the only filters directories use to find a user:
// one attribute compared for equality.
var scimFilterPattern = regexp.MustCompile(`(?i)^\s*([^\s\[]+(?:\[[^\]]*\]\S*)?)\s+eq\s+("(?:[^"\\]|\\.)*")\s*$`)

func (h *Handlers) listSCIMUsers(r *http.Request, orgID string) (int, any, error) {
	query := r.URL.Query()
	page := func(name string, fallback, lowest int) (int, error) {
		v := query.Get(name)
		if v == "" {
			return fallback, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, scimInvalid("invalidValue", "%s must be a number", name)
		}
		return max(n, lowest), nil
	}
	startIndex, err := page("startIndex", 1, 1)
	if err != nil {
		return 0, nil, err
	}
	count, err := page("count", scimDefaultPageSize, 0)
	if err != nil {
		return 0, nil, err
	}
	count = min(count, scimMaxPageSize)

	var users []sqlcgen.DirectoryUser
	var total int
	if filter := query.Get("filter"); filter != "" {
		found, err := h.findSCIMUsers(r.Context(), orgID, filter)
		if err != nil {
			return 0, nil, err
		}
		total = len(found)
		from := min(startIndex-1, total)
		users = found[from:min(from+count, total)]
	} else {
		n, err := h.queries.CountDirectoryUsers(r.Context(), orgID)
		if err != nil {
			return 0, nil, err
		}
		total = int(n)
		users, err = h.queries.ListDirectoryUsers(r.Context(), sqlcgen.ListDirectoryUsersParams{
			OrganizationID: orgID,
			Limit:          int64(count),
			Offset:         int64(startIndex - 1),
		})
		if err != nil {
			return 0, nil, err
		}
	}
	resources := make([]scimUser, 0, len(users))
	for _, u := range users {
		resources = append(resources, h.toSCIMUser(u))
	}
	return http.StatusOK, scimList(resources, total, startIndex, len(resources)), nil
}

// findSCIMUsers returns the users matching filter. Directories look for a
// user this way before creating them, so finding none isn't an error.
func (h *Handlers) findSCIMUsers(ctx context.Context, orgID, filter string) ([]sqlcgen.DirectoryUser, error) {
	m := scimFilterPattern.FindStringSubmatch(filter)
	var value string
	if m == nil || json.Unmarshal([]byte(m[2]), &value) != nil {
		return nil, scimInvalid("invalidFilter", "only filters like userName eq \"someone@example.com\" are supported")
	}
	var u sqlcgen.DirectoryUser
	var err error
	switch attr := scimAttribute(m[1]); {
	case attr == "username":
		u, err = h.queries.GetDirectoryUserByUserName(ctx, sqlcgen.GetDirectoryUserByUserNameParams{OrganizationID: orgID, UserName: value})
	case attr == "externalid":
		u, err = h.queries.GetDirectoryUserByDirectoryID(ctx, sqlcgen.GetDirectoryUserByDirectoryIDParams{OrganizationID: orgID, DirectoryID: value})
	case attr == "id":
		u, err = h.queries.GetDirectoryUser(ctx, sqlcgen.GetDirectoryUserParams{OrganizationID: orgID, ID: value})
	case attr == "emails" || strings.HasPrefix(attr, "emails.") || strings.HasPrefix(attr, "emails["):
		return h.queries.ListDirectoryUsersByEmail(ctx, sqlcgen.ListDirectoryUsersByEmailParams{OrganizationID: orgID, Email: value})
	default:
		return nil, scimInvalid("invalidFilter", "can't filter by %s", m[1])
	}
	if errors.Is(err, sql.ErrNoRows) || err == nil && u.Deleted != 0 {
		return nil, nil
	}
	return []sqlcgen.DirectoryUser{u}, err
}

// scimAttribute normalizes the name of a user attribute, which may be
// prefixed with its schema and in any case.
func scimAttribute(path string) string {
	return strings.TrimPrefix(strings.ToLower(path), strings.ToLower(scimUserSchema)+":")
}

// setSCIMAttribute sets the attribute of u at path. A nil value removes it.
// Attributes ownscale doesn't keep are ignored, as directories send many.
func setSCIMAttribute(u *sqlcgen.DirectoryUser, path string, value any) error {
	attr := scimAttribute(path)
	setString := func(field *string) error {
		s, ok := value.(string)
		if !ok && value != nil {
			return scimInvalid("invalidValue", "%s must be a string", path)
		}
		*field = s
		return nil
	}
	switch {
	case attr == "" || attr == "name":
		fields, ok := value.(map[string]any)
		if !ok && value != nil {
			return scimInvalid("invalidValue", "expected an object at %q", path)
		}
		if value == nil && attr == "name" {
			u.GivenName, u.FamilyName = "", ""
		}
		for name, v := range fields {
			if attr != "" {
				name = attr + "." + name
			}
			// An empty name would nest without end.
			if name == "" {
				continue
			}
			if err := setSCIMAttribute(u, name, v); err != nil {
				return err
			}
		}
		return nil
	case attr == "externalid":
		return setString(&u.DirectoryID)
	case attr == "username":
		return setString(&u.UserName)
	case attr == "displayname":
		return setString(&u.DisplayName)
	case attr == "name.givenname":
		return setString(&u.GivenName)
	case attr == "name.familyname":
		return setString(&u.FamilyName)
	case attr == "active":
		active, ok := value.(bool)
		// Entra ID sends "True" and "False".
		if s, isString := value.(string); isString {
			var err error
			active, err = strconv.ParseBool(strings.ToLower(s))
			ok = err == nil
		}
		if !ok {
			return scimInvalid("invalidValue", "active must be true or false")
		}
		u.Active = boolToInt64(active)
		return nil
	case attr == "emails":
		u.Email = primarySCIMEmail(value)
		return nil
	case strings.HasPrefix(attr, "emails[") && strings.HasSuffix(attr, "].value"):
		if strings.Contains(attr, `"work"`) || strings.Contains(attr, "primary") {
			return setString(&u.Email)
		}
		return nil
	}
	return nil
}

// primarySCIMEmail returns the primary address in emails, else the first.
func primarySCIMEmail(emails any) string {
	list, _ := emails.([]any)
	first := ""
	for _, e := range list {
		fields, _ := e.(map[string]any)
		address, _ := fields["value"].(string)
		if primary, _ := fields["primary"].(bool); primary && address != "" {
			return address
		}
		if first == "" {
			first = address
		}
	}
	return first
}

func decodeSCIM(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return &scimError{status: http.StatusRequestEntityTooLarge, detail: "request too large"}
		}
		return scimInvalid("invalidSyntax", "invalid JSON")
	}
	return nil
}

// checkSCIMUser returns an error if u can't be saved. A deleted entry for
// the same person is replaced, as they came back.
func checkSCIMUser(ctx context.Context, q *sqlcgen.Queries, u sqlcgen.DirectoryUser) error {
	if strings.TrimSpace(u.UserName) == "" {
		return scimInvalid("invalidValue", "userName is required")
	}
	conflict := func(attr string) error {
		return &scimError{status: http.StatusConflict, scimType: "uniqueness", detail: "another user has this " + attr}
	}
	other, err := q.GetDirectoryUserByUserName(ctx, sqlcgen.GetDirectoryUserByUserNameParams{OrganizationID: u.OrganizationID, UserName: u.UserName})
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && other.ID != u.ID {
		return conflict("userName")
	}
	if u.DirectoryID == "" {
		return nil
	}
	other, err = q.GetDirectoryUserByDirectoryID(ctx, sqlcgen.GetDirectoryUserByDirectoryIDParams{OrganizationID: u.OrganizationID, DirectoryID: u.DirectoryID})
	if errors.Is(err, sql.ErrNoRows) || err == nil && other.ID == u.ID {
		return nil
	}
	if err != nil {
		return err
	}
	if other.Deleted == 0 {
		return conflict("externalId")
	}
	return q.ForgetDeletedDirectoryUser(ctx, sqlcgen.ForgetDeletedDirectoryUserParams{OrganizationID: u.OrganizationID, DirectoryID: u.DirectoryID})
}

func (h *Handlers) createSCIMUser(r *http.Request, orgID string) (int, any, error) {
	var attrs map[string]any
	if err := decodeSCIM(r, &attrs); err != nil {
		return 0, nil, err
	}
	u := sqlcgen.DirectoryUser{ID: xid.New().String(), OrganizationID: orgID, Active: 1}
	if err := setSCIMAttribute(&u, "", attrs); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	err := h.changeDirectory(ctx, orgID, func(q *sqlcgen.Queries) error {
		if n, err := q.CountDirectoryUsers(ctx, orgID); err != nil {
			return err
		} else if n >= scimMaxUsers {
			return &scimError{status: http.StatusForbidden, detail: "too many users"}
		}
		if err := checkSCIMUser(ctx, q, u); err != nil {
			return err
		}
		var err error
		u, err = q.CreateDirectoryUser(ctx, sqlcgen.CreateDirectoryUserParams{
			ID:             u.ID,
			OrganizationID: orgID,
			DirectoryID:    u.DirectoryID,
			UserName:       u.UserName,
			Email:          u.Email,
			DisplayName:    u.DisplayName,
			GivenName:      u.GivenName,
			FamilyName:     u.FamilyName,
			Active:         u.Active,
		})
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, h.toSCIMUser(u), nil
}

func (h *Handlers) getSCIMUser(r *http.Request, orgID string) (int, any, error) {
	u, err := h.queries.GetDirectoryUser(r.Context(), sqlcgen.GetDirectoryUserParams{OrganizationID: orgID, ID: r.PathValue("id")})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, errSCIMNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, h.toSCIMUser(u), nil
}

// updateSCIMUser saves the {id} user as changed by change.
func (h *Handlers) updateSCIMUser(r *http.Request, orgID string, change func(u *sqlcgen.DirectoryUser) error) (int, any, error) {
	ctx := r.Context()
	var u sqlcgen.DirectoryUser
	err := h.changeDirectory(ctx, orgID, func(q *sqlcgen.Queries) error {
		var err error
		u, err = q.GetDirectoryUser(ctx, sqlcgen.GetDirectoryUserParams{OrganizationID: orgID, ID: r.PathValue("id")})
		if errors.Is(err, sql.ErrNoRows) {
			return errSCIMNotFound
		}
		if err != nil {
			return err
		}
		if err := change(&u); err != nil {
			return err
		}
		if err := checkSCIMUser(ctx, q, u); err != nil {
			return err
		}
		u, err = q.UpdateDirectoryUser(ctx, sqlcgen.UpdateDirectoryUserParams{
			DirectoryID:    u.DirectoryID,
			UserName:       u.UserName,
			Email:          u.Email,
			DisplayName:    u.DisplayName,
			GivenName:      u.GivenName,
			FamilyName:     u.FamilyName,
			Active:         u.Active,
			OrganizationID: orgID,
			ID:             u.ID,
		})
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, h.toSCIMUser(u), nil
}

func (h *Handlers) replaceSCIMUser(r *http.Request, orgID string) (int, any, error) {
	var attrs map[string]any
	if err := decodeSCIM(r, &attrs); err != nil {
		return 0, nil, err
	}
	return h.updateSCIMUser(r, orgID, func(u *sqlcgen.DirectoryUser) error {
		// Leaving active out must not bring somebody back.
		*u = sqlcgen.DirectoryUser{ID: u.ID, OrganizationID: orgID, Active: u.Active}
		return setSCIMAttribute(u, "", attrs)
	})
}

func (h *Handlers) patchSCIMUser(r *http.Request, orgID string) (int, any, error) {
	var req struct {
		Operations []struct {
			Op    string `json:"op"`
			Path  string `json:"path"`
			Value any    `json:"value"`
		} `json:"Operations"`
	}
	if err := decodeSCIM(r, &req); err != nil {
		return 0, nil, err
	}
	return h.updateSCIMUser(r, orgID, func(u *sqlcgen.DirectoryUser) error {
		for _, op := range req.Operations {
			// Entra ID capitalizes operations.
			switch strings.ToLower(op.Op) {
			case "add", "replace":
			case "remove":
				if op.Path == "" {
					return scimInvalid("noTarget", "remove needs a path")
				}
				op.Value = nil
			default:
				return scimInvalid("invalidSyntax", "unknown operation %q", op.Op)
			}
			if err := setSCIMAttribute(u, op.Path, op.Value); err != nil {
				return err
			}
		}
		return nil
	})
}

func (h *Handlers) deleteSCIMUser(r *http.Request, orgID string) (int, any, error) {
	ctx := r.Context()
	err := h.changeDirectory(ctx, orgID, func(q *sqlcgen.Queries) error {
		u, err := q.GetDirectoryUser(ctx, sqlcgen.GetDirectoryUserParams{OrganizationID: orgID, ID: r.PathValue("id")})
		if errors.Is(err, sql.ErrNoRows) {
			return errSCIMNotFound
		}
		if err != nil {
			return err
		}
		return q.MarkDirectoryUserDeleted(ctx, sqlcgen.MarkDirectoryUserDeletedParams{OrganizationID: orgID, ID: u.ID})
	})
	return http.StatusNoContent, nil, err
}

func (h *Handlers) scimServiceProviderConfig(*http.Request, string) (int, any, error) {
	unsupported := map[string]any{"supported": false}
	return http.StatusOK, map[string]any{
		"schemas":        []string{scimConfigSchema},
		"patch":          map[string]any{"supported": true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": scimMaxPageSize},
		"changePassword": unsupported,
		"sort":           unsupported,
		"etag":           unsupported,
		"authenticationSchemes": []map[string]any{{
			"type":        "oauthbearertoken",
			"name":        "Bearer token",
			"description": "The token created in the ownscale console",
			"primary":     true,
		}},
		"meta": scimMeta{ResourceType: "ServiceProviderConfig", Location: h.scimURL() + "/ServiceProviderConfig"},
	}, nil
}

func (h *Handlers) scimUserResourceType() map[string]any {
	return map[string]any{
		"schemas":  []string{scimResourceSchema},
		"id":       "User",
		"name":     "User",
		"endpoint": "/Users",
		"schema":   scimUserSchema,
		"meta":     scimMeta{ResourceType: "ResourceType", Location: h.scimURL() + "/ResourceTypes/User"},
	}
}

func (h *Handlers) scimResourceTypes(*http.Request, string) (int, any, error) {
	return http.StatusOK, scimList([]any{h.scimUserResourceType()}, 1, 1, 1), nil
}

func (h *Handlers) scimResourceType(*http.Request, string) (int, any, error) {
	return http.StatusOK, h.scimUserResourceType(), nil
}

func (h *Handlers) scimUserSchemaDefinition() map[string]any {
	attribute := func(name, kind string, extra map[string]any) map[string]any {
		a := map[string]any{
			"name":        name,
			"type":        kind,
			"multiValued": false,
			"required":    false,
			"mutability":  "readWrite",
			"returned":    "default",
			"uniqueness":  "none",
		}
		if kind == "string" {
			a["caseExact"] = false
		}
		maps.Copy(a, extra)
		return a
	}
	return map[string]any{
		"schemas":     []string{scimSchemaSchema},
		"id":          scimUserSchema,
		"name":        "User",
		"description": "A person in the company directory",
		"attributes": []map[string]any{
			attribute("userName", "string", map[string]any{"required": true, "uniqueness": "server"}),
			attribute("displayName", "string", nil),
			attribute("active", "boolean", nil),
			attribute("name", "complex", map[string]any{"subAttributes": []map[string]any{
				attribute("givenName", "string", nil),
				attribute("familyName", "string", nil),
			}}),
			attribute("emails", "complex", map[string]any{"multiValued": true, "subAttributes": []map[string]any{
				attribute("value", "string", nil),
				attribute("type", "string", nil),
				attribute("primary", "boolean", nil),
			}}),
		},
		"meta": scimMeta{ResourceType: "Schema", Location: h.scimURL() + "/Schemas/" + scimUserSchema},
	}
}

func (h *Handlers) scimSchemas(*http.Request, string) (int, any, error) {
	return http.StatusOK, scimList([]any{h.scimUserSchemaDefinition()}, 1, 1, 1), nil
}

func (h *Handlers) scimSchema(r *http.Request, _ string) (int, any, error) {
	if !strings.EqualFold(r.PathValue("id"), scimUserSchema) {
		return 0, nil, &scimError{status: http.StatusNotFound, detail: "schema not found"}
	}
	return http.StatusOK, h.scimUserSchemaDefinition(), nil
}
