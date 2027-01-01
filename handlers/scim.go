package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/elimity-com/scim"
	scimerrors "github.com/elimity-com/scim/errors"
	"github.com/elimity-com/scim/optional"
	"github.com/elimity-com/scim/schema"
	"github.com/rs/xid"
	"github.com/scim2/filter-parser/v2"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// scimRoot is where the SCIM library's paths, which start with /v2, are served.
const scimRoot = "/scim"

// SCIMPath is where SCIMHandler must be served.
const SCIMPath = scimRoot + "/v2"

const (
	// scimMaxUsers keeps one organization from filling the disk.
	scimMaxUsers    = 50_000
	maxSCIMBodySize = 64 << 10
)

// Attributes of SCIM users.
const (
	scimUserName    = "userName"
	scimExternalID  = schema.CommonAttributeExternalID
	scimActive      = "active"
	scimDisplayName = "displayName"
	scimName        = "name"
	scimEmails      = "emails"
)

// scimDirectory is the directory sending a request.
type scimDirectory struct {
	org      sqlcgen.Organization
	provider string
}

type scimDirectoryKey struct{}

func scimDirectoryOf(r *http.Request) scimDirectory {
	d, _ := r.Context().Value(scimDirectoryKey{}).(scimDirectory)
	return d
}

func newSCIMServer(h *Handlers) (scim.Server, error) {
	return scim.NewServer(&scim.ServerArgs{
		ServiceProviderConfig: &scim.ServiceProviderConfig{
			AuthenticationSchemes: []scim.AuthenticationScheme{{
				Type:        scim.AuthenticationTypeOauthBearerToken,
				Name:        "Bearer token",
				Description: "The SCIM token from the console",
				Primary:     true,
			}},
			SupportFiltering: true,
			SupportPatch:     true,
		},
		ResourceTypes: []scim.ResourceType{{
			ID:       optional.NewString("User"),
			Name:     "User",
			Endpoint: "/Users",
			Schema:   schema.CoreUserSchema(),
			Handler:  scimUsers{h},
		}, {
			ID:       optional.NewString("Group"),
			Name:     "Group",
			Endpoint: scimGroupsEndpoint,
			Schema:   schema.CoreGroupSchema(),
			Handler:  scimGroups{h},
		}},
	}, scim.WithBaseURL(h.scimURL()))
}

// SCIMHandler serves the SCIM API under SCIMPath. Directories sign in with
// the token from CreateDirectoryToken, which picks the organization.
func (h *Handlers) SCIMHandler() http.Handler {
	return h.requireSCIMToken(http.StripPrefix(scimRoot, h.scimServer))
}

func (h *Handlers) requireSCIMToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") {
			token = ""
		}
		conn, err := h.queries.GetDirectoryConnectionByToken(r.Context(), hashDirectoryToken(strings.TrimSpace(token)))
		if errors.Is(err, sql.ErrNoRows) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			h.writeSCIMError(w, scimerrors.ScimError{Status: http.StatusUnauthorized, Detail: "invalid token"})
			return
		}
		if err != nil {
			h.writeSCIMError(w, h.scimError(r, err))
			return
		}
		org, err := h.queries.GetOrganization(r.Context(), conn.OrganizationID)
		if err != nil {
			h.writeSCIMError(w, h.scimError(r, err))
			return
		}
		ctx := h.withOrgLogger(orgs.WithoutClient(r.Context()), org.Subdomain)
		r = r.WithContext(context.WithValue(ctx, scimDirectoryKey{}, scimDirectory{org: org, provider: conn.Provider}))
		maxSize, normalize := int64(maxSCIMBodySize), normalizeSCIMPatch
		if strings.HasPrefix(r.URL.Path, SCIMPath+scimGroupsEndpoint) {
			maxSize, normalize = maxSCIMGroupBodySize, normalizeSCIMGroupPatch
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxSize)
		if err := h.queries.TouchDirectoryConnection(r.Context(), org.ID); err != nil {
			h.writeSCIMError(w, h.scimError(r, err))
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			h.writeSCIMError(w, scimerrors.ScimErrorInvalidSyntax)
			return
		}
		if r.Method == http.MethodPatch {
			body = normalize(body)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}

// normalizeSCIMPatch makes up for what providers send that the library refuses,
// and shortens the full names of attributes. Malformed bodies are left for the
// library to report.
func normalizeSCIMPatch(body []byte) []byte {
	var patch scimPatch
	if json.Unmarshal(body, &patch) != nil {
		return body
	}
	patch.normalize()
	b, err := json.Marshal(patch)
	if err != nil {
		return body
	}
	return b
}

type scimPatch struct {
	Schemas    []string             `json:"schemas"`
	Operations []scimPatchOperation `json:"Operations"`
}

type scimPatchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path,omitempty"`
	Value any    `json:"value,omitempty"`
}

// normalize gives each attribute its own operation, and drops those that
// applySCIM doesn't use. The library refuses all of a PATCH for a mistake in
// one attribute, which would keep somebody who left active.
func (p *scimPatch) normalize() {
	if len(p.Operations) == 0 {
		return
	}
	var used []scimPatchOperation
	for _, whole := range p.Operations {
		for _, op := range whole.split() {
			op.Path = shortSCIMName(op.Path)
			switch {
			case op.Path == "", strings.EqualFold(op.Path, scimActive), strings.EqualFold(op.Path, scimUserName), strings.EqualFold(op.Path, scimExternalID):
			default:
				continue
			}
			used = append(used, op)
		}
	}
	if len(used) == 0 {
		// The library needs at least one operation.
		used = []scimPatchOperation{{Op: "replace", Path: scimDisplayName, Value: "unused"}}
	}
	p.Operations = used
}

// split returns an operation for each attribute in o's value if o has no
// path. If they aren't directly in the value, it returns o for Patch to refuse.
func (o scimPatchOperation) split() []scimPatchOperation {
	attributes, ok := o.Value.(map[string]any)
	if o.Path != "" || !ok || strings.EqualFold(o.Op, "remove") {
		return []scimPatchOperation{o}
	}
	var operations []scimPatchOperation
	for name, value := range attributes {
		if strings.EqualFold(name, schema.CoreUserSchema().ID) || strings.EqualFold(name, schema.CoreGroupSchema().ID) {
			return []scimPatchOperation{o}
		}
		operations = append(operations, scimPatchOperation{Op: o.Op, Path: name, Value: value})
	}
	return operations
}

// shortSCIMName returns name without the core user schema's prefix.
func shortSCIMName(name string) string {
	prefix := schema.CoreUserSchema().ID + ":"
	if len(name) > len(prefix) && strings.EqualFold(name[:len(prefix)], prefix) {
		return name[len(prefix):]
	}
	return name
}

func (h *Handlers) writeSCIMError(w http.ResponseWriter, scimErr scimerrors.ScimError) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(scimErr.Status)
	if err := json.NewEncoder(w).Encode(scimErr); err != nil {
		h.logger.Error("encode scim error", "error", err)
	}
}

// scimError returns what to tell the directory about err. The library would
// send the text of internal errors.
func (h *Handlers) scimError(r *http.Request, err error) scimerrors.ScimError {
	if scimErr, ok := errors.AsType[scimerrors.ScimError](err); ok {
		return scimErr
	}
	h.loggerFromContext(r.Context()).Error("scim request failed", "error", err)
	if errors.Is(err, errNotLoggedOut) {
		return scimerrors.ScimError{Status: http.StatusInternalServerError, Detail: "the user is suspended, but their devices couldn't be logged out, try again"}
	}
	return scimerrors.ScimError{Status: http.StatusInternalServerError, Detail: "internal server error"}
}

func scimConflict(detail string) error {
	return scimerrors.ScimError{Status: http.StatusConflict, ScimType: scimerrors.ScimTypeUniqueness, Detail: detail}
}

func scimInvalid(detail string) error {
	return scimerrors.ScimError{Status: http.StatusBadRequest, ScimType: scimerrors.ScimTypeInvalidValue, Detail: detail}
}

// directoryUserID returns id as provider's logins have it. Microsoft's IDs are
// the same in either case, but logins have them in lower case.
func directoryUserID(provider, id string) string {
	if provider == auth.MicrosoftProviderName {
		return strings.ToLower(id)
	}
	return id
}

// scimUsers implements scim.ResourceHandler. The directory's users are the
// organization's members with a directory_user_name.
type scimUsers struct {
	h *Handlers
}

func scimResource(u sqlcgen.User) scim.Resource {
	attributes := scim.ResourceAttributes{
		scimUserName:    u.DirectoryUserName,
		scimDisplayName: u.Name,
		scimActive:      u.DirectoryInactive == 0,
	}
	if u.Email != "" {
		attributes[scimEmails] = []any{map[string]any{"value": u.Email, "primary": true}}
	}
	return scim.Resource{
		ID:         u.ID,
		ExternalID: optional.NewString(u.ProviderUserID),
		Attributes: attributes,
		Meta:       scim.Meta{Created: &u.CreatedAt, LastModified: &u.UpdatedAt},
	}
}

// Create adds the reported person as a member, or takes over the account
// they already have in the organization.
func (s scimUsers) Create(r *http.Request, attributes scim.ResourceAttributes) (scim.Resource, error) {
	u, err := s.create(r.Context(), scimDirectoryOf(r), attributes)
	if err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	return scimResource(u), nil
}

func (s scimUsers) create(ctx context.Context, d scimDirectory, attributes scim.ResourceAttributes) (sqlcgen.User, error) {
	id, _ := attributes[scimExternalID].(string)
	id = directoryUserID(d.provider, id)
	if id == "" {
		return sqlcgen.User{}, scimInvalid("externalId is required, and must be the user's ID at the login provider")
	}
	// Entra sends another attribute by default, which nobody signs in with.
	if d.provider == auth.MicrosoftProviderName && !auth.IsMicrosoftObjectID(id) {
		return sqlcgen.User{}, scimInvalid("externalId must be the user's object ID, map objectId to externalId in Entra's attribute mappings")
	}
	u, err := s.h.queries.GetUserByProvider(ctx, sqlcgen.GetUserByProviderParams{Provider: d.provider, ProviderUserID: id})
	if err == nil {
		if u.OrganizationID != d.org.ID {
			return sqlcgen.User{}, scimConflict("this person already belongs to another organization")
		}
		if u.DirectoryUserName != "" {
			return sqlcgen.User{}, scimConflict("another user has this externalId")
		}
		// Unless told otherwise, somebody being created is active.
		return s.save(ctx, d, u.ID, map[string]any{scimActive: true}, attributes)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return sqlcgen.User{}, err
	}

	u = sqlcgen.User{Provider: d.provider, ProviderUserID: id}
	if err := applySCIM(&u, attributes); err != nil {
		return sqlcgen.User{}, err
	}
	if err := checkSCIMUserName(ctx, s.h.queries.Queries, d.org.ID, u); err != nil {
		return sqlcgen.User{}, err
	}
	n, err := s.h.queries.CountOrgUsers(ctx, d.org.ID)
	if err != nil {
		return sqlcgen.User{}, err
	}
	if n >= scimMaxUsers {
		return sqlcgen.User{}, scimerrors.ScimError{Status: http.StatusForbidden, Detail: "too many users"}
	}
	return s.h.insertUser(ctx, d.org.Subdomain, sqlcgen.CreateUserParams{
		ID:             xid.New().String(),
		OrganizationID: d.org.ID,
		Role:           RoleMember,
		Provider:       d.provider,
		ProviderUserID: id,
		Email:          scimEmail(attributes),
		Name:           scimFullName(attributes),
	}, func(q *sqlcgen.Queries, params sqlcgen.CreateUserParams) (sqlcgen.User, error) {
		return q.CreateDirectoryUser(ctx, sqlcgen.CreateDirectoryUserParams{
			ID:                params.ID,
			OrganizationID:    params.OrganizationID,
			Role:              params.Role,
			Provider:          params.Provider,
			ProviderUserID:    params.ProviderUserID,
			Email:             params.Email,
			Name:              params.Name,
			HeadscaleUserID:   params.HeadscaleUserID,
			DirectoryUserName: u.DirectoryUserName,
			DirectoryInactive: u.DirectoryInactive,
		})
	})
}

// scimEmail returns the primary address in attributes, or else the first.
func scimEmail(attributes scim.ResourceAttributes) string {
	first := ""
	emails, _ := attributes[scimEmails].([]any)
	for _, e := range emails {
		email, _ := e.(map[string]any)
		value, _ := email["value"].(string)
		if primary, _ := email["primary"].(bool); primary && value != "" {
			return value
		}
		if first == "" {
			first = value
		}
	}
	return first
}

func scimFullName(attributes scim.ResourceAttributes) string {
	if name, _ := attributes[scimDisplayName].(string); name != "" {
		return name
	}
	name, _ := attributes[scimName].(map[string]any)
	if formatted, _ := name["formatted"].(string); formatted != "" {
		return formatted
	}
	given, _ := name["givenName"].(string)
	family, _ := name["familyName"].(string)
	return strings.TrimSpace(given + " " + family)
}

// applySCIM sets the attributes on u. Email and name are left to u's login,
// which refreshes them on each sign-in.
func applySCIM(u *sqlcgen.User, attributes map[string]any) error {
	for name, value := range attributes {
		switch {
		case strings.EqualFold(name, scimUserName):
			userName, _ := value.(string)
			if strings.TrimSpace(userName) == "" {
				return scimInvalid("userName is required")
			}
			u.DirectoryUserName = userName
		case strings.EqualFold(name, scimActive):
			active, ok := value.(bool)
			if !ok {
				return scimInvalid("active must be true or false")
			}
			u.DirectoryInactive = boolToInt64(!active)
		case strings.EqualFold(name, scimExternalID):
			// It decides who can sign in to the account.
			if id, _ := value.(string); id != "" && directoryUserID(u.Provider, id) != u.ProviderUserID {
				return scimerrors.ScimError{Status: http.StatusBadRequest, ScimType: scimerrors.ScimTypeMutability, Detail: "externalId can't be changed"}
			}
		}
	}
	return nil
}

func checkSCIMUserName(ctx context.Context, q *sqlcgen.Queries, orgID string, u sqlcgen.User) error {
	other, err := q.GetDirectoryUserByUserName(ctx, sqlcgen.GetDirectoryUserByUserNameParams{OrganizationID: orgID, DirectoryUserName: u.DirectoryUserName})
	if errors.Is(err, sql.ErrNoRows) || err == nil && other.ID == u.ID {
		return nil
	}
	if err != nil {
		return err
	}
	return scimConflict("another user has this userName")
}

func getSCIMUser(ctx context.Context, q *sqlcgen.Queries, orgID, id string) (sqlcgen.User, error) {
	u, err := q.GetDirectoryUser(ctx, sqlcgen.GetDirectoryUserParams{OrganizationID: orgID, ID: id})
	if errors.Is(err, sql.ErrNoRows) {
		return sqlcgen.User{}, scimerrors.ScimErrorResourceNotFound(id)
	}
	return u, err
}

// save applies attributes to the member id, and logs them out if that
// suspends them. A directory repeating itself retries the logout.
func (s scimUsers) save(ctx context.Context, d scimDirectory, id string, attributes ...map[string]any) (sqlcgen.User, error) {
	before, after, err := s.store(ctx, d.org.ID, id, attributes)
	if err != nil {
		return sqlcgen.User{}, err
	}
	// Before the logout, which can fail.
	if after.Suspended != before.Suspended {
		s.h.orgs.SyncPolicy(ctx, d.org)
	}
	return after, s.h.logOutSuspended(ctx, d.org, before, after)
}

// store applies attributes to the member id, and returns them as they were
// before and after.
func (s scimUsers) store(ctx context.Context, orgID, id string, attributes []map[string]any) (before, after sqlcgen.User, err error) {
	q, commit, rollback, err := s.h.queries.StartTx(ctx)
	if err != nil {
		return before, after, err
	}
	defer rollback()
	if before, err = q.GetUserByID(ctx, id); err != nil {
		return before, after, err
	}
	u := before
	for _, a := range attributes {
		if err := applySCIM(&u, a); err != nil {
			return before, after, err
		}
	}
	// Nobody could restore a suspended owner. An error shows up in the
	// identity provider, where the change can be retried.
	if u.Role == RoleOwner && u.DirectoryInactive != 0 {
		return before, after, scimerrors.ScimError{
			Status:   http.StatusBadRequest,
			ScimType: scimerrors.ScimTypeMutability,
			Detail:   "this person owns the organization, transfer ownership in Ownscale and then retry",
		}
	}
	if err := checkSCIMUserName(ctx, q, orgID, u); err != nil {
		return before, after, err
	}
	if err := q.UpdateDirectoryUser(ctx, sqlcgen.UpdateDirectoryUserParams{
		UserName: u.DirectoryUserName,
		Inactive: u.DirectoryInactive,
		ID:       id,
	}); err != nil {
		return before, after, err
	}
	if after, err = q.GetUserByID(ctx, id); err != nil {
		return before, after, err
	}
	if after.Suspended != 0 {
		if err := q.DeletePendingInvitesByCreator(ctx, id); err != nil {
			return before, after, err
		}
	}
	return before, after, commit()
}

// update applies attributes to the directory's user id.
func (s scimUsers) update(r *http.Request, id string, attributes ...map[string]any) (scim.Resource, error) {
	d := scimDirectoryOf(r)
	if _, err := getSCIMUser(r.Context(), s.h.queries.Queries, d.org.ID, id); err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	u, err := s.save(r.Context(), d, id, attributes...)
	if err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	return scimResource(u), nil
}

// Replace implements scim.ResourceHandler. Okta leaves externalId out, and
// attributes left out keep their value.
func (s scimUsers) Replace(r *http.Request, id string, attributes scim.ResourceAttributes) (scim.Resource, error) {
	return s.update(r, id, attributes)
}

// Patch implements scim.ResourceHandler.
func (s scimUsers) Patch(r *http.Request, id string, operations []scim.PatchOperation) (scim.Resource, error) {
	var changes []map[string]any
	for _, op := range operations {
		if op.Path == nil {
			return scim.Resource{}, scimInvalid("attributes must be directly in the value")
		}
		// Removing an attribute has a nil value, which applySCIM refuses for
		// the required ones.
		changes = append(changes, map[string]any{op.Path.AttributePath.AttributeName: op.Value})
	}
	return s.update(r, id, changes...)
}

// Delete implements scim.ResourceHandler. An account nobody has signed in to
// is deleted, so that a provider testing its connection leaves nothing behind.
// Others are kept, suspended, for an admin to restore or remove. The directory
// still finds them until their devices are logged out, so that it can try again.
func (s scimUsers) Delete(r *http.Request, id string) error {
	u, err := getSCIMUser(r.Context(), s.h.queries.Queries, scimDirectoryOf(r).org.ID, id)
	if err != nil {
		return s.h.scimError(r, err)
	}
	// Deleting the account would undo an admin's suspension.
	if u.SuspendedByAdmin == 0 {
		n, err := s.h.queries.DeleteUserWithoutLogin(r.Context(), id)
		if err != nil {
			return s.h.scimError(r, err)
		}
		if n > 0 {
			s.h.deleteUnusedHeadscaleUser(r.Context(), u)
			return nil
		}
	}
	if _, err := s.update(r, id, map[string]any{scimActive: false}); err != nil {
		return err
	}
	if err := s.forget(r.Context(), id); err != nil {
		return s.h.scimError(r, err)
	}
	s.h.orgs.SyncPolicy(r.Context(), scimDirectoryOf(r).org)
	return nil
}

// forget takes the member id out of the directory and its groups.
func (s scimUsers) forget(ctx context.Context, id string) error {
	q, commit, rollback, err := s.h.queries.StartTx(ctx)
	if err != nil {
		return err
	}
	defer rollback()
	if err := q.LeaveDirectoryGroups(ctx, id); err != nil {
		return err
	}
	if err := q.ForgetDirectoryUser(ctx, id); err != nil {
		return err
	}
	return commit()
}

// Get implements scim.ResourceHandler.
func (s scimUsers) Get(r *http.Request, id string) (scim.Resource, error) {
	u, err := getSCIMUser(r.Context(), s.h.queries.Queries, scimDirectoryOf(r).org.ID, id)
	if err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	return scimResource(u), nil
}

// GetAll implements scim.ResourceHandler.
func (s scimUsers) GetAll(r *http.Request, params scim.ListRequestParams) (scim.Page, error) {
	users, total, err := s.list(r.Context(), scimDirectoryOf(r), params)
	if err != nil {
		return scim.Page{}, s.h.scimError(r, err)
	}
	page := scim.Page{TotalResults: total, Resources: make([]scim.Resource, 0, len(users))}
	for _, u := range users {
		page.Resources = append(page.Resources, scimResource(u))
	}
	return page, nil
}

func (s scimUsers) list(ctx context.Context, d scimDirectory, params scim.ListRequestParams) (users []sqlcgen.User, total int, err error) {
	if params.FilterValidator != nil {
		found, err := s.find(ctx, d, params.FilterValidator.GetFilter())
		if err != nil {
			return nil, 0, err
		}
		from := min(params.StartIndex-1, len(found))
		return found[from:min(from+params.Count, len(found))], len(found), nil
	}
	n, err := s.h.queries.CountDirectoryUsers(ctx, d.org.ID)
	if err != nil {
		return nil, 0, err
	}
	users, err = s.h.queries.ListDirectoryUsers(ctx, sqlcgen.ListDirectoryUsersParams{
		OrganizationID: d.org.ID,
		Limit:          int64(params.Count),
		Offset:         int64(params.StartIndex - 1),
	})
	return users, int(n), err
}

// find returns the user matching expression. Directories look for a user
// this way before creating them, so finding none isn't an error.
func (s scimUsers) find(ctx context.Context, d scimDirectory, expression filter.Expression) ([]sqlcgen.User, error) {
	e, ok := expression.(*filter.AttributeExpression)
	if !ok || e.Operator != filter.EQ {
		return nil, scimerrors.ScimErrorInvalidFilter
	}
	value, _ := e.CompareValue.(string)
	var u sqlcgen.User
	var err error
	switch attribute := e.AttributePath.AttributeName; {
	case strings.EqualFold(attribute, scimUserName):
		u, err = s.h.queries.GetDirectoryUserByUserName(ctx, sqlcgen.GetDirectoryUserByUserNameParams{OrganizationID: d.org.ID, DirectoryUserName: value})
	case strings.EqualFold(attribute, scimExternalID):
		u, err = s.h.queries.GetUserByProvider(ctx, sqlcgen.GetUserByProviderParams{Provider: d.provider, ProviderUserID: directoryUserID(d.provider, value)})
	case strings.EqualFold(attribute, schema.CommonAttributeID):
		u, err = s.h.queries.GetDirectoryUser(ctx, sqlcgen.GetDirectoryUserParams{OrganizationID: d.org.ID, ID: value})
	default:
		return nil, scimerrors.ScimErrorInvalidFilter
	}
	if errors.Is(err, sql.ErrNoRows) || err == nil && (u.OrganizationID != d.org.ID || u.DirectoryUserName == "") {
		return nil, nil
	}
	return []sqlcgen.User{u}, err
}
