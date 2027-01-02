package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/elimity-com/scim"
	scimerrors "github.com/elimity-com/scim/errors"
	"github.com/elimity-com/scim/optional"
	"github.com/elimity-com/scim/schema"
	"github.com/rs/xid"
	"github.com/scim2/filter-parser/v2"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

const (
	scimGroupsEndpoint = "/Groups"
	scimMembers        = "members"

	// scimMaxGroups keeps one organization from filling the disk.
	scimMaxGroups = 10_000
	// maxSCIMGroupBodySize fits a group with all of scimMaxUsers.
	maxSCIMGroupBodySize = 8 << 20
)

// normalizeSCIMGroupPatch drops the attributes groups don't use, as the
// library refuses all of a PATCH for one it doesn't know.
func normalizeSCIMGroupPatch(body []byte) []byte {
	var patch scimPatch
	if json.Unmarshal(body, &patch) != nil {
		return body
	}
	prefix := schema.CoreGroupSchema().ID + ":"
	var used []scimPatchOperation
	for _, whole := range patch.Operations {
		for _, op := range whole.split() {
			if len(op.Path) > len(prefix) && strings.EqualFold(op.Path[:len(prefix)], prefix) {
				op.Path = op.Path[len(prefix):]
			}
			name, _, _ := strings.Cut(op.Path, "[")
			switch strings.ToLower(name) {
			case "", strings.ToLower(scimDisplayName), strings.ToLower(scimExternalID), scimMembers:
				used = append(used, op)
			}
		}
	}
	if len(used) == 0 && len(patch.Operations) > 0 {
		// The library needs at least one operation. This one adds nobody.
		used = []scimPatchOperation{{Op: "add", Path: scimMembers, Value: []any{}}}
	}
	patch.Operations = used
	b, err := json.Marshal(patch)
	if err != nil {
		return body
	}
	return b
}

// scimGroups implements scim.ResourceHandler. Policies use the groups as
// group:name@domain, see orgs.Service.SyncPolicy.
type scimGroups struct {
	h *Handlers
}

func scimGroupResource(g sqlcgen.DirectoryGroup, members []string) scim.Resource {
	attributes := scim.ResourceAttributes{scimDisplayName: g.DisplayName}
	if len(members) > 0 {
		values := make([]any, len(members))
		for i, id := range members {
			values[i] = map[string]any{"value": id}
		}
		attributes[scimMembers] = values
	}
	res := scim.Resource{
		ID:         g.ID,
		Attributes: attributes,
		Meta:       scim.Meta{Created: &g.CreatedAt, LastModified: &g.UpdatedAt},
	}
	if g.ExternalID != "" {
		res.ExternalID = optional.NewString(g.ExternalID)
	}
	return res
}

// wantsSCIMMembers reports whether the response to r should list members.
// Entra asks to leave them out, as they can be many.
func wantsSCIMMembers(r *http.Request) bool {
	query := r.URL.Query()
	lists := func(param string) bool {
		for name := range strings.SplitSeq(query.Get(param), ",") {
			name, _, _ = strings.Cut(strings.TrimSpace(name), ".")
			if strings.EqualFold(name, scimMembers) {
				return true
			}
		}
		return false
	}
	if query.Get("attributes") != "" {
		return lists("attributes")
	}
	return !lists("excludedAttributes")
}

func (s scimGroups) resource(r *http.Request, g sqlcgen.DirectoryGroup) (scim.Resource, error) {
	var members []string
	if wantsSCIMMembers(r) {
		var err error
		if members, err = s.h.queries.ListDirectoryGroupMembers(r.Context(), g.ID); err != nil {
			return scim.Resource{}, err
		}
	}
	return scimGroupResource(g, members), nil
}

func getSCIMGroup(ctx context.Context, q *sqlcgen.Queries, orgID, id string) (sqlcgen.DirectoryGroup, error) {
	g, err := q.GetDirectoryGroup(ctx, sqlcgen.GetDirectoryGroupParams{OrganizationID: orgID, ID: id})
	if errors.Is(err, sql.ErrNoRows) {
		return g, scimerrors.ScimErrorResourceNotFound(id)
	}
	return g, err
}

// setSCIMGroupName sets the name of g, which must be unique as policies use it.
func setSCIMGroupName(ctx context.Context, q *sqlcgen.Queries, g *sqlcgen.DirectoryGroup, value any) error {
	displayName, _ := value.(string)
	name := strings.ToLower(strings.TrimSpace(displayName))
	if name == "" {
		return scimInvalid("displayName is required")
	}
	if strings.Contains(name, "@") {
		return scimInvalid("displayName can't contain @")
	}
	other, err := q.GetDirectoryGroupByName(ctx, sqlcgen.GetDirectoryGroupByNameParams{OrganizationID: g.OrganizationID, Name: name})
	if err == nil && other.ID != g.ID {
		return scimConflict("another group has this displayName")
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	g.Name, g.DisplayName = name, displayName
	return nil
}

// scimMemberIDs returns the user IDs in the value of a members attribute.
func scimMemberIDs(value any) []string {
	members, _ := value.([]any)
	var ids []string
	for _, m := range members {
		member, _ := m.(map[string]any)
		if id, _ := member["value"].(string); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// addMembers adds those of ids that are people in g's directory. Others, such
// as groups inside groups, are skipped.
func (s scimGroups) addMembers(ctx context.Context, q *sqlcgen.Queries, g sqlcgen.DirectoryGroup, ids []string) error {
	skipped := 0
	for _, id := range ids {
		n, err := q.AddDirectoryGroupMember(ctx, sqlcgen.AddDirectoryGroupMemberParams{GroupID: g.ID, UserID: id, OrganizationID: g.OrganizationID})
		if err != nil {
			return err
		}
		if n == 0 {
			skipped++
		}
	}
	if skipped > 0 {
		s.h.loggerFromContext(ctx).Warn("skipped group members who aren't users of the directory", "group", g.Name, "skipped", skipped)
	}
	return nil
}

// Create implements scim.ResourceHandler.
func (s scimGroups) Create(r *http.Request, attributes scim.ResourceAttributes) (scim.Resource, error) {
	d := scimDirectoryOf(r)
	g, err := s.create(r.Context(), d.org.ID, attributes)
	if err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	s.h.orgs.SyncPolicy(r.Context(), d.org)
	res, err := s.resource(r, g)
	if err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	return res, nil
}

func (s scimGroups) create(ctx context.Context, orgID string, attributes scim.ResourceAttributes) (g sqlcgen.DirectoryGroup, err error) {
	q, commit, rollback, err := s.h.queries.StartTx(ctx)
	if err != nil {
		return g, err
	}
	defer rollback()
	n, err := q.CountDirectoryGroups(ctx, orgID)
	if err != nil {
		return g, err
	}
	if n >= scimMaxGroups {
		return g, scimerrors.ScimError{Status: http.StatusForbidden, Detail: "too many groups"}
	}
	g.OrganizationID = orgID
	if err := setSCIMGroupName(ctx, q, &g, attributes[scimDisplayName]); err != nil {
		return g, err
	}
	externalID, _ := attributes[scimExternalID].(string)
	g, err = q.CreateDirectoryGroup(ctx, sqlcgen.CreateDirectoryGroupParams{
		ID:             xid.New().String(),
		OrganizationID: orgID,
		Name:           g.Name,
		DisplayName:    g.DisplayName,
		ExternalID:     externalID,
	})
	if err != nil {
		return g, err
	}
	if err := s.addMembers(ctx, q, g, scimMemberIDs(attributes[scimMembers])); err != nil {
		return g, err
	}
	return g, commit()
}

// update changes the directory's group id with change, and applies the
// policy with it.
func (s scimGroups) update(r *http.Request, id string, change func(q *sqlcgen.Queries, g *sqlcgen.DirectoryGroup) error) (g sqlcgen.DirectoryGroup, err error) {
	ctx, d := r.Context(), scimDirectoryOf(r)
	q, commit, rollback, err := s.h.queries.StartTx(ctx)
	if err != nil {
		return g, err
	}
	defer rollback()
	if g, err = getSCIMGroup(ctx, q, d.org.ID, id); err != nil {
		return g, err
	}
	if err := change(q, &g); err != nil {
		return g, err
	}
	if g, err = q.UpdateDirectoryGroup(ctx, sqlcgen.UpdateDirectoryGroupParams{
		Name:        g.Name,
		DisplayName: g.DisplayName,
		ExternalID:  g.ExternalID,
		ID:          g.ID,
	}); err != nil {
		return g, err
	}
	if err := commit(); err != nil {
		return g, err
	}
	s.h.orgs.SyncPolicy(ctx, d.org)
	return g, nil
}

// Replace implements scim.ResourceHandler. A missing externalId keeps its
// value, but missing members mean that the group has none.
func (s scimGroups) Replace(r *http.Request, id string, attributes scim.ResourceAttributes) (scim.Resource, error) {
	g, err := s.update(r, id, func(q *sqlcgen.Queries, g *sqlcgen.DirectoryGroup) error {
		if err := setSCIMGroupName(r.Context(), q, g, attributes[scimDisplayName]); err != nil {
			return err
		}
		if externalID, _ := attributes[scimExternalID].(string); externalID != "" {
			g.ExternalID = externalID
		}
		if err := q.ClearDirectoryGroup(r.Context(), g.ID); err != nil {
			return err
		}
		return s.addMembers(r.Context(), q, *g, scimMemberIDs(attributes[scimMembers]))
	})
	if err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	res, err := s.resource(r, g)
	if err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	return res, nil
}

// Patch implements scim.ResourceHandler. It returns no attributes, which the
// library answers with 204, as a group can be large.
func (s scimGroups) Patch(r *http.Request, id string, operations []scim.PatchOperation) (scim.Resource, error) {
	_, err := s.update(r, id, func(q *sqlcgen.Queries, g *sqlcgen.DirectoryGroup) error {
		for _, op := range operations {
			if err := s.patch(r.Context(), q, g, op); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	return scim.Resource{}, nil
}

func (s scimGroups) patch(ctx context.Context, q *sqlcgen.Queries, g *sqlcgen.DirectoryGroup, op scim.PatchOperation) error {
	if op.Path == nil {
		return scimInvalid("attributes must be directly in the value")
	}
	switch name := op.Path.AttributePath.AttributeName; {
	case strings.EqualFold(name, scimDisplayName):
		return setSCIMGroupName(ctx, q, g, op.Value)
	case strings.EqualFold(name, scimExternalID):
		g.ExternalID, _ = op.Value.(string)
		return nil
	case !strings.EqualFold(name, scimMembers):
		return nil
	}

	ids := scimMemberIDs(op.Value)
	if op.Path.ValueExpression != nil {
		id, ok := scimMemberFilter(op.Path.ValueExpression)
		if !ok || op.Op != scim.PatchOperationRemove {
			return scimerrors.ScimErrorInvalidPath
		}
		ids = []string{id}
	} else if op.Op == scim.PatchOperationReplace || op.Op == scim.PatchOperationRemove && op.Value == nil {
		if err := q.ClearDirectoryGroup(ctx, g.ID); err != nil {
			return err
		}
	}
	if op.Op != scim.PatchOperationRemove {
		return s.addMembers(ctx, q, *g, ids)
	}
	for _, id := range ids {
		if err := q.RemoveDirectoryGroupMember(ctx, sqlcgen.RemoveDirectoryGroupMemberParams{GroupID: g.ID, UserID: id}); err != nil {
			return err
		}
	}
	return nil
}

// scimMemberFilter returns the user ID in a filter like value eq "id".
func scimMemberFilter(expression filter.Expression) (string, bool) {
	e, ok := expression.(*filter.AttributeExpression)
	if !ok || e.Operator != filter.EQ || !strings.EqualFold(e.AttributePath.AttributeName, "value") {
		return "", false
	}
	id, ok := e.CompareValue.(string)
	return id, ok
}

// Delete implements scim.ResourceHandler. Policies that use the group stay
// valid, but it matches nobody.
func (s scimGroups) Delete(r *http.Request, id string) error {
	d := scimDirectoryOf(r)
	n, err := s.h.queries.DeleteDirectoryGroup(r.Context(), sqlcgen.DeleteDirectoryGroupParams{OrganizationID: d.org.ID, ID: id})
	if err != nil {
		return s.h.scimError(r, err)
	}
	if n == 0 {
		return scimerrors.ScimErrorResourceNotFound(id)
	}
	s.h.orgs.SyncPolicy(r.Context(), d.org)
	return nil
}

// Get implements scim.ResourceHandler.
func (s scimGroups) Get(r *http.Request, id string) (scim.Resource, error) {
	g, err := getSCIMGroup(r.Context(), s.h.queries.Queries, scimDirectoryOf(r).org.ID, id)
	if err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	res, err := s.resource(r, g)
	if err != nil {
		return scim.Resource{}, s.h.scimError(r, err)
	}
	return res, nil
}

// GetAll implements scim.ResourceHandler.
func (s scimGroups) GetAll(r *http.Request, params scim.ListRequestParams) (scim.Page, error) {
	groups, total, err := s.list(r.Context(), scimDirectoryOf(r).org.ID, params)
	if err != nil {
		return scim.Page{}, s.h.scimError(r, err)
	}
	page := scim.Page{TotalResults: total, Resources: make([]scim.Resource, 0, len(groups))}
	for _, g := range groups {
		res, err := s.resource(r, g)
		if err != nil {
			return scim.Page{}, s.h.scimError(r, err)
		}
		page.Resources = append(page.Resources, res)
	}
	return page, nil
}

func (s scimGroups) list(ctx context.Context, orgID string, params scim.ListRequestParams) (groups []sqlcgen.DirectoryGroup, total int, err error) {
	if params.FilterValidator != nil {
		found, err := s.find(ctx, orgID, params.FilterValidator.GetFilter())
		if err != nil {
			return nil, 0, err
		}
		from := min(params.StartIndex-1, len(found))
		return found[from:min(from+params.Count, len(found))], len(found), nil
	}
	n, err := s.h.queries.CountDirectoryGroups(ctx, orgID)
	if err != nil {
		return nil, 0, err
	}
	groups, err = s.h.queries.ListDirectoryGroups(ctx, sqlcgen.ListDirectoryGroupsParams{
		OrganizationID: orgID,
		Limit:          int64(params.Count),
		Offset:         int64(params.StartIndex - 1),
	})
	return groups, int(n), err
}

// find returns the groups matching expression. Directories look for a group
// this way before creating it, so finding none isn't an error.
func (s scimGroups) find(ctx context.Context, orgID string, expression filter.Expression) ([]sqlcgen.DirectoryGroup, error) {
	e, ok := expression.(*filter.AttributeExpression)
	if !ok || e.Operator != filter.EQ {
		return nil, scimerrors.ScimErrorInvalidFilter
	}
	value, _ := e.CompareValue.(string)
	var g sqlcgen.DirectoryGroup
	var err error
	switch attribute := e.AttributePath.AttributeName; {
	case strings.EqualFold(attribute, scimDisplayName):
		name := strings.ToLower(strings.TrimSpace(value))
		g, err = s.h.queries.GetDirectoryGroupByName(ctx, sqlcgen.GetDirectoryGroupByNameParams{OrganizationID: orgID, Name: name})
	case strings.EqualFold(attribute, schema.CommonAttributeID):
		g, err = s.h.queries.GetDirectoryGroup(ctx, sqlcgen.GetDirectoryGroupParams{OrganizationID: orgID, ID: value})
	case strings.EqualFold(attribute, scimExternalID):
		return s.h.queries.ListDirectoryGroupsByExternalID(ctx, sqlcgen.ListDirectoryGroupsByExternalIDParams{OrganizationID: orgID, ExternalID: value})
	default:
		return nil, scimerrors.ScimErrorInvalidFilter
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return []sqlcgen.DirectoryGroup{g}, err
}
