package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"net/http"

	"github.com/rs/xid"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// funnelLabelRe matches a valid funnel-route label: alphanumeric only, no
// hyphens or dots. The label and org subdomain are joined by "-" into the
// single-DNS-label public funnel hostname "<label>-<org-subdomain>.<funnel domain>".
var funnelLabelRe = regexp.MustCompile(`^[a-z0-9]+$`)

// maxDNSLabelLen is the longest a single label of a hostname may be.
const maxDNSLabelLen = 63

func validateFunnelLabel(label, subdomain string) string {
	if !funnelLabelRe.MatchString(label) {
		return "label must contain only lowercase letters and digits"
	}
	// The label shares its DNS label with "-<subdomain>".
	if maxLen := maxDNSLabelLen - len("-"+subdomain); len(label) > maxLen {
		return fmt.Sprintf("label must be at most %d characters", maxLen)
	}
	return ""
}

type funnelRouteResponse struct {
	ID                string `json:"id"`
	Label             string `json:"label"`
	Hostname          string `json:"hostname"`
	TargetNodeID      string `json:"targetNodeId"`
	TargetNodeName    string `json:"targetNodeName,omitempty"`
	TargetNodeMissing bool   `json:"targetNodeMissing"`
	TargetPort        int64  `json:"targetPort"`
	CreatedAt         string `json:"createdAt"`
	CreatedBy         string `json:"createdBy,omitempty"`
}

func userDisplayName(u sqlcgen.User) string {
	if u.Name != "" {
		return u.Name
	}
	return u.Email
}

func (h *Handlers) toFunnelRouteResponse(route sqlcgen.FunnelRoute, subdomain string, nodesByID map[string]hscl.Node, createdBy string) funnelRouteResponse {
	resp := funnelRouteResponse{
		ID:           route.ID,
		Label:        route.Label,
		Hostname:     route.Label + "-" + subdomain + "." + h.contentDomain,
		TargetNodeID: route.TargetNodeID,
		TargetPort:   route.TargetPort,
		CreatedAt:    route.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
		CreatedBy:    createdBy,
	}
	if node, ok := nodesByID[route.TargetNodeID]; ok {
		if node.GivenName != "" {
			resp.TargetNodeName = node.GivenName
		} else {
			resp.TargetNodeName = node.Name
		}
	} else {
		resp.TargetNodeMissing = true
	}
	return resp
}

// funnelRoutes are an organization's funnel routes.
type funnelRoutes struct {
	FunnelRoutes []funnelRouteResponse `json:"funnelRoutes" nullable:"false"`
	// HostnameSuffix follows a route's label in its public hostname.
	HostnameSuffix string `json:"hostnameSuffix"`
	CanManage      bool   `json:"canManage"`
}

type funnelRoutesOutput struct{ Body funnelRoutes }

func (h *Handlers) listFunnelRoutes(ctx context.Context, _ *struct{}) (*funnelRoutesOutput, error) {
	caller, ok := auth.UserFromContext(ctx)
	if !ok {
		return nil, errorf(http.StatusUnauthorized, "unauthenticated")
	}
	client, org := headscaleFromContext(ctx)

	routes, err := h.queries.ListFunnelRoutesByOrg(ctx, org.ID)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	nodes, err := client.ListNodes(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	nodesByID := make(map[string]hscl.Node, len(nodes))
	for _, n := range nodes {
		nodesByID[n.ID] = n
	}
	users, err := h.queries.ListUsersByOrganization(ctx, org.ID)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	namesByID := make(map[string]string, len(users))
	for _, u := range users {
		namesByID[u.ID] = userDisplayName(u)
	}

	out := make([]funnelRouteResponse, 0, len(routes))
	for _, route := range routes {
		out = append(out, h.toFunnelRouteResponse(route, org.Subdomain, nodesByID, namesByID[route.CreatedBy.String]))
	}
	return &funnelRoutesOutput{Body: funnelRoutes{
		FunnelRoutes:   out,
		HostnameSuffix: "-" + org.Subdomain + "." + h.contentDomain,
		CanManage:      isManager(caller.Role),
	}}, nil
}

type createFunnelRouteInput struct {
	Body struct {
		Label        string `json:"label"`
		TargetNodeID string `json:"targetNodeId" minLength:"1"`
		TargetPort   int    `json:"targetPort" minimum:"1" maximum:"65535"`
	}
}

// createdFunnelRoute is a new funnel route.
type createdFunnelRoute struct {
	FunnelRoute funnelRouteResponse `json:"funnelRoute"`
}

type createdFunnelRouteOutput struct{ Body createdFunnelRoute }

// createFunnelRoute exposes a port of a machine publicly, which only a
// manager may.
func (h *Handlers) createFunnelRoute(ctx context.Context, in *createFunnelRouteInput) (*createdFunnelRouteOutput, error) {
	caller, ok := auth.UserFromContext(ctx)
	if !ok {
		return nil, errorf(http.StatusUnauthorized, "unauthenticated")
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can create funnel routes")
	}
	client, org := headscaleFromContext(ctx)

	req := in.Body
	req.Label = strings.ToLower(strings.TrimSpace(req.Label))
	if msg := validateFunnelLabel(req.Label, org.Subdomain); msg != "" {
		return nil, errorf(http.StatusBadRequest, "%s", msg)
	}

	targetNode, err := client.GetNode(ctx, req.TargetNodeID)
	if err != nil && !errors.Is(err, hscl.ErrNotFound) {
		return nil, h.internalError(ctx, err)
	}
	if err != nil {
		return nil, errorf(http.StatusBadRequest, "target device not found")
	}
	existing, err := h.queries.ListFunnelRoutesByOrg(ctx, org.ID)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	for _, e := range existing {
		if e.Label == req.Label {
			return nil, errorf(http.StatusConflict, "label already in use")
		}
	}

	if err := h.funnel.EnsureServer(ctx, org.Subdomain, client); err != nil {
		h.logger.Error("create funnel route: start tsnet server", "subdomain", org.Subdomain, "error", err)
		return nil, errorf(http.StatusBadGateway, "failed to start funnel server")
	}
	created, err := h.queries.CreateFunnelRoute(ctx, sqlcgen.CreateFunnelRouteParams{
		ID:             xid.New().String(),
		OrganizationID: org.ID,
		Label:          req.Label,
		TargetNodeID:   req.TargetNodeID,
		TargetPort:     int64(req.TargetPort),
		CreatedBy:      sql.NullString{String: caller.ID, Valid: true},
	})
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	nodesByID := map[string]hscl.Node{targetNode.ID: targetNode}
	return &createdFunnelRouteOutput{Body: createdFunnelRoute{
		FunnelRoute: h.toFunnelRouteResponse(created, org.Subdomain, nodesByID, userDisplayName(*caller)),
	}}, nil
}

// deleteFunnelRoute deletes a funnel route, which only a manager may.
func (h *Handlers) deleteFunnelRoute(ctx context.Context, in *idInput) (*okOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can delete funnel routes")
	}
	params := sqlcgen.GetFunnelRouteParams{ID: in.ID, OrganizationID: org.ID}
	if _, err := h.queries.GetFunnelRoute(ctx, params); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errorf(http.StatusNotFound, "funnel route not found")
		}
		return nil, h.internalError(ctx, err)
	}
	if err := h.queries.DeleteFunnelRoute(ctx, sqlcgen.DeleteFunnelRouteParams{ID: in.ID, OrganizationID: org.ID}); err != nil {
		return nil, h.internalError(ctx, err)
	}
	return okResult, nil
}
