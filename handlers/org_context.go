package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/orgs"
)

type orgContextKey int

const (
	headscaleClientContextKey orgContextKey = iota
	requestLoggerContextKey
)

// headscaleContext is the (client, org) pair attached to the request
// context by RequireHeadscaleClient.
type headscaleContext struct {
	client *hscl.Client
	org    sqlcgen.Organization
}

// headscaleFromContext returns the client and org attached by
// ensureHeadscale.
func headscaleFromContext(ctx context.Context) (*hscl.Client, sqlcgen.Organization) {
	c, _ := ctx.Value(headscaleClientContextKey).(headscaleContext)
	return c.client, c.org
}

// withOrgLogger returns ctx carrying a logger annotated with the
// organization's subdomain (field "org"), for any handler or callee that
// resolves an organization and wants its logging -- including
// internalError -- to be attributable to that organization.
func (h *Handlers) withOrgLogger(ctx context.Context, subdomain string) context.Context {
	return context.WithValue(ctx, requestLoggerContextKey, h.logger.With("org", subdomain))
}

// loggerFromContext returns the logger attached by withOrgLogger, or
// h.logger if the request never resolved an organization (or resolution
// failed before reaching that point).
func (h *Handlers) loggerFromContext(ctx context.Context) *slog.Logger {
	if l, ok := ctx.Value(requestLoggerContextKey).(*slog.Logger); ok {
		return l
	}
	return h.logger
}

// ensureHeadscale returns ctx carrying the caller's organization's running
// headscale client, starting headscale first if it's asleep.
func (h *Handlers) ensureHeadscale(ctx context.Context) (context.Context, error) {
	user, ok := auth.UserFromContext(ctx)
	if !ok {
		return ctx, h.internalError(ctx, errors.New("ensureHeadscale needs an authenticated user"))
	}
	org, err := h.queries.GetOrganization(ctx, user.OrganizationID)
	if err != nil {
		return ctx, h.internalError(ctx, err)
	}
	ctx = h.withOrgLogger(ctx, org.Subdomain)
	client, err := h.hs.Ensure(ctx, org.Subdomain)
	if errors.Is(err, orgs.ErrClientLimit) {
		return ctx, errorf(http.StatusTooManyRequests, "%s", err.Error())
	}
	if err != nil {
		h.loggerFromContext(ctx).Warn("get headscale client", "error", err)
		return ctx, errorf(http.StatusServiceUnavailable, "headscale is unavailable right now, try again in a moment")
	}
	return context.WithValue(ctx, headscaleClientContextKey, headscaleContext{client: client, org: org}), nil
}
