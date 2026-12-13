package server

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/handlers"
)

func TestNewMuxCountsResponses(t *testing.T) {
	_, queries := dbtest.New(t)
	h, err := handlers.New(queries, &config.Config{
		BaseDomain:    "example.com",
		ContentDomain: "example-content.net",
		DataDir:       t.TempDir(),
	}, nil, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatalf("handlers.New: %v", err)
	}
	requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
		return auth.RequireAuthAPI(queries.Queries, next)
	}
	mux := NewMux(h, requireAuthAPI, slog.New(slog.DiscardHandler), http.NotFoundHandler(), nil)

	tests := []struct {
		name     string
		host     string
		path     string
		wantHost string
		wantCode int
	}{
		{"console api", "console.example.com", "/api/session", "api", http.StatusUnauthorized},
		{"console page", "console.example.com", "/assets/index.js", "console", http.StatusNotFound},
		{"org that doesn't exist", "aaaa.example.com", "/key", "org", http.StatusNotFound},
		{"funnel that doesn't exist", "web-aaaa.example-content.net", "/", "funnel", http.StatusNotFound},
		{"unknown host", "a.b.example.com", "/", "notfound", http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			counter := httpResponses.WithLabelValues(tt.wantHost, strconv.Itoa(tt.wantCode))
			before := testutil.ToFloat64(counter)

			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			req.Host = tt.host
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantCode)
			}
			if got := testutil.ToFloat64(counter) - before; got != 1 {
				t.Errorf("ownscale_http_responses_total{host=%q, code=\"%d\"} grew by %v, want 1", tt.wantHost, tt.wantCode, got)
			}
		})
	}
}
