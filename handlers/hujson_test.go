package handlers

import (
	"net/http"
	"strings"
	"testing"
)

// hujsonIn is the input of an operation taking a HuJSON document.
func hujsonIn(content string) *hujsonInput {
	in := &hujsonInput{}
	in.Body.Content = content
	return in
}

func TestFormatHuJSON(t *testing.T) {
	tests := []struct {
		name       string
		content    string
		wantStatus int
	}{
		{"pretty prints", `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`, http.StatusOK},
		{"rejects invalid HuJSON", `not valid hujson {{{`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newTestHandlers(t)
			out, err := h.formatHuJSON(t.Context(), hujsonIn(tt.content))
			if got := statusOf(t, err); got != tt.wantStatus {
				t.Fatalf("status = %d, want %d (%v)", got, tt.wantStatus, err)
			}
			if err == nil && !strings.Contains(out.Body.Content, "\n") {
				t.Errorf("content = %q, want multi-line pretty-printed HuJSON", out.Body.Content)
			}
		})
	}
}
