package handlers

import (
	"context"
	"net/http"

	"github.com/tailscale/hujson"
)

// hujsonFormatted is a HuJSON document in its canonical formatting.
type hujsonFormatted struct {
	Content string `json:"content"`
}

type hujsonFormattedOutput struct{ Body hujsonFormatted }

func (h *Handlers) formatHuJSON(_ context.Context, in *hujsonInput) (*hujsonFormattedOutput, error) {
	formatted, err := hujson.Format([]byte(in.Body.Content))
	if err != nil {
		return nil, errorf(http.StatusBadRequest, "invalid HuJSON: %s", err.Error())
	}
	return &hujsonFormattedOutput{Body: hujsonFormatted{Content: string(formatted)}}, nil
}
