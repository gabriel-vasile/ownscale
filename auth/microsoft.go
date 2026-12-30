package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gabriel-vasile/ownscale/derrors"
)

// MicrosoftGraphURL is the base URL of the Microsoft Graph API.
const MicrosoftGraphURL = "https://graph.microsoft.com/v1.0"

var graphClient = &http.Client{Timeout: 10 * time.Second}

// MicrosoftVerifiedDomains returns the domains that the company of
// accessToken's user proved to Microsoft it owns. Personal accounts have none.
func MicrosoftVerifiedDomains(ctx context.Context, graphURL, accessToken string) (_ []string, err error) {
	defer derrors.Wrap(&err, "auth.MicrosoftVerifiedDomains(%s)", graphURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, graphURL+"/organization?$select=verifiedDomains", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	res, err := graphClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	switch {
	case res.StatusCode == http.StatusOK:
	case res.StatusCode >= 400 && res.StatusCode < 500 && res.StatusCode != http.StatusTooManyRequests:
		// Graph refuses this request for personal accounts.
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected status %d", res.StatusCode)
	}

	var body struct {
		Value []struct {
			VerifiedDomains []struct {
				Name string `json:"name"`
			} `json:"verifiedDomains"`
		} `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&body); err != nil {
		return nil, err
	}
	var domains []string
	for _, org := range body.Value {
		for _, d := range org.VerifiedDomains {
			domains = append(domains, d.Name)
		}
	}
	return domains, nil
}
