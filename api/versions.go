package api

import (
	"context"
	"net/http"
)

// Versions is the response from GET /_matrix/client/versions.
type Versions struct {
	Versions         []string        `json:"versions"`
	UnstableFeatures map[string]bool `json:"unstable_features,omitempty"`
}

// Supports reports whether the homeserver advertises version v.
func (v Versions) Supports(version string) bool {
	for _, got := range v.Versions {
		if got == version {
			return true
		}
	}
	return false
}

// Unstable reports whether an unstable feature is advertised as enabled.
func (v Versions) Unstable(name string) bool {
	return v.UnstableFeatures[name]
}

// GetVersions fetches GET /_matrix/client/versions. Authentication is optional;
// a token is sent when one is set so user-specific unstable features appear.
func (c *Client) GetVersions(ctx context.Context) (*Versions, error) {
	var out Versions
	auth := c.AccessToken() != ""
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/versions",
		Auth:   auth,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}
