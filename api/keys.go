package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
)

// KeysUploadRequest is the body of POST /_matrix/client/v3/keys/upload.
type KeysUploadRequest struct {
	DeviceKeys   any            `json:"device_keys,omitempty"`
	OneTimeKeys  map[string]any `json:"one_time_keys,omitempty"`
	FallbackKeys map[string]any `json:"fallback_keys,omitempty"`
}

// KeysUploadResponse is the /keys/upload success body.
type KeysUploadResponse struct {
	OneTimeKeyCounts map[string]int `json:"one_time_key_counts"`
}

// KeysQueryRequest is the body of POST /_matrix/client/v3/keys/query.
type KeysQueryRequest struct {
	DeviceKeys map[string][]string `json:"device_keys"`
	Timeout    int                 `json:"timeout,omitempty"`
}

// KeysQueryResponse is the /keys/query success body.
type KeysQueryResponse struct {
	DeviceKeys      map[string]map[string]json.RawMessage `json:"device_keys"`
	MasterKeys      map[string]json.RawMessage            `json:"master_keys,omitempty"`
	SelfSigningKeys map[string]json.RawMessage            `json:"self_signing_keys,omitempty"`
	UserSigningKeys map[string]json.RawMessage            `json:"user_signing_keys,omitempty"`
	Failures        map[string]any                        `json:"failures,omitempty"`
}

// DeviceSigningUploadRequest is the body of POST /keys/device_signing/upload.
type DeviceSigningUploadRequest struct {
	Auth           *AuthDict `json:"auth,omitempty"`
	MasterKey      any       `json:"master_key,omitempty"`
	SelfSigningKey any       `json:"self_signing_key,omitempty"`
	UserSigningKey any       `json:"user_signing_key,omitempty"`
}

// KeysClaimRequest is the body of POST /_matrix/client/v3/keys/claim.
type KeysClaimRequest struct {
	OneTimeKeys map[string]map[string]string `json:"one_time_keys"`
	Timeout     int                          `json:"timeout,omitempty"`
}

// KeysClaimResponse is the /keys/claim success body.
type KeysClaimResponse struct {
	OneTimeKeys map[string]map[string]map[string]json.RawMessage `json:"one_time_keys"`
	Failures    map[string]any                                   `json:"failures,omitempty"`
}

// KeysChangesResponse is the GET /keys/changes body.
type KeysChangesResponse struct {
	Changed []string `json:"changed"`
	Left    []string `json:"left"`
}

// DeviceLists is the /sync device_lists object.
type DeviceLists struct {
	Changed []string `json:"changed"`
	Left    []string `json:"left"`
}

// UploadKeys publishes identity, one-time, and fallback keys.
func (c *Client) UploadKeys(ctx context.Context, req KeysUploadRequest) (*KeysUploadResponse, error) {
	var out KeysUploadResponse
	if err := c.PostJSON(ctx, "/_matrix/client/v3/keys/upload", true, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// QueryKeys downloads device identity keys.
func (c *Client) QueryKeys(ctx context.Context, req KeysQueryRequest) (*KeysQueryResponse, error) {
	var out KeysQueryResponse
	if err := c.PostJSON(ctx, "/_matrix/client/v3/keys/query", true, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UploadDeviceSigningKeys publishes cross-signing public keys.
// A 401 UIA challenge is returned as a Matrix error.
func (c *Client) UploadDeviceSigningKeys(ctx context.Context, req DeviceSigningUploadRequest) (*Response, error) {
	return c.Do(ctx, Request{Method: http.MethodPost, Path: "/_matrix/client/v3/keys/device_signing/upload", Auth: true, Body: req})
}

// UploadSignatures publishes cross-signing signatures. The body maps each
// user ID to a map of key ID to the signed object.
func (c *Client) UploadSignatures(ctx context.Context, body any) error {
	return c.PostJSON(ctx, "/_matrix/client/v3/keys/signatures/upload", true, body, nil)
}

// ClaimKeys claims one-time or fallback keys.
func (c *Client) ClaimKeys(ctx context.Context, req KeysClaimRequest) (*KeysClaimResponse, error) {
	var out KeysClaimResponse
	if err := c.PostJSON(ctx, "/_matrix/client/v3/keys/claim", true, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// KeyChanges lists users whose device keys changed between two sync tokens.
func (c *Client) KeyChanges(ctx context.Context, from, to string) (*KeysChangesResponse, error) {
	q := url.Values{}
	q.Set("from", from)
	q.Set("to", to)
	var out KeysChangesResponse
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v3/keys/changes",
		Query:  q,
		Auth:   true,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}
