package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// LoginTokenResponse is POST /_matrix/client/v1/login/get_token.
type LoginTokenResponse struct {
	LoginToken  string `json:"login_token"`
	ExpiresInMS int64  `json:"expires_in_ms"`
}

// GetLoginTokenRequest is the UIA body of POST /login/get_token.
type GetLoginTokenRequest struct {
	Auth *AuthDict `json:"auth,omitempty"`
}

// GetLoginToken posts POST /_matrix/client/v1/login/get_token. Servers must
// always re-prompt UIA. A 401 challenge is returned as a Matrix error.
func (c *Client) GetLoginToken(ctx context.Context, auth *AuthDict) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   "/_matrix/client/v1/login/get_token",
		Auth:   true,
		Body:   GetLoginTokenRequest{Auth: auth},
	})
}

// DecodeLoginToken unmarshals a successful get_token response.
func DecodeLoginToken(resp *Response) (*LoginTokenResponse, error) {
	if resp == nil {
		return nil, fmt.Errorf("api: empty login token response")
	}
	var out LoginTokenResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("api: decode login token: %w", err)
	}
	return &out, nil
}
