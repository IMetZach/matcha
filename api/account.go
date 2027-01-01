package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// ChangePasswordRequest is the body of POST /account/password.
type ChangePasswordRequest struct {
	Auth          *AuthDict `json:"auth,omitempty"`
	NewPassword   string    `json:"new_password"`
	LogoutDevices *bool     `json:"logout_devices,omitempty"`
}

// DeactivateRequest is the body of POST /account/deactivate.
type DeactivateRequest struct {
	Auth     *AuthDict `json:"auth,omitempty"`
	Erase    bool      `json:"erase,omitempty"`
	IDServer string    `json:"id_server,omitempty"`
}

// DeactivateResponse is the success body of POST /account/deactivate.
type DeactivateResponse struct {
	IDServerUnbindResult string `json:"id_server_unbind_result"`
}

// ChangePassword posts POST /_matrix/client/v3/account/password. Auth is
// optional so a forgotten-password flow can run without an access token.
// A 401 UIA challenge is returned as a Matrix error.
func (c *Client) ChangePassword(ctx context.Context, req ChangePasswordRequest, withAuth bool) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   "/_matrix/client/v3/account/password",
		Auth:   withAuth,
		Body:   req,
	})
}

// RequestPasswordEmailToken asks the homeserver to validate an email for a
// password change.
func (c *Client) RequestPasswordEmailToken(ctx context.Context, req RequestTokenRequest) (*RequestTokenResponse, error) {
	return c.requestToken(ctx, "/_matrix/client/v3/account/password/email/requestToken", req)
}

// RequestPasswordMSISDNToken asks the homeserver to validate a phone number
// for a password change.
func (c *Client) RequestPasswordMSISDNToken(ctx context.Context, req RequestTokenRequest) (*RequestTokenResponse, error) {
	return c.requestToken(ctx, "/_matrix/client/v3/account/password/msisdn/requestToken", req)
}

// Deactivate posts POST /_matrix/client/v3/account/deactivate.
func (c *Client) Deactivate(ctx context.Context, req DeactivateRequest, withAuth bool) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   "/_matrix/client/v3/account/deactivate",
		Auth:   withAuth,
		Body:   req,
	})
}

// DecodeDeactivate unmarshals a successful deactivate response.
func DecodeDeactivate(resp *Response) (*DeactivateResponse, error) {
	if resp == nil {
		return nil, fmt.Errorf("api: empty deactivate response")
	}
	var out DeactivateResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("api: decode deactivate: %w", err)
	}
	return &out, nil
}
