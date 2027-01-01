package api

import (
	"context"
	"fmt"
	"net/http"
)

const (
	ThreePIDEmail  = "email"
	ThreePIDMSISDN = "msisdn"
)

// ThreePID is one identifier associated with the account on the homeserver.
type ThreePID struct {
	Medium      string `json:"medium"`
	Address     string `json:"address"`
	AddedAt     int64  `json:"added_at"`
	ValidatedAt int64  `json:"validated_at"`
}

// ThreePIDList is GET /account/3pid.
type ThreePIDList struct {
	ThreePIDs []ThreePID `json:"threepids"`
}

// AddThreePIDRequest is POST /account/3pid/add.
type AddThreePIDRequest struct {
	Auth         *AuthDict `json:"auth,omitempty"`
	ClientSecret string    `json:"client_secret"`
	SID          string    `json:"sid"`
}

// BindThreePIDRequest is POST /account/3pid/bind. The host supplies identity
// credentials; Matcha posts them to the homeserver only.
type BindThreePIDRequest struct {
	ClientSecret  string `json:"client_secret"`
	IDAccessToken string `json:"id_access_token"`
	IDServer      string `json:"id_server"`
	SID           string `json:"sid"`
}

// DeleteThreePIDRequest is POST /account/3pid/delete or /unbind.
type DeleteThreePIDRequest struct {
	Medium   string `json:"medium"`
	Address  string `json:"address"`
	IDServer string `json:"id_server,omitempty"`
}

// UnbindResult is the id_server_unbind_result body.
type UnbindResult struct {
	IDServerUnbindResult string `json:"id_server_unbind_result"`
}

// ListThreePIDs fetches GET /_matrix/client/v3/account/3pid.
func (c *Client) ListThreePIDs(ctx context.Context) (*ThreePIDList, error) {
	var out ThreePIDList
	if err := c.GetJSON(ctx, "/_matrix/client/v3/account/3pid", true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AddThreePID posts POST /_matrix/client/v3/account/3pid/add.
func (c *Client) AddThreePID(ctx context.Context, req AddThreePIDRequest) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   "/_matrix/client/v3/account/3pid/add",
		Auth:   true,
		Body:   req,
	})
}

// BindThreePID posts POST /_matrix/client/v3/account/3pid/bind.
func (c *Client) BindThreePID(ctx context.Context, req BindThreePIDRequest) error {
	return c.PostJSON(ctx, "/_matrix/client/v3/account/3pid/bind", true, req, nil)
}

// DeleteThreePID posts POST /_matrix/client/v3/account/3pid/delete.
func (c *Client) DeleteThreePID(ctx context.Context, req DeleteThreePIDRequest) (*UnbindResult, error) {
	return c.threePIDUnbind(ctx, "/_matrix/client/v3/account/3pid/delete", req)
}

// UnbindThreePID posts POST /_matrix/client/v3/account/3pid/unbind.
func (c *Client) UnbindThreePID(ctx context.Context, req DeleteThreePIDRequest) (*UnbindResult, error) {
	return c.threePIDUnbind(ctx, "/_matrix/client/v3/account/3pid/unbind", req)
}

func (c *Client) threePIDUnbind(ctx context.Context, path string, req DeleteThreePIDRequest) (*UnbindResult, error) {
	var out UnbindResult
	if err := c.PostJSON(ctx, path, true, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RequestAccountEmailToken asks the homeserver to validate an email to add.
func (c *Client) RequestAccountEmailToken(ctx context.Context, req RequestTokenRequest) (*RequestTokenResponse, error) {
	return c.requestToken(ctx, "/_matrix/client/v3/account/3pid/email/requestToken", req)
}

// RequestAccountMSISDNToken asks the homeserver to validate a phone number to add.
func (c *Client) RequestAccountMSISDNToken(ctx context.Context, req RequestTokenRequest) (*RequestTokenResponse, error) {
	return c.requestToken(ctx, "/_matrix/client/v3/account/3pid/msisdn/requestToken", req)
}

// InviteThirdParty invites a user by 3PID through the homeserver.
func (c *Client) InviteThirdParty(ctx context.Context, roomID string, req InviteThirdPartyRequest) error {
	if roomID == "" {
		return fmt.Errorf("api: room ID is required")
	}
	path := "/_matrix/client/v3/rooms/" + roomID + "/invite"
	return c.PostJSON(ctx, path, true, req, nil)
}

// InviteThirdPartyRequest is the 3PID form of POST /rooms/{roomId}/invite.
type InviteThirdPartyRequest struct {
	IDServer      string `json:"id_server"`
	Medium        string `json:"medium"`
	Address       string `json:"address"`
	IDAccessToken string `json:"id_access_token,omitempty"`
}
