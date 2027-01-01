package api

import (
	"context"
	"fmt"
	"net/http"
)

// OpenIDToken is POST /user/{userId}/openid/request_token.
type OpenIDToken struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	MatrixServerName string `json:"matrix_server_name"`
	ExpiresIn        int64  `json:"expires_in"`
}

// RequestOpenIDToken issues an OpenID token for userID. The token is not a
// Client-Server access token.
func (c *Client) RequestOpenIDToken(ctx context.Context, userID string) (*OpenIDToken, error) {
	if userID == "" {
		return nil, fmt.Errorf("api: user ID is required")
	}
	var out OpenIDToken
	path := "/_matrix/client/v3/user/" + userID + "/openid/request_token"
	if _, err := c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   path,
		Auth:   true,
		Body:   map[string]any{},
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}
