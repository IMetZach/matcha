package matcha

import (
	"context"
	"fmt"

	"github.com/IMetZach/matcha/api"
)

// RequestLoginToken asks the homeserver for a single-use login token for
// another device. The m.get_login_token capability is checked first. UIA is
// completed with password when provided. OAuth sessions cannot use this
// endpoint.
func (c *Client) RequestLoginToken(ctx context.Context, password string) (*api.LoginTokenResponse, error) {
	if err := c.requireLegacyAccount(""); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	caps, err := c.api.GetCapabilities(ctx)
	if err != nil {
		return nil, err
	}
	if caps.GetLoginToken == nil || !caps.GetLoginToken.Enabled {
		return nil, fmt.Errorf("matcha: m.get_login_token is not enabled")
	}
	var decoded *api.LoginTokenResponse
	err = c.completePasswordUIA(password, nil, func(auth *api.AuthDict) (*api.Response, error) {
		resp, err := c.api.GetLoginToken(ctx, auth)
		if err != nil {
			return resp, err
		}
		out, decErr := api.DecodeLoginToken(resp)
		if decErr != nil {
			return resp, decErr
		}
		decoded = out
		return resp, nil
	})
	if err != nil {
		return nil, err
	}
	return decoded, nil
}

// IssueOpenIDToken issues an OpenID token for the current user.
func (c *Client) IssueOpenIDToken(ctx context.Context) (*api.OpenIDToken, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	return c.api.RequestOpenIDToken(c.sessionCtx(ctx), string(c.Session().UserID))
}
