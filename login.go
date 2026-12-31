package matcha

import (
	"context"
	"errors"
	"fmt"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/id"
)

// LoginOptions configures a login attempt.
type LoginOptions struct {
	DeviceID                 string
	InitialDeviceDisplayName string
	// Refresh asks the legacy homeserver to issue a refresh token.
	Refresh bool
}

// LoginPassword logs in with m.login.password on the legacy API.
func (c *Client) LoginPassword(ctx context.Context, user, password string, opts LoginOptions) error {
	resp, err := c.api.LoginPassword(c.sessionCtx(ctx), user, password, opts.DeviceID, opts.InitialDeviceDisplayName, opts.Refresh)
	if err != nil {
		return err
	}
	return c.applyLegacyLogin(resp)
}

// LoginToken logs in with m.login.token, typically after SSO.
func (c *Client) LoginToken(ctx context.Context, token string, opts LoginOptions) error {
	resp, err := c.api.LoginToken(c.sessionCtx(ctx), token, opts.DeviceID, opts.InitialDeviceDisplayName, opts.Refresh)
	if err != nil {
		return err
	}
	return c.applyLegacyLogin(resp)
}

// SSORedirectURL returns the URL the host should open to start SSO login.
func (c *Client) SSORedirectURL(redirectURL, idpID, action string) (string, error) {
	return api.SSORedirectURL(c.api.BaseURL(), redirectURL, idpID, action)
}

// Whoami confirms the current user and device.
func (c *Client) Whoami(ctx context.Context) (*api.WhoamiResponse, error) {
	info, err := c.api.Whoami(c.sessionCtx(ctx))
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if info.UserID != "" {
		if uid, err := id.ParseUserID(info.UserID); err == nil {
			c.session.UserID = uid
		}
	}
	if info.DeviceID != "" {
		if did, err := id.ParseDeviceID(info.DeviceID); err == nil {
			c.session.DeviceID = did
		}
	}
	c.mu.Unlock()
	return info, nil
}

// Refresh renews the access token using the API that issued it.
func (c *Client) Refresh(ctx context.Context) error {
	c.mu.Lock()
	sess := c.session
	meta := c.meta
	c.mu.Unlock()
	if sess.RefreshToken == "" {
		return fmt.Errorf("matcha: no refresh token")
	}
	switch sess.AuthAPI {
	case AuthOAuth:
		if meta == nil {
			var err error
			meta, err = c.AuthMetadata(ctx)
			if err != nil {
				return err
			}
		}
		tok, err := c.api.RefreshOAuth(c.sessionCtx(ctx), meta.TokenEndpoint, sess.ClientID, sess.RefreshToken)
		if err != nil {
			return err
		}
		return c.applyOAuthTokens(tok, string(sess.DeviceID), sess.ClientID)
	default:
		resp, err := c.api.RefreshLegacy(c.sessionCtx(ctx), sess.RefreshToken)
		if err != nil {
			return err
		}
		c.api.SetAccessToken(resp.AccessToken)
		c.mu.Lock()
		c.session.AccessToken = resp.AccessToken
		if resp.RefreshToken != "" {
			c.session.RefreshToken = resp.RefreshToken
		}
		c.session.ExpiresInMS = resp.ExpiresInMS
		c.mu.Unlock()
		return nil
	}
}

// Logout ends the current session. OAuth sessions revoke tokens; legacy
// sessions call /logout.
func (c *Client) Logout(ctx context.Context) error {
	c.mu.Lock()
	sess := c.session
	meta := c.meta
	c.mu.Unlock()
	var err error
	if sess.AuthAPI == AuthOAuth {
		if meta == nil {
			meta, err = c.AuthMetadata(ctx)
			if err != nil {
				return err
			}
		}
		token := sess.RefreshToken
		hint := api.TokenTypeHintRefresh
		if token == "" {
			token = sess.AccessToken
			hint = api.TokenTypeHintAccess
		}
		err = c.api.RevokeOAuth(c.sessionCtx(ctx), meta.RevocationEndpoint, sess.ClientID, token, hint)
	} else {
		err = c.api.Logout(c.sessionCtx(ctx))
	}
	if err != nil {
		return err
	}
	c.clearSession()
	c.clearCrypto()
	return nil
}

// LogoutAll invalidates every session for the user. On the OAuth API this
// revokes the current tokens; the homeserver web UI manages other devices.
func (c *Client) LogoutAll(ctx context.Context) error {
	c.mu.Lock()
	sess := c.session
	c.mu.Unlock()
	if sess.AuthAPI == AuthOAuth {
		return c.Logout(ctx)
	}
	if err := c.api.LogoutAll(c.sessionCtx(ctx)); err != nil {
		return err
	}
	c.clearSession()
	c.clearCrypto()
	return nil
}

// IsSoftLogout reports whether err is a soft logout.
func IsSoftLogout(err error) bool {
	var s *api.SoftLogoutError
	return errors.As(err, &s)
}
