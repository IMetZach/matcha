package matcha

import (
	"context"
	"fmt"

	"github.com/IMetZach/matcha/api"
)

// OAuthAccountError is returned when an OAuth session is asked to use a
// legacy UIA account-management endpoint. OAuth clients must use the
// homeserver account-management URL instead.
type OAuthAccountError struct {
	AccountManagementURL string
	Action               string
}

func (e *OAuthAccountError) Error() string {
	if e == nil {
		return "matcha: OAuth account management uses the account management URL"
	}
	if e.AccountManagementURL != "" {
		if e.Action != "" {
			return "matcha: OAuth account management uses " + e.AccountManagementURL + " (" + e.Action + ")"
		}
		return "matcha: OAuth account management uses " + e.AccountManagementURL
	}
	return "matcha: OAuth account management uses the account management URL"
}

// ChangePasswordOptions configures a password change.
type ChangePasswordOptions struct {
	NewPassword     string
	CurrentPassword string
	// LogoutDevices, when set, is sent as logout_devices. Nil omits the
	// field so the homeserver default (true) applies.
	LogoutDevices *bool
	Auth          *api.AuthDict
}

// DeactivateOptions configures account deactivation.
type DeactivateOptions struct {
	Password string
	Erase    bool
	IDServer string
	Auth     *api.AuthDict
}

// ChangePassword changes the account password on the legacy API. A UIA
// challenge is completed with CurrentPassword when provided. OAuth sessions
// cannot use this endpoint.
func (c *Client) ChangePassword(ctx context.Context, opts ChangePasswordOptions) error {
	if err := c.requireLegacyAccount("password"); err != nil {
		return err
	}
	if opts.NewPassword == "" {
		return fmt.Errorf("matcha: new password is required")
	}
	ctx = c.sessionCtx(ctx)
	req := api.ChangePasswordRequest{
		NewPassword:   opts.NewPassword,
		LogoutDevices: opts.LogoutDevices,
	}
	withAuth := c.api.AccessToken() != ""
	return c.completePasswordUIA(opts.CurrentPassword, opts.Auth, func(auth *api.AuthDict) (*api.Response, error) {
		req.Auth = auth
		return c.api.ChangePassword(ctx, req, withAuth)
	})
}

// RequestPasswordEmailToken asks the homeserver to send a password-reset email.
func (c *Client) RequestPasswordEmailToken(ctx context.Context, email, clientSecret string, sendAttempt int) (*api.RequestTokenResponse, error) {
	return c.api.RequestPasswordEmailToken(c.sessionCtx(ctx), api.RequestTokenRequest{
		ClientSecret: clientSecret,
		Email:        email,
		SendAttempt:  sendAttempt,
	})
}

// RequestPasswordMSISDNToken asks the homeserver to send a password-reset SMS.
func (c *Client) RequestPasswordMSISDNToken(ctx context.Context, country, phone, clientSecret string, sendAttempt int) (*api.RequestTokenResponse, error) {
	return c.api.RequestPasswordMSISDNToken(c.sessionCtx(ctx), api.RequestTokenRequest{
		ClientSecret: clientSecret,
		Country:      country,
		PhoneNumber:  phone,
		SendAttempt:  sendAttempt,
	})
}

// Deactivate deactivates the account on the legacy API, completing UIA with
// Password when provided. On success the session and crypto store are cleared.
func (c *Client) Deactivate(ctx context.Context, opts DeactivateOptions) (*api.DeactivateResponse, error) {
	if err := c.requireLegacyAccount("org.matrix.account_deactivate"); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	req := api.DeactivateRequest{
		Erase:    opts.Erase,
		IDServer: opts.IDServer,
	}
	withAuth := c.api.AccessToken() != ""
	var decoded *api.DeactivateResponse
	err := c.completePasswordUIA(opts.Password, opts.Auth, func(auth *api.AuthDict) (*api.Response, error) {
		req.Auth = auth
		resp, err := c.api.Deactivate(ctx, req, withAuth)
		if err != nil {
			return resp, err
		}
		out, decErr := api.DecodeDeactivate(resp)
		if decErr != nil {
			return resp, decErr
		}
		decoded = out
		return resp, nil
	})
	if err != nil {
		return nil, err
	}
	c.clearSession()
	c.clearCrypto()
	return decoded, nil
}

// IsUserLocked reports whether err is M_USER_LOCKED. Locked accounts keep
// the session and crypto store.
func IsUserLocked(err error) bool {
	return api.IsCode(err, api.CodeUserLocked)
}

// IsUserSuspended reports whether err is M_USER_SUSPENDED.
func IsUserSuspended(err error) bool {
	return api.IsCode(err, api.CodeUserSuspended)
}

func (c *Client) completePasswordUIA(password string, initial *api.AuthDict, try func(*api.AuthDict) (*api.Response, error)) error {
	resp, err := try(initial)
	if err == nil {
		return nil
	}
	ch, uiaErr := uiaFromError(resp, err)
	if uiaErr != nil {
		return err
	}
	if initial != nil {
		return &UIANeededError{Challenge: ch}
	}
	if password == "" {
		if ch.NextStage() == api.AuthDummy {
			auth := api.DummyAuth(ch.Session)
			resp, err = try(&auth)
			if err == nil {
				return nil
			}
			ch2, uiaErr := uiaFromError(resp, err)
			if uiaErr != nil {
				return err
			}
			return &UIANeededError{Challenge: ch2}
		}
		return &UIANeededError{Challenge: ch}
	}
	user := string(c.Session().UserID)
	auth := api.PasswordAuth(user, password, ch.Session)
	resp, err = try(&auth)
	if err == nil {
		return nil
	}
	ch2, uiaErr := uiaFromError(resp, err)
	if uiaErr != nil {
		return err
	}
	return &UIANeededError{Challenge: ch2}
}

func (c *Client) requireLegacyAccount(action string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	if c.Session().AuthAPI != AuthOAuth {
		return nil
	}
	url := ""
	c.mu.Lock()
	if c.meta != nil {
		url = c.meta.AccountManagementURI
	}
	c.mu.Unlock()
	if url != "" && action != "" {
		url = fmt.Sprintf("%s?action=%s", url, action)
	}
	return &OAuthAccountError{AccountManagementURL: url, Action: action}
}
