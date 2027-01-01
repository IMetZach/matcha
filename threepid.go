package matcha

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/id"
)

const accountInvitePermission = "m.invite_permission_config"

// InvitePermissionConfig is m.invite_permission_config account data.
type InvitePermissionConfig struct {
	DefaultAction string `json:"default_action,omitempty"`
}

// ListThreePIDs lists third-party identifiers the homeserver has associated
// with the account.
func (c *Client) ListThreePIDs(ctx context.Context) ([]api.ThreePID, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	out, err := c.api.ListThreePIDs(c.sessionCtx(ctx))
	if err != nil {
		return nil, err
	}
	return out.ThreePIDs, nil
}

// RequestAccountEmailToken asks the homeserver to send a validation email
// for adding a 3PID. Identity Service lookups stay with the host.
func (c *Client) RequestAccountEmailToken(ctx context.Context, email, clientSecret string, sendAttempt int) (*api.RequestTokenResponse, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	return c.api.RequestAccountEmailToken(c.sessionCtx(ctx), api.RequestTokenRequest{
		ClientSecret: clientSecret,
		Email:        email,
		SendAttempt:  sendAttempt,
	})
}

// RequestAccountMSISDNToken asks the homeserver to send a validation SMS
// for adding a 3PID.
func (c *Client) RequestAccountMSISDNToken(ctx context.Context, country, phone, clientSecret string, sendAttempt int) (*api.RequestTokenResponse, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	return c.api.RequestAccountMSISDNToken(c.sessionCtx(ctx), api.RequestTokenRequest{
		ClientSecret: clientSecret,
		Country:      country,
		PhoneNumber:  phone,
		SendAttempt:  sendAttempt,
	})
}

// AddThreePID associates a validated 3PID with the account. UIA is completed
// with password when provided. OAuth sessions cannot use this endpoint.
func (c *Client) AddThreePID(ctx context.Context, clientSecret, sid, password string) error {
	if err := c.requireLegacyAccount(""); err != nil {
		return err
	}
	if err := c.checkThreePIDChanges(ctx); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	req := api.AddThreePIDRequest{ClientSecret: clientSecret, SID: sid}
	return c.completePasswordUIA(password, nil, func(auth *api.AuthDict) (*api.Response, error) {
		req.Auth = auth
		return c.api.AddThreePID(ctx, req)
	})
}

// BindThreePID asks the homeserver to bind a 3PID. Credentials come from the
// host; Matcha does not call an identity service.
func (c *Client) BindThreePID(ctx context.Context, creds api.BindThreePIDRequest) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	return c.api.BindThreePID(c.sessionCtx(ctx), creds)
}

// DeleteThreePID removes a 3PID from the account.
func (c *Client) DeleteThreePID(ctx context.Context, medium, address, idServer string) (*api.UnbindResult, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	if err := c.checkThreePIDChanges(ctx); err != nil {
		return nil, err
	}
	return c.api.DeleteThreePID(c.sessionCtx(ctx), api.DeleteThreePIDRequest{
		Medium:   medium,
		Address:  address,
		IDServer: idServer,
	})
}

// UnbindThreePID unbinds a 3PID from an identity server without removing it
// from the homeserver.
func (c *Client) UnbindThreePID(ctx context.Context, medium, address, idServer string) (*api.UnbindResult, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	return c.api.UnbindThreePID(c.sessionCtx(ctx), api.DeleteThreePIDRequest{
		Medium:   medium,
		Address:  address,
		IDServer: idServer,
	})
}

// GetInvitePermission returns the invite-permission account data. Missing
// data means invites are accepted as normal.
func (c *Client) GetInvitePermission(ctx context.Context) (*InvitePermissionConfig, error) {
	raw, err := c.GetAccountData(ctx, accountInvitePermission)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return &InvitePermissionConfig{}, nil
	}
	var cfg InvitePermissionConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("matcha: invite permission: %w", err)
	}
	return &cfg, nil
}

// SetInvitePermission writes m.invite_permission_config. An empty
// defaultAction allows invites; "block" asks the homeserver to reject them.
func (c *Client) SetInvitePermission(ctx context.Context, defaultAction string) error {
	return c.SetAccountData(ctx, accountInvitePermission, InvitePermissionConfig{DefaultAction: defaultAction})
}

// InviteThirdParty invites a user by email or phone through the homeserver.
func (c *Client) InviteThirdParty(ctx context.Context, roomID id.RoomID, idServer, medium, address, idAccessToken string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	return c.api.InviteThirdParty(c.sessionCtx(ctx), string(roomID), api.InviteThirdPartyRequest{
		IDServer:      idServer,
		Medium:        medium,
		Address:       address,
		IDAccessToken: idAccessToken,
	})
}

func (c *Client) checkThreePIDChanges(ctx context.Context) error {
	caps, err := c.api.GetCapabilities(c.sessionCtx(ctx))
	if err != nil {
		return err
	}
	if caps.ThreePIDChanges != nil && !caps.ThreePIDChanges.Enabled {
		return fmt.Errorf("matcha: m.3pid_changes is not enabled")
	}
	return nil
}
