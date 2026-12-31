package matcha

import (
	"context"
	"fmt"
	"time"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/id"
)

// OAuthLogin is an in-progress authorization-code login.
type OAuthLogin struct {
	ClientID    string
	DeviceID    string
	RedirectURI string
	State       string
	PKCE        *api.PKCE
	AuthURL     string
	Metadata    *api.AuthMetadata
}

// DeviceLogin is an in-progress device authorization login.
type DeviceLogin struct {
	ClientID string
	DeviceID string
	Metadata *api.AuthMetadata
	Start    *api.DeviceAuthResponse
	Interval time.Duration
}

// RegisterOAuthClient registers this client with the homeserver.
func (c *Client) RegisterOAuthClient(ctx context.Context, meta api.ClientMetadata) (*api.ClientRegistration, error) {
	md, err := c.ensureMetadata(ctx)
	if err != nil {
		return nil, err
	}
	return c.api.RegisterOAuthClient(c.sessionCtx(ctx), md.RegistrationEndpoint, meta)
}

// BeginOAuthLogin registers (if needed) and returns an authorization URL.
// The host opens AuthURL, then calls FinishOAuthLogin with the callback.
func (c *Client) BeginOAuthLogin(ctx context.Context, clientID, redirectURI, deviceID, prompt string) (*OAuthLogin, error) {
	md, err := c.ensureMetadata(ctx)
	if err != nil {
		return nil, err
	}
	if deviceID == "" {
		generated, err := id.NewDeviceID()
		if err != nil {
			return nil, err
		}
		deviceID = string(generated)
	}
	pkce, err := api.NewPKCE()
	if err != nil {
		return nil, err
	}
	state, err := api.NewOAuthState()
	if err != nil {
		return nil, err
	}
	authURL, err := api.AuthorizationURL(md, clientID, redirectURI, deviceID, state, "", prompt, pkce)
	if err != nil {
		return nil, err
	}
	return &OAuthLogin{
		ClientID:    clientID,
		DeviceID:    deviceID,
		RedirectURI: redirectURI,
		State:       state,
		PKCE:        pkce,
		AuthURL:     authURL,
		Metadata:    md,
	}, nil
}

// FinishOAuthLogin exchanges the callback for tokens and loads whoami.
func (c *Client) FinishOAuthLogin(ctx context.Context, login *OAuthLogin, callback string) error {
	if login == nil || login.PKCE == nil || login.Metadata == nil {
		return fmt.Errorf("matcha: incomplete OAuth login")
	}
	code, err := api.ParseAuthorizationCallback(callback, login.State)
	if err != nil {
		return err
	}
	tok, err := c.api.ExchangeAuthorizationCode(c.sessionCtx(ctx), login.Metadata.TokenEndpoint, login.ClientID, code, login.RedirectURI, login.PKCE.Verifier)
	if err != nil {
		return err
	}
	if err := c.applyOAuthTokens(tok, login.DeviceID, login.ClientID); err != nil {
		return err
	}
	_, err = c.Whoami(ctx)
	return err
}

// BeginDeviceLogin starts the device authorization grant.
func (c *Client) BeginDeviceLogin(ctx context.Context, clientID, deviceID string) (*DeviceLogin, error) {
	md, err := c.ensureMetadata(ctx)
	if err != nil {
		return nil, err
	}
	if md.DeviceAuthorizationEndpoint == "" {
		return nil, fmt.Errorf("matcha: homeserver has no device_authorization_endpoint")
	}
	if deviceID == "" {
		generated, err := id.NewDeviceID()
		if err != nil {
			return nil, err
		}
		deviceID = string(generated)
	}
	start, err := c.api.StartDeviceAuthorization(c.sessionCtx(ctx), md.DeviceAuthorizationEndpoint, clientID, deviceID)
	if err != nil {
		return nil, err
	}
	interval := time.Duration(start.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	return &DeviceLogin{
		ClientID: clientID,
		DeviceID: deviceID,
		Metadata: md,
		Start:    start,
		Interval: interval,
	}, nil
}

// FinishDeviceLogin polls until the user authorises the device.
func (c *Client) FinishDeviceLogin(ctx context.Context, login *DeviceLogin) error {
	if login == nil || login.Start == nil || login.Metadata == nil {
		return fmt.Errorf("matcha: incomplete device login")
	}
	tok, err := c.api.PollDeviceToken(c.sessionCtx(ctx), login.Metadata.TokenEndpoint, login.ClientID, login.Start.DeviceCode, login.Interval)
	if err != nil {
		return err
	}
	if err := c.applyOAuthTokens(tok, login.DeviceID, login.ClientID); err != nil {
		return err
	}
	_, err = c.Whoami(ctx)
	return err
}

func (c *Client) ensureMetadata(ctx context.Context) (*api.AuthMetadata, error) {
	c.mu.Lock()
	meta := c.meta
	c.mu.Unlock()
	if meta != nil {
		return meta, nil
	}
	return c.AuthMetadata(ctx)
}
