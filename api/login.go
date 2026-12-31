package api

import (
	"context"
	"encoding/json"
	"net/http"
)

const (
	LoginPassword = "m.login.password"
	LoginToken    = "m.login.token"
	LoginSSO      = "m.login.sso"
	IDUser        = "m.id.user"
)

// LoginFlows is the response from GET /_matrix/client/v3/login.
type LoginFlows struct {
	Flows []LoginFlow `json:"flows"`
}

// LoginFlow is one advertised login type.
type LoginFlow struct {
	Type                string             `json:"type"`
	GetLoginToken       bool               `json:"get_login_token,omitempty"`
	IdentityProviders   []IdentityProvider `json:"identity_providers,omitempty"`
	OAuthAwarePreferred bool               `json:"oauth_aware_preferred,omitempty"`
}

// IdentityProvider is an SSO IdP advertised on m.login.sso.
type IdentityProvider struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Icon  string `json:"icon,omitempty"`
	Brand string `json:"brand,omitempty"`
}

// Has reports whether the homeserver advertises login type t.
func (f LoginFlows) Has(t string) bool {
	for _, flow := range f.Flows {
		if flow.Type == t {
			return true
		}
	}
	return false
}

// SSO returns the m.login.sso flow if present.
func (f LoginFlows) SSO() *LoginFlow {
	for i := range f.Flows {
		if f.Flows[i].Type == LoginSSO {
			return &f.Flows[i]
		}
	}
	return nil
}

// UserIdentifier identifies a user for password login.
type UserIdentifier struct {
	Type    string `json:"type"`
	User    string `json:"user,omitempty"`
	Medium  string `json:"medium,omitempty"`
	Address string `json:"address,omitempty"`
	Country string `json:"country,omitempty"`
	Phone   string `json:"phone,omitempty"`
}

// LoginRequest is the body of POST /_matrix/client/v3/login.
type LoginRequest struct {
	Type                     string          `json:"type"`
	Identifier               *UserIdentifier `json:"identifier,omitempty"`
	Password                 string          `json:"password,omitempty"`
	Token                    string          `json:"token,omitempty"`
	DeviceID                 string          `json:"device_id,omitempty"`
	InitialDeviceDisplayName string          `json:"initial_device_display_name,omitempty"`
	RefreshToken             bool            `json:"refresh_token,omitempty"`
}

// LoginResponse is the success body of POST /login.
type LoginResponse struct {
	UserID       string                `json:"user_id"`
	AccessToken  string                `json:"access_token"`
	DeviceID     string                `json:"device_id"`
	RefreshToken string                `json:"refresh_token,omitempty"`
	ExpiresInMS  int64                 `json:"expires_in_ms,omitempty"`
	HomeServer   string                `json:"home_server,omitempty"`
	WellKnown    *DiscoveryInformation `json:"well_known,omitempty"`
}

func (r *LoginResponse) UnmarshalJSON(b []byte) error {
	type alias LoginResponse
	var raw struct {
		alias
		WellKnown json.RawMessage `json:"well_known"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*r = LoginResponse(raw.alias)
	if len(raw.WellKnown) > 0 && string(raw.WellKnown) != "null" {
		info, err := ParseDiscoveryInformation(raw.WellKnown)
		if err != nil {
			return err
		}
		r.WellKnown = info
	}
	return nil
}

// GetLoginFlows fetches GET /login. A 404 with M_UNRECOGNIZED means the
// homeserver does not offer the legacy authentication API.
func (c *Client) GetLoginFlows(ctx context.Context) (*LoginFlows, error) {
	var out LoginFlows
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v3/login",
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// Login posts POST /_matrix/client/v3/login.
func (c *Client) Login(ctx context.Context, req LoginRequest) (*LoginResponse, error) {
	var out LoginResponse
	if _, err := c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   "/_matrix/client/v3/login",
		Body:   req,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// LoginPassword logs in with m.login.password.
func (c *Client) LoginPassword(ctx context.Context, user, password, deviceID, displayName string, refresh bool) (*LoginResponse, error) {
	return c.Login(ctx, LoginRequest{
		Type: LoginPassword,
		Identifier: &UserIdentifier{
			Type: IDUser,
			User: user,
		},
		Password:                 password,
		DeviceID:                 deviceID,
		InitialDeviceDisplayName: displayName,
		RefreshToken:             refresh,
	})
}

// LoginToken logs in with m.login.token, used after SSO.
func (c *Client) LoginToken(ctx context.Context, token, deviceID, displayName string, refresh bool) (*LoginResponse, error) {
	return c.Login(ctx, LoginRequest{
		Type:                     LoginToken,
		Token:                    token,
		DeviceID:                 deviceID,
		InitialDeviceDisplayName: displayName,
		RefreshToken:             refresh,
	})
}

// RefreshResponse is the body of POST /_matrix/client/v3/refresh.
type RefreshResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresInMS  int64  `json:"expires_in_ms,omitempty"`
}

// RefreshLegacy refreshes an access token with the legacy API.
func (c *Client) RefreshLegacy(ctx context.Context, refreshToken string) (*RefreshResponse, error) {
	var out RefreshResponse
	if _, err := c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   "/_matrix/client/v3/refresh",
		Body:   map[string]string{"refresh_token": refreshToken},
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// WhoamiResponse is GET /_matrix/client/v3/account/whoami.
type WhoamiResponse struct {
	UserID   string `json:"user_id"`
	DeviceID string `json:"device_id,omitempty"`
	IsGuest  bool   `json:"is_guest,omitempty"`
}

// Whoami fetches the current account information.
func (c *Client) Whoami(ctx context.Context) (*WhoamiResponse, error) {
	var out WhoamiResponse
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v3/account/whoami",
		Auth:   true,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// Logout invalidates the current access token.
func (c *Client) Logout(ctx context.Context) error {
	_, err := c.Do(ctx, Request{
		Method:    http.MethodPost,
		Path:      "/_matrix/client/v3/logout",
		Auth:      true,
		EmptyBody: true,
	})
	return err
}

// LogoutAll invalidates every access token for the user.
func (c *Client) LogoutAll(ctx context.Context) error {
	_, err := c.Do(ctx, Request{
		Method:    http.MethodPost,
		Path:      "/_matrix/client/v3/logout/all",
		Auth:      true,
		EmptyBody: true,
	})
	return err
}
