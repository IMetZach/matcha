package matcha

import "github.com/IMetZach/matcha/id"

// AuthAPI names the authentication API that issued the current tokens.
// After login, a client MUST only use the API that issued the token.
type AuthAPI string

const (
	// AuthLegacy is the historical Matrix login, refresh, and logout API.
	AuthLegacy AuthAPI = "legacy"
	// AuthOAuth is the OAuth 2.0 authentication API.
	AuthOAuth AuthAPI = "oauth"
)

// Session is the authenticated client session. The host stores these
// secrets; Matcha does not persist them.
type Session struct {
	UserID        id.UserID
	DeviceID      id.DeviceID
	AccessToken   string
	RefreshToken  string
	HomeserverURL string
	AuthAPI       AuthAPI
	// ClientID is the OAuth client_id when AuthAPI is oauth.
	ClientID string
	// ExpiresInMS is the access-token lifetime from login or refresh.
	ExpiresInMS int64
}
