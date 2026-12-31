package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/IMetZach/matcha/id"
)

const (
	ScopeAPI             = "urn:matrix:client:api:*"
	ScopeDevicePrefix    = "urn:matrix:client:device:"
	GrantAuthCode        = "authorization_code"
	GrantRefresh         = "refresh_token"
	GrantDeviceCode      = "urn:ietf:params:oauth:grant-type:device_code"
	PKCES256             = "S256"
	ResponseModeQuery    = "query"
	ResponseModeFrag     = "fragment"
	TokenTypeHintAccess  = "access_token"
	TokenTypeHintRefresh = "refresh_token"
)

// AuthMetadata is GET /_matrix/client/v1/auth_metadata.
type AuthMetadata struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	RegistrationEndpoint          string   `json:"registration_endpoint"`
	RevocationEndpoint            string   `json:"revocation_endpoint"`
	DeviceAuthorizationEndpoint   string   `json:"device_authorization_endpoint,omitempty"`
	ResponseTypesSupported        []string `json:"response_types_supported"`
	ResponseModesSupported        []string `json:"response_modes_supported"`
	GrantTypesSupported           []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	PromptValuesSupported         []string `json:"prompt_values_supported,omitempty"`
	AccountManagementURI          string   `json:"account_management_uri,omitempty"`
	AccountManagementActions      []string `json:"account_management_actions_supported,omitempty"`
}

// OAuthError is an RFC 6749 / RFC 7591 / RFC 7009 error body.
type OAuthError struct {
	StatusCode  int    `json:"-"`
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	URI         string `json:"error_uri,omitempty"`
}

func (e *OAuthError) Error() string {
	if e == nil {
		return "api: oauth error"
	}
	if e.Description != "" {
		return fmt.Sprintf("api: oauth %s: %s (HTTP %d)", e.Code, e.Description, e.StatusCode)
	}
	return fmt.Sprintf("api: oauth %s (HTTP %d)", e.Code, e.StatusCode)
}

// ClientMetadata is the dynamic client registration body.
type ClientMetadata struct {
	ClientName              string   `json:"client_name,omitempty"`
	ClientURI               string   `json:"client_uri"`
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	ApplicationType         string   `json:"application_type,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	PolicyURI               string   `json:"policy_uri,omitempty"`
	TOSURI                  string   `json:"tos_uri,omitempty"`
}

// ClientRegistration is the registration response, including client_id.
type ClientRegistration struct {
	ClientID string `json:"client_id"`
	ClientMetadata
}

// TokenResponse is an OAuth token endpoint success body.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// DeviceAuthResponse is RFC 8628 device authorization.
type DeviceAuthResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval,omitempty"`
}

// PKCE holds a code verifier and S256 challenge.
type PKCE struct {
	Verifier  string
	Challenge string
	Method    string
}

// GetAuthMetadata fetches OAuth authorisation server metadata.
// 404 with M_UNRECOGNIZED means the OAuth API is not supported.
func (c *Client) GetAuthMetadata(ctx context.Context) (*AuthMetadata, error) {
	var out AuthMetadata
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v1/auth_metadata",
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// RegisterOAuthClient performs RFC 7591 dynamic client registration.
func (c *Client) RegisterOAuthClient(ctx context.Context, endpoint string, meta ClientMetadata) (*ClientRegistration, error) {
	if meta.TokenEndpointAuthMethod == "" {
		meta.TokenEndpointAuthMethod = "none"
	}
	if len(meta.GrantTypes) == 0 {
		meta.GrantTypes = []string{GrantAuthCode, GrantRefresh, GrantDeviceCode}
	}
	if len(meta.ResponseTypes) == 0 {
		meta.ResponseTypes = []string{"code"}
	}
	body, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(ctx, Request{
		Method:      http.MethodPost,
		AbsoluteURL: endpoint,
		RawBody:     body,
		ContentType: "application/json",
		NoRetry:     false,
	})
	if err != nil {
		return nil, oauthOrMatrix(resp, err)
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, parseOAuthError(resp)
	}
	var out ClientRegistration
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("api: registration JSON: %w", err)
	}
	if out.ClientID == "" {
		return nil, fmt.Errorf("api: registration response missing client_id")
	}
	return &out, nil
}

// NewPKCE generates an RFC 7636 S256 PKCE pair.
func NewPKCE() (*PKCE, error) {
	verifier, err := randomUnreserved(64)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(verifier))
	return &PKCE{
		Verifier:  verifier,
		Challenge: id.EncodeUnpaddedURL(sum[:]),
		Method:    PKCES256,
	}, nil
}

// DeviceScope returns the Matrix OAuth scope for api access and a device ID.
func DeviceScope(deviceID string) string {
	return ScopeAPI + " " + ScopeDevicePrefix + deviceID
}

// DeviceIDFromScope extracts the device ID from an OAuth scope string.
func DeviceIDFromScope(scope string) string {
	for _, tok := range strings.Fields(scope) {
		if strings.HasPrefix(tok, ScopeDevicePrefix) {
			return strings.TrimPrefix(tok, ScopeDevicePrefix)
		}
	}
	return ""
}

// AuthorizationURL builds an authorization-code + PKCE request URL.
func AuthorizationURL(meta *AuthMetadata, clientID, redirectURI, deviceID, state, responseMode, prompt string, pkce *PKCE) (string, error) {
	if meta == nil || meta.AuthorizationEndpoint == "" {
		return "", fmt.Errorf("api: missing authorization_endpoint")
	}
	if pkce == nil {
		return "", fmt.Errorf("api: missing PKCE")
	}
	if responseMode == "" {
		if strings.HasPrefix(redirectURI, "https://") {
			responseMode = ResponseModeFrag
		} else {
			responseMode = ResponseModeQuery
		}
	}
	u, err := url.Parse(meta.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", DeviceScope(deviceID))
	q.Set("state", state)
	q.Set("response_mode", responseMode)
	q.Set("code_challenge", pkce.Challenge)
	q.Set("code_challenge_method", pkce.Method)
	if prompt != "" {
		q.Set("prompt", prompt)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ParseAuthorizationCallback reads code/state or an OAuth error from a callback URL.
func ParseAuthorizationCallback(callback, wantState string) (code string, err error) {
	u, err := url.Parse(callback)
	if err != nil {
		return "", err
	}
	vals := u.Query()
	if frag := u.Fragment; frag != "" {
		fv, ferr := url.ParseQuery(frag)
		if ferr == nil {
			for k, vs := range fv {
				vals[k] = vs
			}
		}
	}
	if got := vals.Get("state"); wantState != "" && got != wantState {
		return "", fmt.Errorf("api: oauth state mismatch")
	}
	if e := vals.Get("error"); e != "" {
		return "", &OAuthError{Code: e, Description: vals.Get("error_description"), URI: vals.Get("error_uri")}
	}
	code = vals.Get("code")
	if code == "" {
		return "", fmt.Errorf("api: oauth callback missing code")
	}
	return code, nil
}

// ExchangeAuthorizationCode exchanges a code and PKCE verifier for tokens.
func (c *Client) ExchangeAuthorizationCode(ctx context.Context, tokenEndpoint, clientID, code, redirectURI, verifier string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", GrantAuthCode)
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", clientID)
	form.Set("code_verifier", verifier)
	return c.postOAuthForm(ctx, tokenEndpoint, form)
}

// StartDeviceAuthorization begins the device authorization grant.
func (c *Client) StartDeviceAuthorization(ctx context.Context, endpoint, clientID, deviceID string) (*DeviceAuthResponse, error) {
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("scope", DeviceScope(deviceID))
	resp, err := c.postFormRaw(ctx, endpoint, form)
	if err != nil {
		return nil, err
	}
	var out DeviceAuthResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("api: device authorization JSON: %w", err)
	}
	if out.Interval <= 0 {
		out.Interval = 5
	}
	return &out, nil
}

// PollDeviceToken polls the token endpoint until the device grant completes,
// the context is cancelled, or the device code expires.
func (c *Client) PollDeviceToken(ctx context.Context, tokenEndpoint, clientID, deviceCode string, interval time.Duration) (*TokenResponse, error) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	for {
		form := url.Values{}
		form.Set("grant_type", GrantDeviceCode)
		form.Set("device_code", deviceCode)
		form.Set("client_id", clientID)
		tok, err := c.postOAuthForm(ctx, tokenEndpoint, form)
		if err == nil {
			return tok, nil
		}
		var oe *OAuthError
		if !asOAuth(err, &oe) {
			return nil, err
		}
		switch oe.Code {
		case "authorization_pending":
			// wait
		case "slow_down":
			interval += 5 * time.Second
		default:
			return nil, err
		}
		c.mu.RLock()
		sleep := c.sleep
		c.mu.RUnlock()
		if err := sleep(ctx, interval); err != nil {
			return nil, err
		}
	}
}

// RefreshOAuth refreshes tokens with the refresh_token grant.
func (c *Client) RefreshOAuth(ctx context.Context, tokenEndpoint, clientID, refreshToken string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", GrantRefresh)
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", clientID)
	return c.postOAuthForm(ctx, tokenEndpoint, form)
}

// RevokeOAuth revokes an access or refresh token.
func (c *Client) RevokeOAuth(ctx context.Context, revocationEndpoint, clientID, token, hint string) error {
	form := url.Values{}
	form.Set("token", token)
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	if clientID != "" {
		form.Set("client_id", clientID)
	}
	resp, err := c.postFormRaw(ctx, revocationEndpoint, form)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusOK {
			return nil
		}
		return err
	}
	return nil
}

func (c *Client) postOAuthForm(ctx context.Context, endpoint string, form url.Values) (*TokenResponse, error) {
	resp, err := c.postFormRaw(ctx, endpoint, form)
	if err != nil {
		return nil, err
	}
	var out TokenResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("api: token JSON: %w", err)
	}
	if out.AccessToken == "" {
		return nil, fmt.Errorf("api: token response missing access_token")
	}
	return &out, nil
}

func (c *Client) postFormRaw(ctx context.Context, endpoint string, form url.Values) (*Response, error) {
	resp, err := c.Do(ctx, Request{
		Method:      http.MethodPost,
		AbsoluteURL: endpoint,
		RawBody:     []byte(form.Encode()),
		ContentType: "application/x-www-form-urlencoded",
	})
	if err != nil {
		return resp, oauthOrMatrix(resp, err)
	}
	return resp, nil
}

func oauthOrMatrix(resp *Response, err error) error {
	if resp != nil && looksLikeOAuthError(resp.Body) {
		return parseOAuthError(resp)
	}
	return err
}

func looksLikeOAuthError(body []byte) bool {
	var probe struct {
		Error   string `json:"error"`
		ErrCode string `json:"errcode"`
	}
	if json.Unmarshal(body, &probe) != nil {
		return false
	}
	return probe.Error != "" && probe.ErrCode == ""
}

func parseOAuthError(resp *Response) error {
	if resp == nil {
		return fmt.Errorf("api: oauth request failed")
	}
	var e OAuthError
	_ = json.Unmarshal(resp.Body, &e)
	e.StatusCode = resp.StatusCode
	if e.Code == "" {
		e.Code = "unknown"
	}
	return &e
}

func asOAuth(err error, dest **OAuthError) bool {
	if e, ok := err.(*OAuthError); ok {
		*dest = e
		return true
	}
	return false
}

func randomUnreserved(n int) (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i, v := range b {
		out[i] = alphabet[int(v)%len(alphabet)]
	}
	return string(out), nil
}

// NewOAuthState returns a random state value for the authorization request.
func NewOAuthState() (string, error) {
	return randomUnreserved(32)
}
