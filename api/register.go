package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

const (
	RegisterKindUser  = "user"
	RegisterKindGuest = "guest"
)

// RegisterRequest is the body of POST /_matrix/client/v3/register.
type RegisterRequest struct {
	Auth                     *AuthDict `json:"auth,omitempty"`
	Username                 string    `json:"username,omitempty"`
	Password                 string    `json:"password,omitempty"`
	DeviceID                 string    `json:"device_id,omitempty"`
	InitialDeviceDisplayName string    `json:"initial_device_display_name,omitempty"`
	InhibitLogin             bool      `json:"inhibit_login,omitempty"`
	RefreshToken             bool      `json:"refresh_token,omitempty"`
}

// RegisterResponse is the success body of POST /register.
type RegisterResponse struct {
	UserID       string `json:"user_id"`
	AccessToken  string `json:"access_token,omitempty"`
	DeviceID     string `json:"device_id,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresInMS  int64  `json:"expires_in_ms,omitempty"`
	HomeServer   string `json:"home_server,omitempty"`
}

// UsernameAvailableResponse is GET /register/available.
type UsernameAvailableResponse struct {
	Available bool `json:"available"`
}

// RegistrationTokenValidity is GET /register/m.login.registration_token/validity.
type RegistrationTokenValidity struct {
	Valid bool `json:"valid"`
}

// RequestTokenRequest is the body of a homeserver 3PID requestToken call.
// Identity Service lookups stay out of this client; omit id_server when the
// homeserver validates the identifier itself.
type RequestTokenRequest struct {
	ClientSecret  string `json:"client_secret"`
	Email         string `json:"email,omitempty"`
	Country       string `json:"country,omitempty"`
	PhoneNumber   string `json:"phone_number,omitempty"`
	IDServer      string `json:"id_server,omitempty"`
	IDAccessToken string `json:"id_access_token,omitempty"`
	NextLink      string `json:"next_link,omitempty"`
	SendAttempt   int    `json:"send_attempt"`
}

// RequestTokenResponse is the success body of a requestToken endpoint.
type RequestTokenResponse struct {
	SID       string `json:"sid"`
	SubmitURL string `json:"submit_url,omitempty"`
}

// SubmitTokenRequest is posted to a homeserver submit_url after the user
// enters the validation token.
type SubmitTokenRequest struct {
	SID          string `json:"sid"`
	ClientSecret string `json:"client_secret"`
	Token        string `json:"token"`
}

// Register posts POST /_matrix/client/v3/register. A 401 UIA challenge is
// returned as a Matrix error whose Extra body can be parsed with
// ParseUIAChallenge. Guest registration is not offered.
func (c *Client) Register(ctx context.Context, req RegisterRequest) (*Response, error) {
	return c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   "/_matrix/client/v3/register",
		Query:  url.Values{"kind": {RegisterKindUser}},
		Body:   req,
	})
}

// DecodeRegister unmarshals a successful register response.
func DecodeRegister(resp *Response) (*RegisterResponse, error) {
	if resp == nil {
		return nil, fmt.Errorf("api: empty register response")
	}
	var out RegisterResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("api: decode register: %w", err)
	}
	return &out, nil
}

// UsernameAvailable checks GET /_matrix/client/v3/register/available.
func (c *Client) UsernameAvailable(ctx context.Context, username string) (*UsernameAvailableResponse, error) {
	var out UsernameAvailableResponse
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v3/register/available",
		Query:  url.Values{"username": {username}},
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// RegistrationTokenValid checks a registration token at a point in time.
func (c *Client) RegistrationTokenValid(ctx context.Context, token string) (*RegistrationTokenValidity, error) {
	var out RegistrationTokenValidity
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v1/register/m.login.registration_token/validity",
		Query:  url.Values{"token": {token}},
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// RequestRegisterEmailToken asks the homeserver to validate an email for registration.
func (c *Client) RequestRegisterEmailToken(ctx context.Context, req RequestTokenRequest) (*RequestTokenResponse, error) {
	return c.requestToken(ctx, "/_matrix/client/v3/register/email/requestToken", req)
}

// RequestRegisterMSISDNToken asks the homeserver to validate a phone number for registration.
func (c *Client) RequestRegisterMSISDNToken(ctx context.Context, req RequestTokenRequest) (*RequestTokenResponse, error) {
	return c.requestToken(ctx, "/_matrix/client/v3/register/msisdn/requestToken", req)
}

func (c *Client) requestToken(ctx context.Context, path string, req RequestTokenRequest) (*RequestTokenResponse, error) {
	var out RequestTokenResponse
	if err := c.PostJSON(ctx, path, false, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SubmitThreePIDToken posts a validation token to a homeserver submit_url.
// The Matrix access token is not sent.
func (c *Client) SubmitThreePIDToken(ctx context.Context, submitURL string, req SubmitTokenRequest) error {
	if submitURL == "" {
		return fmt.Errorf("api: submit_url is required")
	}
	u, err := url.Parse(submitURL)
	if err != nil {
		return fmt.Errorf("api: submit_url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("api: submit_url must be http or https")
	}
	_, err = c.Do(ctx, Request{
		Method:      http.MethodPost,
		AbsoluteURL: submitURL,
		Body:        req,
	})
	return err
}

// NewClientSecret returns a 3PID client_secret of the allowed character set.
func NewClientSecret() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
