package matcha

import (
	"context"
	"fmt"

	"github.com/IMetZach/matcha/api"
)

// RegisterOptions configures legacy account registration.
type RegisterOptions struct {
	Username                 string
	Password                 string
	DeviceID                 string
	InitialDeviceDisplayName string
	Refresh                  bool
	// InhibitLogin registers the account without applying a session.
	InhibitLogin bool
	// RegistrationToken completes an m.login.registration_token stage.
	RegistrationToken string
	// AcceptTerms completes an m.login.terms stage.
	AcceptTerms bool
	// Auth, when set, is submitted on the first register request.
	Auth *api.AuthDict
}

// UsernameAvailable reports whether username can be registered. A taken or
// invalid name returns a typed Matrix error (M_USER_IN_USE, M_INVALID_USERNAME,
// or M_EXCLUSIVE).
func (c *Client) UsernameAvailable(ctx context.Context, username string) (bool, error) {
	out, err := c.api.UsernameAvailable(c.sessionCtx(ctx), username)
	if err != nil {
		return false, err
	}
	return out.Available, nil
}

// RegistrationTokenValid reports whether a registration token is valid now.
func (c *Client) RegistrationTokenValid(ctx context.Context, token string) (bool, error) {
	out, err := c.api.RegistrationTokenValid(c.sessionCtx(ctx), token)
	if err != nil {
		return false, err
	}
	return out.Valid, nil
}

// RequestRegisterEmailToken asks the homeserver to send a registration email.
func (c *Client) RequestRegisterEmailToken(ctx context.Context, email, clientSecret string, sendAttempt int) (*api.RequestTokenResponse, error) {
	return c.api.RequestRegisterEmailToken(c.sessionCtx(ctx), api.RequestTokenRequest{
		ClientSecret: clientSecret,
		Email:        email,
		SendAttempt:  sendAttempt,
	})
}

// RequestRegisterMSISDNToken asks the homeserver to send a registration SMS.
func (c *Client) RequestRegisterMSISDNToken(ctx context.Context, country, phone, clientSecret string, sendAttempt int) (*api.RequestTokenResponse, error) {
	return c.api.RequestRegisterMSISDNToken(c.sessionCtx(ctx), api.RequestTokenRequest{
		ClientSecret: clientSecret,
		Country:      country,
		PhoneNumber:  phone,
		SendAttempt:  sendAttempt,
	})
}

// SubmitThreePIDToken submits a validation token to a homeserver submit_url.
func (c *Client) SubmitThreePIDToken(ctx context.Context, submitURL, sid, clientSecret, token string) error {
	return c.api.SubmitThreePIDToken(c.sessionCtx(ctx), submitURL, api.SubmitTokenRequest{
		SID:          sid,
		ClientSecret: clientSecret,
		Token:        token,
	})
}

// Register creates a user account on the legacy /register endpoint, completing
// dummy, registration-token, and terms stages when they are the next UIA step.
// Other stages return UIANeededError so the host can continue. On success the
// client is logged in unless InhibitLogin is set.
func (c *Client) Register(ctx context.Context, opts RegisterOptions) error {
	ctx = c.sessionCtx(ctx)
	req := api.RegisterRequest{
		Username:                 opts.Username,
		Password:                 opts.Password,
		DeviceID:                 opts.DeviceID,
		InitialDeviceDisplayName: opts.InitialDeviceDisplayName,
		InhibitLogin:             opts.InhibitLogin,
		RefreshToken:             opts.Refresh,
		Auth:                     opts.Auth,
	}
	for attempt := 0; attempt < 8; attempt++ {
		resp, err := c.api.Register(ctx, req)
		if err == nil {
			out, decErr := api.DecodeRegister(resp)
			if decErr != nil {
				return decErr
			}
			if opts.InhibitLogin {
				return nil
			}
			if out.AccessToken == "" || out.DeviceID == "" {
				return fmt.Errorf("matcha: register response missing access token or device_id")
			}
			return c.applyLegacyLogin(&api.LoginResponse{
				UserID:       out.UserID,
				AccessToken:  out.AccessToken,
				DeviceID:     out.DeviceID,
				RefreshToken: out.RefreshToken,
				ExpiresInMS:  out.ExpiresInMS,
				HomeServer:   out.HomeServer,
			})
		}
		ch, uiaErr := uiaFromError(resp, err)
		if uiaErr != nil {
			return err
		}
		next, ok := nextRegisterAuth(ch, opts)
		if !ok {
			return &UIANeededError{Challenge: ch}
		}
		req.Auth = next
	}
	return fmt.Errorf("matcha: register UIA did not complete")
}

func nextRegisterAuth(ch *api.UIAChallenge, opts RegisterOptions) (*api.AuthDict, bool) {
	if ch == nil {
		return nil, false
	}
	stage := ch.NextStage()
	session := ch.Session
	switch stage {
	case api.AuthDummy:
		auth := api.DummyAuth(session)
		return &auth, true
	case api.AuthRegistrationToken:
		if opts.RegistrationToken == "" {
			return nil, false
		}
		auth := api.RegistrationTokenAuth(opts.RegistrationToken, session)
		return &auth, true
	case api.AuthTerms:
		if !opts.AcceptTerms {
			return nil, false
		}
		auth := api.TermsAuth(session)
		return &auth, true
	default:
		return nil, false
	}
}
