package api

import (
	"encoding/json"
	"fmt"
)

const (
	AuthPassword          = "m.login.password"
	AuthSSO               = "m.login.sso"
	AuthDummy             = "m.login.dummy"
	AuthOAuthUIA          = "m.oauth"
	AuthRecaptcha         = "m.login.recaptcha"
	AuthEmailIdentity     = "m.login.email.identity"
	AuthMSISDN            = "m.login.msisdn"
	AuthRegistrationToken = "m.login.registration_token"
	AuthTerms             = "m.login.terms"
)

// ThreePIDCreds is the session used by email and MSISDN UIA stages and by
// homeserver 3PID bind. Identity Service lookups stay with the host.
type ThreePIDCreds struct {
	SID           string `json:"sid"`
	ClientSecret  string `json:"client_secret"`
	IDServer      string `json:"id_server,omitempty"`
	IDAccessToken string `json:"id_access_token,omitempty"`
}

// UIAFlow is one user-interactive authentication flow.
type UIAFlow struct {
	Stages []string `json:"stages"`
}

// UIAChallenge is an HTTP 401 user-interactive authentication body.
type UIAChallenge struct {
	Flows     []UIAFlow                  `json:"flows"`
	Params    map[string]json.RawMessage `json:"params,omitempty"`
	Session   string                     `json:"session,omitempty"`
	Completed []string                   `json:"completed,omitempty"`
	ErrCode   string                     `json:"errcode,omitempty"`
	Error     string                     `json:"error,omitempty"`
}

// AuthDict is the auth object submitted on a UIA retry.
type AuthDict struct {
	Type       string          `json:"type,omitempty"`
	Session    string          `json:"session,omitempty"`
	Identifier *UserIdentifier `json:"identifier,omitempty"`
	Password   string          `json:"password,omitempty"`
	Extra      map[string]any  `json:"-"`
}

func (a AuthDict) MarshalJSON() ([]byte, error) {
	m := map[string]any{}
	if a.Type != "" {
		m["type"] = a.Type
	}
	if a.Session != "" {
		m["session"] = a.Session
	}
	if a.Identifier != nil {
		m["identifier"] = a.Identifier
	}
	if a.Password != "" {
		m["password"] = a.Password
	}
	for k, v := range a.Extra {
		m[k] = v
	}
	return json.Marshal(m)
}

// ParseUIAChallenge parses a UIA 401 body. It returns an error if the body
// is a standard Matrix error without flows.
func ParseUIAChallenge(status int, body []byte) (*UIAChallenge, error) {
	var ch UIAChallenge
	if err := json.Unmarshal(body, &ch); err != nil {
		return nil, fmt.Errorf("api: UIA JSON: %w", err)
	}
	if len(ch.Flows) == 0 {
		return nil, parseErrorBody(status, body, 0)
	}
	return &ch, nil
}

// HasStage reports whether any offered flow includes stage.
func (c *UIAChallenge) HasStage(stage string) bool {
	if c == nil {
		return false
	}
	for _, f := range c.Flows {
		for _, s := range f.Stages {
			if s == stage {
				return true
			}
		}
	}
	return false
}

// NextStage returns the next incomplete stage of the first flow the client
// can complete using known stages. Unknown stages are still returned so the
// caller can use the fallback page.
func (c *UIAChallenge) NextStage() string {
	if c == nil {
		return ""
	}
	done := map[string]bool{}
	for _, s := range c.Completed {
		done[s] = true
	}
	for _, f := range c.Flows {
		for _, s := range f.Stages {
			if !done[s] {
				return s
			}
		}
	}
	return ""
}

// PasswordAuth builds an m.login.password auth dict.
func PasswordAuth(user, password, session string) AuthDict {
	return AuthDict{
		Type:    AuthPassword,
		Session: session,
		Identifier: &UserIdentifier{
			Type: IDUser,
			User: user,
		},
		Password: password,
	}
}

// SessionAuth retries a UIA request after an out-of-band stage, sending
// only the session identifier.
func SessionAuth(session string) AuthDict {
	return AuthDict{Session: session}
}

// DummyAuth builds an m.login.dummy auth dict.
func DummyAuth(session string) AuthDict {
	return AuthDict{Type: AuthDummy, Session: session}
}

// RegistrationTokenAuth builds an m.login.registration_token auth dict.
func RegistrationTokenAuth(token, session string) AuthDict {
	return AuthDict{
		Type:    AuthRegistrationToken,
		Session: session,
		Extra:   map[string]any{"token": token},
	}
}

// TermsAuth builds an m.login.terms auth dict.
func TermsAuth(session string) AuthDict {
	return AuthDict{Type: AuthTerms, Session: session}
}

// RecaptchaAuth builds an m.login.recaptcha auth dict.
func RecaptchaAuth(response, session string) AuthDict {
	return AuthDict{
		Type:    AuthRecaptcha,
		Session: session,
		Extra:   map[string]any{"response": response},
	}
}

// EmailIdentityAuth builds an m.login.email.identity auth dict.
func EmailIdentityAuth(creds ThreePIDCreds, session string) AuthDict {
	return AuthDict{
		Type:    AuthEmailIdentity,
		Session: session,
		Extra:   map[string]any{"threepid_creds": creds},
	}
}

// MSISDNAuth builds an m.login.msisdn auth dict.
func MSISDNAuth(creds ThreePIDCreds, session string) AuthDict {
	return AuthDict{
		Type:    AuthMSISDN,
		Session: session,
		Extra:   map[string]any{"threepid_creds": creds},
	}
}

// FallbackURL returns the UIA fallback page for an unknown auth type.
func FallbackURL(homeserver, authType, session string) string {
	return fmt.Sprintf("%s/_matrix/client/v3/auth/%s/fallback/web?session=%s",
		trimSlash(homeserver), authType, session)
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
