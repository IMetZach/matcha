package api

import (
	"fmt"
	"net/url"
)

const (
	SSOActionLogin    = "login"
	SSOActionRegister = "register"
)

// SSORedirectURL builds GET /_matrix/client/v3/login/sso/redirect.
// idpID may be empty to use the IdP-independent endpoint.
func SSORedirectURL(homeserver, redirectURL, idpID, action string) (string, error) {
	if redirectURL == "" {
		return "", fmt.Errorf("api: SSO redirectUrl is required")
	}
	base := trimSlash(homeserver) + "/_matrix/client/v3/login/sso/redirect"
	if idpID != "" {
		base += "/" + url.PathEscape(idpID)
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("redirectUrl", redirectURL)
	if action != "" {
		q.Set("action", action)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// LoginTokenFromRedirect extracts loginToken from an SSO callback URL.
func LoginTokenFromRedirect(callback string) (string, error) {
	u, err := url.Parse(callback)
	if err != nil {
		return "", err
	}
	if tok := u.Query().Get("loginToken"); tok != "" {
		return tok, nil
	}
	return "", fmt.Errorf("api: SSO callback missing loginToken")
}
