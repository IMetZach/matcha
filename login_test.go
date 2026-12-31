package matcha

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/IMetZach/matcha/api"
)

type fakeHS struct {
	mu            sync.Mutex
	password      string
	access        string
	refresh       string
	device        string
	user          string
	loggedOut     bool
	oauthAccess   string
	oauthRefresh  string
	oauthClient   string
	pendingDevice bool
	codes         map[string]string
}

func newFakeHS() *fakeHS {
	return &fakeHS{
		password: "secret",
		user:     "@alice:example.org",
		device:   "DEVICEONE",
		codes:    map[string]string{},
	}
}

func (f *fakeHS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/_matrix/client/versions":
		_ = json.NewEncoder(w).Encode(map[string]any{"versions": []string{"v1.20"}})
	case r.URL.Path == "/_matrix/client/v3/login" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{
			"flows": []map[string]any{
				{"type": "m.login.password"},
				{"type": "m.login.sso"},
				{"type": "m.login.token"},
			},
		})
	case r.URL.Path == "/_matrix/client/v3/login" && r.Method == http.MethodPost:
		f.handleLogin(w, r)
	case r.URL.Path == "/_matrix/client/v3/refresh":
		f.handleRefresh(w, r)
	case r.URL.Path == "/_matrix/client/v3/account/whoami":
		f.handleWhoami(w, r)
	case r.URL.Path == "/_matrix/client/v3/logout" || r.URL.Path == "/_matrix/client/v3/logout/all":
		f.mu.Lock()
		f.loggedOut = true
		f.access = ""
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/_matrix/client/v3/capabilities":
		_, _ = w.Write([]byte(`{"capabilities":{"m.change_password":{"enabled":true}}}`))
	case r.URL.Path == "/_matrix/client/v1/auth_metadata":
		base := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                           base + "/",
			"authorization_endpoint":           base + "/oauth2/auth",
			"token_endpoint":                   base + "/oauth2/token",
			"registration_endpoint":            base + "/oauth2/register",
			"revocation_endpoint":              base + "/oauth2/revoke",
			"device_authorization_endpoint":    base + "/oauth2/device",
			"response_types_supported":         []string{"code"},
			"response_modes_supported":         []string{"query", "fragment"},
			"grant_types_supported":            []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"},
			"code_challenge_methods_supported": []string{"S256"},
			"account_management_uri":           base + "/account",
		})
	case r.URL.Path == "/oauth2/register":
		f.mu.Lock()
		f.oauthClient = "client-1"
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":  "client-1",
			"client_uri": "https://example.com/",
		})
	case r.URL.Path == "/oauth2/token":
		f.handleToken(w, r)
	case r.URL.Path == "/oauth2/device":
		f.mu.Lock()
		f.pendingDevice = true
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code":               "devcode",
			"user_code":                 "ABCD-EFGH",
			"verification_uri":          "http://" + r.Host + "/link",
			"verification_uri_complete": "http://" + r.Host + "/link?user_code=ABCD-EFGH",
			"expires_in":                600,
			"interval":                  1,
		})
	case r.URL.Path == "/oauth2/revoke":
		f.mu.Lock()
		f.oauthAccess = ""
		f.oauthRefresh = ""
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	case r.URL.Path == "/_matrix/client/v3/login/sso/redirect":
		http.Redirect(w, r, r.URL.Query().Get("redirectUrl")+"?loginToken=sso-login", http.StatusFound)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED","error":"not found"}`))
	}
}

func (f *fakeHS) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req api.LoginRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	f.mu.Lock()
	defer f.mu.Unlock()
	ok := false
	switch req.Type {
	case api.LoginPassword:
		ok = req.Password == f.password && req.Identifier != nil
	case api.LoginToken:
		ok = req.Token == "sso-login"
	}
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN","error":"denied"}`))
		return
	}
	device := req.DeviceID
	if device == "" {
		device = f.device
	}
	f.access = "legacy-access"
	f.refresh = "legacy-refresh"
	f.device = device
	f.loggedOut = false
	_ = json.NewEncoder(w).Encode(map[string]any{
		"user_id":       f.user,
		"access_token":  f.access,
		"device_id":     device,
		"refresh_token": f.refresh,
		"expires_in_ms": 1000,
	})
}

func (f *fakeHS) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var body map[string]string
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if body["refresh_token"] != f.refresh {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN","error":"bad refresh","soft_logout":true}`))
		return
	}
	f.access = "legacy-access-2"
	f.refresh = "legacy-refresh-2"
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  f.access,
		"refresh_token": f.refresh,
		"expires_in_ms": 1000,
	})
}

func (f *fakeHS) handleWhoami(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	f.mu.Lock()
	defer f.mu.Unlock()
	wantLegacy := "Bearer " + f.access
	wantOAuth := "Bearer " + f.oauthAccess
	if auth != wantLegacy && auth != wantOAuth {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN","error":"nope"}`))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"user_id":   f.user,
		"device_id": f.device,
	})
}

func (f *fakeHS) handleToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	grant := r.Form.Get("grant_type")
	f.mu.Lock()
	defer f.mu.Unlock()
	switch grant {
	case "authorization_code":
		if r.Form.Get("code") == "" || r.Form.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
			return
		}
		f.oauthAccess = "oauth-access"
		f.oauthRefresh = "oauth-refresh"
		f.device = f.codes["device"]
		writeOAuthToken(w, f.oauthAccess, f.oauthRefresh, f.device)
	case "refresh_token":
		if r.Form.Get("refresh_token") != f.oauthRefresh {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		f.oauthAccess = "oauth-access-2"
		f.oauthRefresh = "oauth-refresh-2"
		writeOAuthToken(w, f.oauthAccess, f.oauthRefresh, f.device)
	case "urn:ietf:params:oauth:grant-type:device_code":
		if f.pendingDevice {
			f.pendingDevice = false
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
			return
		}
		f.oauthAccess = "oauth-device-access"
		f.oauthRefresh = "oauth-device-refresh"
		writeOAuthToken(w, f.oauthAccess, f.oauthRefresh, f.device)
	default:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"unsupported_grant_type"}`))
	}
}

func writeOAuthToken(w http.ResponseWriter, access, refresh, device string) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    299,
		"refresh_token": refresh,
		"scope":         "urn:matrix:client:api:* urn:matrix:client:device:" + device,
	})
}

func TestPasswordLoginRefreshWhoamiLogout(t *testing.T) {
	hs := newFakeHS()
	srv := httptest.NewServer(hs)
	defer srv.Close()

	c, err := New(Options{HomeserverURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if err := c.LoginPassword(context.Background(), "alice", "secret", LoginOptions{
		DeviceID: "DEVICEONE",
		Refresh:  true,
	}); err != nil {
		t.Fatal(err)
	}
	sess := c.Session()
	if sess.DeviceID != "DEVICEONE" || sess.AuthAPI != AuthLegacy || sess.RefreshToken == "" {
		t.Fatalf("session = %+v", sess)
	}
	who, err := c.Whoami(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if who.UserID != "@alice:example.org" {
		t.Fatalf("whoami = %+v", who)
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.Session().AccessToken != "legacy-access-2" {
		t.Fatalf("refreshed token = %q", c.Session().AccessToken)
	}
	if _, err := c.Capabilities(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.Session().AccessToken != "" {
		t.Fatal("session should be cleared")
	}
}

func TestSSOLoginAgainstFake(t *testing.T) {
	hs := newFakeHS()
	srv := httptest.NewServer(hs)
	defer srv.Close()
	c, err := New(Options{HomeserverURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	redirect, err := c.SSORedirectURL(srv.URL+"/callback", "", api.SSOActionLogin)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(redirect)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	tok, err := api.LoginTokenFromRedirect(loc)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.LoginToken(context.Background(), tok, LoginOptions{DeviceID: "SSODEVICE", Refresh: true}); err != nil {
		t.Fatal(err)
	}
	if c.Session().DeviceID != "SSODEVICE" {
		t.Fatalf("device = %s", c.Session().DeviceID)
	}
}

func TestOAuthCodePKCEAndRefresh(t *testing.T) {
	hs := newFakeHS()
	srv := httptest.NewServer(hs)
	defer srv.Close()
	c, err := New(Options{HomeserverURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	reg, err := c.RegisterOAuthClient(context.Background(), api.ClientMetadata{
		ClientName:      "Matcha Test",
		ClientURI:       "https://example.com/",
		RedirectURIs:    []string{"https://example.com/cb"},
		ApplicationType: "web",
	})
	if err != nil {
		t.Fatal(err)
	}
	login, err := c.BeginOAuthLogin(context.Background(), reg.ClientID, "https://example.com/cb", "OAUTHDEV01", "")
	if err != nil {
		t.Fatal(err)
	}
	hs.mu.Lock()
	hs.codes["device"] = login.DeviceID
	hs.mu.Unlock()

	cb := "https://example.com/cb#state=" + url.QueryEscape(login.State) + "&code=auth-code"
	if err := c.FinishOAuthLogin(context.Background(), login, cb); err != nil {
		t.Fatal(err)
	}
	if c.Session().AuthAPI != AuthOAuth || c.Session().UserID != "@alice:example.org" {
		t.Fatalf("session = %+v", c.Session())
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.Session().AccessToken != "oauth-access-2" {
		t.Fatalf("token = %q", c.Session().AccessToken)
	}
	if err := c.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestOAuthDeviceLogin(t *testing.T) {
	hs := newFakeHS()
	srv := httptest.NewServer(hs)
	defer srv.Close()
	c, err := New(Options{HomeserverURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.API().SetSleep(func(ctx context.Context, d time.Duration) error { return nil })

	reg, err := c.RegisterOAuthClient(context.Background(), api.ClientMetadata{
		ClientURI:       "https://example.com/",
		ApplicationType: "native",
	})
	if err != nil {
		t.Fatal(err)
	}
	login, err := c.BeginDeviceLogin(context.Background(), reg.ClientID, "DEVDEVICE1")
	if err != nil {
		t.Fatal(err)
	}
	if login.Start.UserCode == "" {
		t.Fatal("missing user_code")
	}
	hs.mu.Lock()
	hs.device = "DEVDEVICE1"
	hs.mu.Unlock()
	if err := c.FinishDeviceLogin(context.Background(), login); err != nil {
		t.Fatal(err)
	}
	if c.Session().AccessToken != "oauth-device-access" {
		t.Fatalf("token = %q", c.Session().AccessToken)
	}
}

func TestSoftLogoutDistinguishable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN","error":"expired","soft_logout":true}`))
	}))
	defer srv.Close()
	c, err := New(Options{HomeserverURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Restore(Session{AccessToken: "old", HomeserverURL: srv.URL, AuthAPI: AuthLegacy}); err != nil {
		t.Fatal(err)
	}
	_, err = c.Whoami(context.Background())
	if !IsSoftLogout(err) {
		t.Fatalf("got %v, want soft logout", err)
	}
}
