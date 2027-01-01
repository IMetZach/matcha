package matcha

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/IMetZach/matcha/api"
)

type accountMgmtFake struct {
	mu           sync.Mutex
	password     string
	needUIA      bool
	deactivated  bool
	erase        bool
	logoutOthers *bool
}

func (f *accountMgmtFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/_matrix/client/v3/account/password":
		f.handlePassword(w, body)
	case "/_matrix/client/v3/account/password/email/requestToken":
		_, _ = w.Write([]byte(`{"sid":"pw-sid"}`))
	case "/_matrix/client/v3/account/deactivate":
		f.handleDeactivate(w, body)
	case "/_matrix/client/v3/account/whoami":
		_, _ = w.Write([]byte(`{"user_id":"@alice:example.org","device_id":"DEV"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func (f *accountMgmtFake) handlePassword(w http.ResponseWriter, body []byte) {
	var req api.ChangePasswordRequest
	_ = json.Unmarshal(body, &req)
	if f.needUIA {
		ok := req.Auth != nil && req.Auth.Type == api.AuthPassword && req.Auth.Password == f.password && req.Auth.Session == "pw-session"
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"pw-session","flows":[{"stages":["m.login.password"]}]}`))
			return
		}
	}
	if req.NewPassword == "weak" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errcode":"M_WEAK_PASSWORD","error":"weak"}`))
		return
	}
	f.password = req.NewPassword
	f.logoutOthers = req.LogoutDevices
	_, _ = w.Write([]byte(`{}`))
}

func (f *accountMgmtFake) handleDeactivate(w http.ResponseWriter, body []byte) {
	var req api.DeactivateRequest
	_ = json.Unmarshal(body, &req)
	if f.needUIA {
		ok := req.Auth != nil && req.Auth.Type == api.AuthPassword && req.Auth.Password == f.password && req.Auth.Session == "deact-session"
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"deact-session","flows":[{"stages":["m.login.password"]}]}`))
			return
		}
	}
	f.deactivated = true
	f.erase = req.Erase
	_, _ = w.Write([]byte(`{"id_server_unbind_result":"success"}`))
}

func TestChangePasswordUIA(t *testing.T) {
	fake := &accountMgmtFake{password: "secret", needUIA: true}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()

	err := c.ChangePassword(ctx, ChangePasswordOptions{NewPassword: "next-secret"})
	var need *UIANeededError
	if err == nil || !asUIA(err, &need) {
		t.Fatalf("expected UIA, got %v", err)
	}
	logout := false
	if err := c.ChangePassword(ctx, ChangePasswordOptions{
		NewPassword:     "next-secret",
		CurrentPassword: "secret",
		LogoutDevices:   &logout,
	}); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	if fake.password != "next-secret" {
		t.Fatalf("password = %q", fake.password)
	}
	if fake.logoutOthers == nil || *fake.logoutOthers {
		t.Fatal("expected logout_devices false")
	}
	fake.mu.Unlock()
}

func TestDeactivateClearsSessionAndCrypto(t *testing.T) {
	fake := &accountMgmtFake{password: "secret", needUIA: true}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()
	if _, err := c.Account(ctx); err != nil {
		t.Fatal(err)
	}
	out, err := c.Deactivate(ctx, DeactivateOptions{Password: "secret", Erase: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.IDServerUnbindResult != "success" {
		t.Fatalf("unbind = %q", out.IDServerUnbindResult)
	}
	if c.Session().AccessToken != "" {
		t.Fatal("session kept after deactivate")
	}
	acct, err := c.CryptoStore().Account(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if acct != nil {
		t.Fatal("crypto store kept after deactivate")
	}
	fake.mu.Lock()
	if !fake.deactivated || !fake.erase {
		t.Fatal("deactivate flags")
	}
	fake.mu.Unlock()
}

func TestOAuthChangePasswordRejected(t *testing.T) {
	c, err := New(Options{HomeserverURL: "http://127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Restore(Session{
		UserID:      "@alice:example.org",
		DeviceID:    "DEV",
		AccessToken: "access",
		AuthAPI:     AuthOAuth,
	}); err != nil {
		t.Fatal(err)
	}
	err = c.ChangePassword(context.Background(), ChangePasswordOptions{NewPassword: "x", CurrentPassword: "y"})
	if _, ok := err.(*OAuthAccountError); !ok {
		t.Fatalf("err = %T %v", err, err)
	}
}

func TestUserLockedAndSuspended(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/_matrix/client/v3/account/whoami":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_USER_LOCKED","error":"locked","soft_logout":true}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errcode":"M_USER_SUSPENDED","error":"suspended"}`))
		}
	}))
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()
	if _, err := c.Account(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := c.Whoami(ctx)
	if !IsUserLocked(err) {
		t.Fatalf("got %v, want M_USER_LOCKED", err)
	}
	var ae *api.Error
	if !api.AsError(err, &ae) || !ae.SoftLogout {
		t.Fatal("locked error should carry soft_logout")
	}
	if c.Session().AccessToken == "" {
		t.Fatal("lock cleared the session")
	}
	acct, err := c.CryptoStore().Account(ctx)
	if err != nil || acct == nil {
		t.Fatal("lock cleared the crypto store")
	}
	_, err = c.Capabilities(ctx)
	if !IsUserSuspended(err) {
		t.Fatalf("got %v, want M_USER_SUSPENDED", err)
	}
}

func TestPasswordEmailToken(t *testing.T) {
	fake := &accountMgmtFake{password: "secret"}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	out, err := c.RequestPasswordEmailToken(context.Background(), "a@example.org", "abc", 1)
	if err != nil {
		t.Fatal(err)
	}
	if out.SID != "pw-sid" {
		t.Fatalf("sid = %q", out.SID)
	}
}
