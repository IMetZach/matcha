package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestLoginAndWhoamiFixtures(t *testing.T) {
	loginBody, err := os.ReadFile(filepath.Join("testdata", "login.json"))
	if err != nil {
		t.Fatal(err)
	}
	flows, err := os.ReadFile(filepath.Join("testdata", "login_flows.json"))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write(flows)
			return
		}
		var req LoginRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode login: %v", err)
		}
		if req.Type != LoginPassword || req.Identifier == nil || req.Identifier.User != "cheeky_monkey" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN","error":"bad"}`))
			return
		}
		if req.DeviceID != "GHTYAJCE" {
			t.Errorf("device_id = %q", req.DeviceID)
		}
		_, _ = w.Write(loginBody)
	})
	mux.HandleFunc("/_matrix/client/v3/account/whoami", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer abc123" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN","error":"bad"}`))
			return
		}
		if r.URL.Query().Get("access_token") != "" {
			t.Error("token on query string")
		}
		_, _ = w.Write([]byte(`{"user_id":"@cheeky_monkey:matrix.org","device_id":"GHTYAJCE"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	gotFlows, err := c.GetLoginFlows(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !gotFlows.Has(LoginPassword) || gotFlows.SSO() == nil || !gotFlows.SSO().OAuthAwarePreferred {
		t.Fatalf("flows = %+v", gotFlows)
	}
	resp, err := c.LoginPassword(context.Background(), "cheeky_monkey", "ilovebananas", "GHTYAJCE", "Jungle Phone", true)
	if err != nil {
		t.Fatal(err)
	}
	if resp.DeviceID != "GHTYAJCE" || resp.RefreshToken != "def456" {
		t.Fatalf("login = %+v", resp)
	}
	c.SetAccessToken(resp.AccessToken)
	who, err := c.Whoami(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if who.UserID != "@cheeky_monkey:matrix.org" {
		t.Fatalf("whoami = %+v", who)
	}
}

func TestUIAChallenge(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("testdata", "uia_401.json"))
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ParseUIAChallenge(http.StatusUnauthorized, body)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Session != "xxxxxx" || ch.NextStage() != AuthPassword {
		t.Fatalf("challenge = %+v", ch)
	}
	auth := PasswordAuth("@alice:example.org", "secret", ch.Session)
	raw, err := json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) {
		t.Fatal("auth json")
	}
}

func TestSSOHelpers(t *testing.T) {
	u, err := SSORedirectURL("https://hs.example", "https://app.example/cb", "github", SSOActionLogin)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("redirectUrl") != "https://app.example/cb" || parsed.Query().Get("action") != "login" {
		t.Fatalf("url = %s", u)
	}
	tok, err := LoginTokenFromRedirect("https://app.example/cb?loginToken=sso-token")
	if err != nil {
		t.Fatal(err)
	}
	if tok != "sso-token" {
		t.Fatalf("token = %q", tok)
	}
}

func TestPKCEAndAuthURL(t *testing.T) {
	pkce, err := NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	if len(pkce.Verifier) < 43 || pkce.Method != PKCES256 || pkce.Challenge == "" {
		t.Fatalf("pkce = %+v", pkce)
	}
	meta := &AuthMetadata{AuthorizationEndpoint: "https://account.example.com/oauth2/auth"}
	u, err := AuthorizationURL(meta, "cid", "https://app.example.com/cb", "DEVICEID01", "state123", "", "", pkce)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(u)
	q := parsed.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("response_mode") != "fragment" {
		t.Fatalf("query = %v", q)
	}
	code, err := ParseAuthorizationCallback("https://app.example.com/cb#state=state123&code=abc", "state123")
	if err != nil {
		t.Fatal(err)
	}
	if code != "abc" {
		t.Fatalf("code = %q", code)
	}
}
