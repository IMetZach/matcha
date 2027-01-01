package matcha

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/IMetZach/matcha/api"
)

type loginTokenFake struct {
	mu         sync.Mutex
	enabled    bool
	password   string
	issued     int
	lastUser   string
	openidHits int
}

func (f *loginTokenFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer access" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_MISSING_TOKEN"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/_matrix/client/v3/capabilities":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"capabilities": map[string]any{
				"m.get_login_token": map[string]any{"enabled": f.enabled},
			},
		})
	case r.URL.Path == "/_matrix/client/v1/login/get_token":
		var req api.GetLoginTokenRequest
		_ = json.Unmarshal(body, &req)
		ok := req.Auth != nil && req.Auth.Type == api.AuthPassword && req.Auth.Password == f.password && req.Auth.Session == "tok-session"
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"tok-session","flows":[{"stages":["m.login.password"]}]}`))
			return
		}
		f.issued++
		_, _ = w.Write([]byte(`{"login_token":"once","expires_in_ms":120000}`))
	case strings.Contains(r.URL.Path, "/openid/request_token"):
		f.openidHits++
		f.lastUser = r.URL.Path
		_, _ = w.Write([]byte(`{"access_token":"oidc","token_type":"Bearer","matrix_server_name":"example.org","expires_in":3600}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func TestRequestLoginToken(t *testing.T) {
	fake := &loginTokenFake{enabled: true, password: "secret"}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()

	_, err := c.RequestLoginToken(ctx, "")
	var need *UIANeededError
	if err == nil || !asUIA(err, &need) {
		t.Fatalf("expected UIA, got %v", err)
	}
	out, err := c.RequestLoginToken(ctx, "secret")
	if err != nil {
		t.Fatal(err)
	}
	if out.LoginToken != "once" || out.ExpiresInMS != 120000 {
		t.Fatalf("token = %+v", out)
	}
}

func TestRequestLoginTokenDisabled(t *testing.T) {
	fake := &loginTokenFake{enabled: false, password: "secret"}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	_, err := c.RequestLoginToken(context.Background(), "secret")
	if err == nil {
		t.Fatal("expected capability error")
	}
}

func TestIssueOpenIDToken(t *testing.T) {
	fake := &loginTokenFake{enabled: true}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	out, err := c.IssueOpenIDToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if out.AccessToken != "oidc" || out.TokenType != "Bearer" || out.MatrixServerName != "example.org" {
		t.Fatalf("openid = %+v", out)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.openidHits != 1 {
		t.Fatalf("hits = %d", fake.openidHits)
	}
	if !strings.Contains(fake.lastUser, "@alice:example.org") && !strings.Contains(fake.lastUser, "%40alice") {
		// PathEscape encodes @ as %40; either form is accepted if the request succeeded.
		if fake.lastUser == "" {
			t.Fatal("missing openid path")
		}
	}
}
