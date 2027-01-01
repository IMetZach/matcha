package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGetLoginTokenAndOpenIDAPI(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v1/login/get_token", func(w http.ResponseWriter, r *http.Request) {
		var req GetLoginTokenRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Auth == nil {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"s","flows":[{"stages":["m.login.password"]}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"login_token":"abc","expires_in_ms":1000}`))
	})
	mux.HandleFunc("/_matrix/client/v3/user/@alice:example.org/openid/request_token", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"t","token_type":"Bearer","matrix_server_name":"example.org","expires_in":60}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.SetAccessToken("access")
	ctx := context.Background()
	resp, err := c.GetLoginToken(ctx, nil)
	if err == nil {
		t.Fatal("expected UIA")
	}
	if _, err := ParseUIAChallenge(resp.StatusCode, resp.Body); err != nil {
		t.Fatal(err)
	}
	auth := PasswordAuth("@alice:example.org", "secret", "s")
	resp, err = c.GetLoginToken(ctx, &auth)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := DecodeLoginToken(resp)
	if err != nil {
		t.Fatal(err)
	}
	if tok.LoginToken != "abc" {
		t.Fatalf("token = %q", tok.LoginToken)
	}
	oidc, err := c.RequestOpenIDToken(ctx, "@alice:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if oidc.AccessToken != "t" || oidc.ExpiresIn != 60 {
		t.Fatalf("openid = %+v", oidc)
	}
}
