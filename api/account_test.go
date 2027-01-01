package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestChangePasswordAndDeactivateAPI(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/account/password", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access" {
			t.Errorf("missing bearer")
		}
		var req ChangePasswordRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Auth == nil {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"s","flows":[{"stages":["m.login.password"]}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("/_matrix/client/v3/account/deactivate", func(w http.ResponseWriter, r *http.Request) {
		var req DeactivateRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if !req.Erase {
			t.Error("erase")
		}
		_, _ = w.Write([]byte(`{"id_server_unbind_result":"no-support"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.SetAccessToken("access")
	ctx := context.Background()
	resp, err := c.ChangePassword(ctx, ChangePasswordRequest{NewPassword: "n"}, true)
	if err == nil {
		t.Fatal("expected UIA")
	}
	if _, err := ParseUIAChallenge(resp.StatusCode, resp.Body); err != nil {
		t.Fatal(err)
	}
	auth := PasswordAuth("@alice:example.org", "old", "s")
	if _, err := c.ChangePassword(ctx, ChangePasswordRequest{NewPassword: "n", Auth: &auth}, true); err != nil {
		t.Fatal(err)
	}
	resp, err = c.Deactivate(ctx, DeactivateRequest{Erase: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeDeactivate(resp)
	if err != nil {
		t.Fatal(err)
	}
	if out.IDServerUnbindResult != "no-support" {
		t.Fatalf("unbind = %q", out.IDServerUnbindResult)
	}
}
