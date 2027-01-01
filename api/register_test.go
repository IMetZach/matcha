package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRegisterAndAvailability(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/register/available", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("username") != "alice" {
			t.Errorf("username = %q", r.URL.Query().Get("username"))
		}
		_, _ = w.Write([]byte(`{"available":true}`))
	})
	mux.HandleFunc("/_matrix/client/v1/register/m.login.registration_token/validity", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "tok" {
			t.Errorf("token = %q", r.URL.Query().Get("token"))
		}
		_, _ = w.Write([]byte(`{"valid":true}`))
	})
	mux.HandleFunc("/_matrix/client/v3/register", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("kind") != "user" {
			t.Errorf("kind = %q", r.URL.Query().Get("kind"))
		}
		var req RegisterRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		if req.Auth == nil {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"s1","flows":[{"stages":["m.login.dummy"]}]}`))
			return
		}
		if req.Auth.Type != AuthDummy || req.Auth.Session != "s1" {
			t.Errorf("auth = %+v", req.Auth)
		}
		_, _ = w.Write([]byte(`{"user_id":"@alice:example.org","access_token":"tok","device_id":"DEV"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	avail, err := c.UsernameAvailable(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !avail.Available {
		t.Fatal("expected available")
	}
	valid, err := c.RegistrationTokenValid(ctx, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if !valid.Valid {
		t.Fatal("expected valid token")
	}
	resp, err := c.Register(ctx, RegisterRequest{Username: "alice", Password: "secret"})
	if err == nil {
		t.Fatal("expected UIA")
	}
	ch, perr := ParseUIAChallenge(resp.StatusCode, resp.Body)
	if perr != nil {
		t.Fatal(perr)
	}
	auth := DummyAuth(ch.Session)
	resp, err = c.Register(ctx, RegisterRequest{Username: "alice", Password: "secret", Auth: &auth})
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeRegister(resp)
	if err != nil {
		t.Fatal(err)
	}
	if out.UserID != "@alice:example.org" || out.AccessToken != "tok" {
		t.Fatalf("register = %+v", out)
	}
}

func TestRequestRegisterEmailToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_matrix/client/v3/register/email/requestToken" {
			t.Errorf("path = %s", r.URL.Path)
		}
		var req RequestTokenRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Email != "a@example.org" || req.ClientSecret == "" || req.SendAttempt != 1 {
			t.Errorf("req = %+v", req)
		}
		_, _ = w.Write([]byte(`{"sid":"sid1","submit_url":"http://` + r.Host + `/submit"}`))
	}))
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.RequestRegisterEmailToken(context.Background(), RequestTokenRequest{
		ClientSecret: "abc",
		Email:        "a@example.org",
		SendAttempt:  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.SID != "sid1" {
		t.Fatalf("sid = %q", out.SID)
	}
}
