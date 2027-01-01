package matcha

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type registerFake struct {
	mu       sync.Mutex
	taken    map[string]bool
	token    string
	needTok  bool
	needTerm bool
	sessions map[string][]string
}

func newRegisterFake() *registerFake {
	return &registerFake{
		taken:    map[string]bool{"taken": true},
		token:    "reg-token",
		sessions: map[string][]string{},
	}
}

func (f *registerFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/_matrix/client/v3/register/available":
		name := r.URL.Query().Get("username")
		if f.taken[name] {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errcode":"M_USER_IN_USE","error":"taken"}`))
			return
		}
		if name == "bad name" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errcode":"M_INVALID_USERNAME","error":"bad"}`))
			return
		}
		_, _ = w.Write([]byte(`{"available":true}`))
	case r.URL.Path == "/_matrix/client/v1/register/m.login.registration_token/validity":
		ok := r.URL.Query().Get("token") == f.token
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": ok})
	case r.URL.Path == "/_matrix/client/v3/register/email/requestToken":
		_, _ = w.Write([]byte(`{"sid":"email-sid"}`))
	case r.URL.Path == "/_matrix/client/v3/register":
		f.handleRegister(w, body)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func (f *registerFake) handleRegister(w http.ResponseWriter, body []byte) {
	var req struct {
		Username string   `json:"username"`
		Password string   `json:"password"`
		Auth     *apiAuth `json:"auth"`
		Inhibit  bool     `json:"inhibit_login"`
		DeviceID string   `json:"device_id"`
	}
	_ = json.Unmarshal(body, &req)
	if f.taken[req.Username] {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errcode":"M_USER_IN_USE","error":"taken"}`))
		return
	}
	session := "reg-session"
	completed := f.sessions[session]
	stages := []string{"m.login.dummy"}
	if f.needTok {
		stages = []string{"m.login.registration_token", "m.login.dummy"}
	}
	if f.needTerm {
		stages = append([]string{"m.login.terms"}, stages...)
	}
	if req.Auth != nil {
		ok := false
		switch req.Auth.Type {
		case "m.login.dummy":
			ok = true
		case "m.login.registration_token":
			ok = req.Auth.Token == f.token
		case "m.login.terms":
			ok = true
		}
		if !ok || req.Auth.Session != session {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN","error":"bad auth","session":"reg-session","flows":[{"stages":["m.login.dummy"]}]}`))
			return
		}
		completed = append(completed, req.Auth.Type)
		f.sessions[session] = completed
	}
	if !flowComplete(stages, completed) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session":   session,
			"flows":     []map[string]any{{"stages": stages}},
			"completed": completed,
		})
		return
	}
	device := req.DeviceID
	if device == "" {
		device = "NEWDEV"
	}
	out := map[string]any{"user_id": "@" + req.Username + ":example.org"}
	if !req.Inhibit {
		out["access_token"] = "reg-access"
		out["device_id"] = device
	}
	_ = json.NewEncoder(w).Encode(out)
}

type apiAuth struct {
	Type    string `json:"type"`
	Session string `json:"session"`
	Token   string `json:"token"`
}

func flowComplete(stages, completed []string) bool {
	if len(completed) < len(stages) {
		return false
	}
	for i, s := range stages {
		if completed[i] != s {
			return false
		}
	}
	return true
}

func TestRegisterDummyUIA(t *testing.T) {
	fake := newRegisterFake()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c, err := New(Options{HomeserverURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	ok, err := c.UsernameAvailable(ctx, "alice")
	if err != nil || !ok {
		t.Fatalf("available = %v %v", ok, err)
	}
	_, err = c.UsernameAvailable(ctx, "taken")
	if err == nil {
		t.Fatal("expected taken")
	}
	if err := c.Register(ctx, RegisterOptions{Username: "alice", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	sess := c.Session()
	if sess.UserID != "@alice:example.org" || sess.AccessToken != "reg-access" || sess.DeviceID != "NEWDEV" {
		t.Fatalf("session = %+v", sess)
	}
}

func TestRegisterTokenAndTerms(t *testing.T) {
	fake := newRegisterFake()
	fake.needTok = true
	fake.needTerm = true
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c, err := New(Options{HomeserverURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	valid, err := c.RegistrationTokenValid(ctx, "reg-token")
	if err != nil || !valid {
		t.Fatalf("token valid = %v %v", valid, err)
	}
	err = c.Register(ctx, RegisterOptions{Username: "bob", Password: "secret"})
	var need *UIANeededError
	if err == nil || !asUIA(err, &need) {
		t.Fatalf("expected UIA, got %v", err)
	}
	if err := c.Register(ctx, RegisterOptions{
		Username:          "bob",
		Password:          "secret",
		RegistrationToken: "reg-token",
		AcceptTerms:       true,
	}); err != nil {
		t.Fatal(err)
	}
	if c.Session().UserID != "@bob:example.org" {
		t.Fatalf("user = %s", c.Session().UserID)
	}
}

func TestRegisterInhibitLogin(t *testing.T) {
	fake := newRegisterFake()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c, err := New(Options{HomeserverURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Register(context.Background(), RegisterOptions{
		Username:     "carol",
		Password:     "secret",
		InhibitLogin: true,
	}); err != nil {
		t.Fatal(err)
	}
	if c.Session().AccessToken != "" {
		t.Fatal("inhibit_login should not apply a session")
	}
}
