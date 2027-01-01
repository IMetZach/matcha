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
	"github.com/IMetZach/matcha/id"
)

type threePIDFake struct {
	mu       sync.Mutex
	pids     []api.ThreePID
	added    bool
	bound    bool
	deleted  bool
	invite   api.InviteThirdPartyRequest
	perm     json.RawMessage
	password string
}

func (f *threePIDFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer access" && r.URL.Path != "/_matrix/client/v3/account/3pid/email/requestToken" {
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
		_, _ = w.Write([]byte(`{"capabilities":{"m.3pid_changes":{"enabled":true}}}`))
	case r.URL.Path == "/_matrix/client/v3/account/3pid" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(api.ThreePIDList{ThreePIDs: f.pids})
	case r.URL.Path == "/_matrix/client/v3/account/3pid/email/requestToken":
		_, _ = w.Write([]byte(`{"sid":"add-sid"}`))
	case r.URL.Path == "/_matrix/client/v3/account/3pid/add":
		var req api.AddThreePIDRequest
		_ = json.Unmarshal(body, &req)
		ok := req.Auth != nil && req.Auth.Type == api.AuthPassword && req.Auth.Password == f.password && req.SID == "add-sid"
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"pid-session","flows":[{"stages":["m.login.password"]}]}`))
			return
		}
		f.added = true
		f.pids = append(f.pids, api.ThreePID{Medium: "email", Address: "a@example.org", AddedAt: 1, ValidatedAt: 1})
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/_matrix/client/v3/account/3pid/bind":
		var req api.BindThreePIDRequest
		_ = json.Unmarshal(body, &req)
		if req.IDServer == "" || req.SID == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errcode":"M_MISSING_PARAM"}`))
			return
		}
		f.bound = true
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/_matrix/client/v3/account/3pid/delete":
		f.deleted = true
		f.pids = nil
		_, _ = w.Write([]byte(`{"id_server_unbind_result":"success"}`))
	case r.URL.Path == "/_matrix/client/v3/account/3pid/unbind":
		_, _ = w.Write([]byte(`{"id_server_unbind_result":"no-support"}`))
	case r.URL.Path == "/_matrix/client/v3/user/@alice:example.org/account_data/"+accountInvitePermission:
		if r.Method == http.MethodPut {
			f.perm = append(json.RawMessage(nil), body...)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if len(f.perm) == 0 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
			return
		}
		_, _ = w.Write(f.perm)
	case r.URL.Path == "/_matrix/client/v3/rooms/!room:example.org/invite":
		_ = json.Unmarshal(body, &f.invite)
		if f.invite.Address == "blocked@example.org" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errcode":"M_INVITE_BLOCKED","error":"blocked"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func TestThreePIDAddBindDelete(t *testing.T) {
	fake := &threePIDFake{password: "secret"}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()

	tok, err := c.RequestAccountEmailToken(ctx, "a@example.org", "abc", 1)
	if err != nil {
		t.Fatal(err)
	}
	if tok.SID != "add-sid" {
		t.Fatalf("sid = %q", tok.SID)
	}
	err = c.AddThreePID(ctx, "abc", tok.SID, "")
	var need *UIANeededError
	if err == nil || !asUIA(err, &need) {
		t.Fatalf("expected UIA, got %v", err)
	}
	if err := c.AddThreePID(ctx, "abc", tok.SID, "secret"); err != nil {
		t.Fatal(err)
	}
	list, err := c.ListThreePIDs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Address != "a@example.org" {
		t.Fatalf("list = %+v", list)
	}
	if err := c.BindThreePID(ctx, api.BindThreePIDRequest{
		ClientSecret:  "abc",
		SID:           "add-sid",
		IDServer:      "id.example.org",
		IDAccessToken: "idtok",
	}); err != nil {
		t.Fatal(err)
	}
	out, err := c.UnbindThreePID(ctx, "email", "a@example.org", "id.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if out.IDServerUnbindResult != "no-support" {
		t.Fatalf("unbind = %q", out.IDServerUnbindResult)
	}
	del, err := c.DeleteThreePID(ctx, "email", "a@example.org", "")
	if err != nil {
		t.Fatal(err)
	}
	if del.IDServerUnbindResult != "success" {
		t.Fatalf("delete = %q", del.IDServerUnbindResult)
	}
}

func TestInvitePermissionAndThirdPartyInvite(t *testing.T) {
	fake := &threePIDFake{password: "secret"}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()

	cfg, err := c.GetInvitePermission(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultAction != "" {
		t.Fatalf("default = %q", cfg.DefaultAction)
	}
	if err := c.SetInvitePermission(ctx, "block"); err != nil {
		t.Fatal(err)
	}
	cfg, err = c.GetInvitePermission(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultAction != "block" {
		t.Fatalf("action = %q", cfg.DefaultAction)
	}
	if err := c.SetInvitePermission(ctx, ""); err != nil {
		t.Fatal(err)
	}

	if err := c.InviteThirdParty(ctx, id.RoomID("!room:example.org"), "id.example.org", "email", "bob@example.org", "idtok"); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	if fake.invite.Address != "bob@example.org" || fake.invite.Medium != "email" {
		t.Fatalf("invite = %+v", fake.invite)
	}
	fake.mu.Unlock()

	err = c.InviteThirdParty(ctx, id.RoomID("!room:example.org"), "id.example.org", "email", "blocked@example.org", "")
	if !api.IsCode(err, api.CodeInviteBlocked) {
		t.Fatalf("got %v, want M_INVITE_BLOCKED", err)
	}
}
