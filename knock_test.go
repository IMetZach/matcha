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
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

type knockFake struct {
	mu         sync.Mutex
	version    string
	joinRule   string
	allow      []api.JoinRuleAllow
	knocked    bool
	joined     bool
	lastKnock  string
	lastJoin   string
	lastVia    []string
	lastReason string
	denyKnock  bool
}

func (f *knockFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/knock/"):
		f.lastKnock = strings.TrimPrefix(r.URL.Path, "/_matrix/client/v3/knock/")
		f.lastVia = r.URL.Query()["via"]
		var req map[string]string
		_ = json.Unmarshal(body, &req)
		f.lastReason = req["reason"]
		if f.denyKnock || (f.joinRule != event.JoinRuleKnock && f.joinRule != event.JoinRuleKnockRestricted) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN","error":"knock not allowed"}`))
			return
		}
		if f.version != "" && roomVersionAtLeast(f.version, 7) == false {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN","error":"room version does not support knock"}`))
			return
		}
		f.knocked = true
		_ = json.NewEncoder(w).Encode(map[string]string{"room_id": "!knock:example.org"})
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/join/"):
		f.lastJoin = strings.TrimPrefix(r.URL.Path, "/_matrix/client/v3/join/")
		f.lastVia = r.URL.Query()["via"]
		var req map[string]string
		_ = json.Unmarshal(body, &req)
		f.lastReason = req["reason"]
		if f.joinRule == event.JoinRuleRestricted || f.joinRule == event.JoinRuleKnockRestricted {
			if f.version != "" && !roomVersionAtLeast(f.version, 8) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN","error":"restricted join unsupported"}`))
				return
			}
			if len(f.allow) == 0 {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN","error":"restricted"}`))
				return
			}
		}
		f.joined = true
		_ = json.NewEncoder(w).Encode(map[string]string{"room_id": "!restricted:example.org"})
	case strings.Contains(r.URL.Path, "/state/"+event.TypeJoinRules):
		if r.Method == http.MethodPut {
			var content api.JoinRulesContent
			_ = json.Unmarshal(body, &content)
			f.joinRule = content.JoinRule
			f.allow = content.Allow
			_ = json.NewEncoder(w).Encode(map[string]string{"event_id": "$jr:example.org"})
			return
		}
		_ = json.NewEncoder(w).Encode(api.JoinRulesContent{JoinRule: f.joinRule, Allow: f.allow})
	case strings.HasSuffix(r.URL.Path, "/leave"):
		f.knocked = false
		f.joined = false
		_, _ = w.Write([]byte(`{}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func TestKnockRoomVersion7(t *testing.T) {
	fake := &knockFake{version: "7", joinRule: event.JoinRuleKnock}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()

	rid, err := c.Knock(ctx, "#help:example.org", []string{"example.org"}, "Looking for support")
	if err != nil {
		t.Fatal(err)
	}
	if rid != "!knock:example.org" {
		t.Fatalf("room = %s", rid)
	}
	if fake.lastKnock != "#help:example.org" && fake.lastKnock != "%23help:example.org" {
		t.Fatalf("knock path = %q", fake.lastKnock)
	}
	if len(fake.lastVia) != 1 || fake.lastVia[0] != "example.org" {
		t.Fatalf("via = %v", fake.lastVia)
	}
	if fake.lastReason != "Looking for support" {
		t.Fatalf("reason = %q", fake.lastReason)
	}
	mem, err := c.store.RoomMembership(ctx, rid)
	if err != nil {
		t.Fatal(err)
	}
	if mem != event.MembershipKnock {
		t.Fatalf("membership = %q", mem)
	}
}

func TestKnockForbidden(t *testing.T) {
	fake := &knockFake{version: "7", joinRule: event.JoinRuleInvite, denyKnock: true}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	_, err := c.Knock(context.Background(), "!room:example.org", nil, "")
	if err == nil {
		t.Fatal("expected forbidden")
	}
	if !api.IsCode(err, api.CodeForbidden) {
		t.Fatalf("err = %v", err)
	}
}

func TestRestrictedJoinVersion8(t *testing.T) {
	fake := &knockFake{version: "8", joinRule: event.JoinRuleInvite}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()
	room := id.RoomID("!restricted:example.org")

	allow := []api.JoinRuleAllow{{Type: event.AllowRoomMembership, RoomID: "!space:example.org"}}
	if err := c.SetJoinRulesContent(ctx, room, api.JoinRulesContent{
		JoinRule: event.JoinRuleRestricted,
		Allow:    allow,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := c.JoinRulesContent(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if got.JoinRule != event.JoinRuleRestricted || len(got.Allow) != 1 || got.Allow[0].RoomID != "!space:example.org" {
		t.Fatalf("join rules = %+v", got)
	}

	joined, err := c.JoinWithOptions(ctx, string(room), JoinOptions{
		Via:    []string{"example.org"},
		Reason: "member of space",
	})
	if err != nil {
		t.Fatal(err)
	}
	if joined != room {
		t.Fatalf("join = %s", joined)
	}
	if fake.lastReason != "member of space" {
		t.Fatalf("reason = %q", fake.lastReason)
	}
	if !fake.joined {
		t.Fatal("expected join")
	}
}

func TestKnockRestrictedVersion9(t *testing.T) {
	fake := &knockFake{
		version:  "9",
		joinRule: event.JoinRuleKnockRestricted,
		allow:    []api.JoinRuleAllow{{Type: event.AllowRoomMembership, RoomID: "!space:example.org"}},
	}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()

	if _, err := c.Knock(ctx, "!restricted:example.org", []string{"example.org"}, "please"); err != nil {
		t.Fatal(err)
	}
	if !fake.knocked {
		t.Fatal("expected knock")
	}
	if _, err := c.Join(ctx, "!restricted:example.org", []string{"example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Leave(ctx, "!restricted:example.org"); err != nil {
		t.Fatal(err)
	}
	if fake.knocked || fake.joined {
		t.Fatal("leave should retract knock and membership")
	}
}
