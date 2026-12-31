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

	"github.com/IMetZach/matcha/id"
)

type accountFake struct {
	mu       sync.Mutex
	global   map[string]json.RawMessage
	room     map[string]json.RawMessage
	profile  map[string]any
	lastPath string
}

func (f *accountFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer access" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_MISSING_TOKEN"}`))
		return
	}
	if r.URL.Query().Get("access_token") != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastPath = r.URL.Path
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.Contains(r.URL.Path, "/rooms/") && strings.Contains(r.URL.Path, "/account_data/"):
		key := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if r.Method == http.MethodPut {
			f.room[key] = append(json.RawMessage(nil), body...)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		raw, ok := f.room[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
			return
		}
		_, _ = w.Write(raw)
	case strings.Contains(r.URL.Path, "/account_data/"):
		key := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if r.Method == http.MethodPut {
			f.global[key] = append(json.RawMessage(nil), body...)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		raw, ok := f.global[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
			return
		}
		_, _ = w.Write(raw)
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/profile/") && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(f.profile)
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/profile/") && r.Method == http.MethodPut:
		var patch map[string]any
		_ = json.Unmarshal(body, &patch)
		for k, v := range patch {
			f.profile[k] = v
		}
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/_matrix/client/v3/sync":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"next_batch": "s2",
			"account_data": map[string]any{
				"events": []map[string]any{{
					"type":    "org.example.prefs",
					"content": map[string]any{"theme": "dark"},
				}},
			},
			"rooms": map[string]any{
				"join": map[string]any{
					"!room:example.org": map[string]any{
						"account_data": map[string]any{
							"events": []map[string]any{{
								"type":    "org.example.roomprefs",
								"content": map[string]any{"mute": true},
							}},
						},
					},
				},
			},
		})
	default:
		http.NotFound(w, r)
	}
}

func TestAccountDataAndProfiles(t *testing.T) {
	fake := &accountFake{
		global:  map[string]json.RawMessage{},
		room:    map[string]json.RawMessage{},
		profile: map[string]any{"displayname": "Alice", "avatar_url": "mxc://example.org/av"},
	}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()
	room := id.RoomID("!room:example.org")

	if err := c.SetAccountData(ctx, "org.example.prefs", map[string]any{"theme": "light"}); err != nil {
		t.Fatal(err)
	}
	got, err := c.GetAccountData(ctx, "org.example.prefs")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `"theme":"light"`) && !strings.Contains(string(got), `"theme": "light"`) {
		t.Fatalf("global account data = %s", got)
	}

	if err := c.SetRoomAccountData(ctx, room, "org.example.roomprefs", map[string]any{"mute": false}); err != nil {
		t.Fatal(err)
	}
	roomGot, err := c.GetRoomAccountData(ctx, room, "org.example.roomprefs")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(roomGot), "mute") {
		t.Fatalf("room account data = %s", roomGot)
	}

	missing, err := c.GetAccountData(ctx, "org.example.missing")
	if err != nil {
		t.Fatal(err)
	}
	if missing != nil {
		t.Fatalf("missing = %s", missing)
	}

	// Clear the store so a later get must fetch from the homeserver.
	c2 := loggedInClient(t, srv.URL)
	defer c2.Close()
	fetched, err := c2.GetAccountData(ctx, "org.example.prefs")
	if err != nil {
		t.Fatal(err)
	}
	if len(fetched) == 0 {
		t.Fatal("expected homeserver fetch")
	}

	prof, err := c.GetProfile(ctx, "@alice:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if prof.DisplayName != "Alice" || prof.AvatarURL != "mxc://example.org/av" {
		t.Fatalf("profile = %+v", prof)
	}
	if err := c.SetDisplayName(ctx, "Alicia"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetAvatar(ctx, "mxc://example.org/new"); err != nil {
		t.Fatal(err)
	}
	prof, err = c.GetProfile(ctx, "@alice:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if prof.DisplayName != "Alicia" || prof.AvatarURL != "mxc://example.org/new" {
		t.Fatalf("updated profile = %+v", prof)
	}
}

func TestAccountDataPersistsFromSync(t *testing.T) {
	fake := &accountFake{
		global:  map[string]json.RawMessage{},
		room:    map[string]json.RawMessage{},
		profile: map[string]any{},
	}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()

	if _, err := c.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}

	raw, err := c.store.AccountData(ctx, "org.example.prefs")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "dark") {
		t.Fatalf("synced global = %s", raw)
	}
	roomRaw, err := c.store.RoomAccountData(ctx, "!room:example.org", "org.example.roomprefs")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(roomRaw), "mute") {
		t.Fatalf("synced room = %s", roomRaw)
	}
}
