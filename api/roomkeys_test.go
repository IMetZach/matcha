package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestKeyBackupVersionAndKeys(t *testing.T) {
	var created, uploaded bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/_matrix/client/v3/room_keys/version" && r.Method == http.MethodPost:
			created = true
			_, _ = w.Write([]byte(`{"version":"1"}`))
		case r.URL.Path == "/_matrix/client/v3/room_keys/version" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"algorithm":"m.megolm_backup.v1.curve25519-aes-sha2","auth_data":{"public_key":"abc"},"count":1,"etag":"e1","version":"1"}`))
		case r.URL.Path == "/_matrix/client/v3/room_keys/version/1" && r.Method == http.MethodPut:
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/_matrix/client/v3/room_keys/version/1" && r.Method == http.MethodDelete:
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/_matrix/client/v3/room_keys/keys" && r.Method == http.MethodPut:
			if r.URL.Query().Get("version") != "1" {
				t.Errorf("version query %q", r.URL.Query().Get("version"))
			}
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), `"!room:example.org"`) {
				t.Errorf("upload body %s", body)
			}
			uploaded = true
			_, _ = w.Write([]byte(`{"count":1,"etag":"e2"}`))
		case r.URL.Path == "/_matrix/client/v3/room_keys/keys" && r.Method == http.MethodGet:
			if r.URL.Query().Get("version") != "1" {
				t.Errorf("version query %q", r.URL.Query().Get("version"))
			}
			_, _ = w.Write([]byte(`{"rooms":{"!room:example.org":{"sessions":{"sid":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{"ephemeral":"e","ciphertext":"c","mac":"m"}}}}}}`))
		case r.URL.Path == "/_matrix/client/v3/room_keys/keys/!room:example.org" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"sessions":{"sid":{"first_message_index":0,"forwarded_count":0,"is_verified":true,"session_data":{}}}}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.SetAccessToken("tok")
	ctx := context.Background()
	got, err := c.CreateKeyBackupVersion(ctx, KeyBackupVersionCreate{
		Algorithm: "m.megolm_backup.v1.curve25519-aes-sha2",
		AuthData:  map[string]string{"public_key": "abc"},
	})
	if err != nil || got.Version != "1" || !created {
		t.Fatalf("create %+v %v", got, err)
	}
	info, err := c.GetKeyBackupVersion(ctx)
	if err != nil || info.Version != "1" || info.Count != 1 {
		t.Fatalf("get %+v %v", info, err)
	}
	if err := c.UpdateKeyBackupVersion(ctx, "1", KeyBackupVersionCreate{Algorithm: info.Algorithm, AuthData: json.RawMessage(info.AuthData)}); err != nil {
		t.Fatal(err)
	}
	upd, err := c.PutKeyBackupKeys(ctx, "1", KeyBackupKeys{Rooms: map[string]RoomKeyBackup{
		"!room:example.org": {Sessions: map[string]KeyBackupData{
			"sid": {IsVerified: true, SessionData: json.RawMessage(`{"ephemeral":"e"}`)},
		}},
	}})
	if err != nil || upd.Count != 1 || !uploaded {
		t.Fatalf("put %+v %v", upd, err)
	}
	keys, err := c.GetKeyBackupKeys(ctx, "1")
	if err != nil || len(keys.Rooms["!room:example.org"].Sessions) != 1 {
		t.Fatalf("keys %+v %v", keys, err)
	}
	room, err := c.GetRoomKeyBackupKeys(ctx, "1", "!room:example.org")
	if err != nil || len(room.Sessions) != 1 {
		t.Fatalf("room %+v %v", room, err)
	}
	if err := c.DeleteKeyBackupVersion(ctx, "1"); err != nil {
		t.Fatal(err)
	}
}
