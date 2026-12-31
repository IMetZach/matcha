package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestSyncAndFilterFixtures(t *testing.T) {
	initial, err := os.ReadFile(filepath.Join("testdata", "sync_initial.json"))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN","error":"expired"}`))
			return
		}
		if r.URL.Query().Get("timeout") != "0" && r.URL.Query().Get("timeout") != "" {
			t.Errorf("timeout = %q", r.URL.Query().Get("timeout"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(initial)
	})
	mux.HandleFunc("/_matrix/client/v3/user/@alice:example.org/filter", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"filter_id":"f1"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.SetAccessToken("tok")
	resp, err := c.Sync(context.Background(), SyncRequest{TimeoutMS: 0})
	if err != nil {
		t.Fatal(err)
	}
	if resp.NextBatch != "s_initial" {
		t.Fatalf("next_batch = %q", resp.NextBatch)
	}
	room, ok := resp.Rooms.Join["!room:example.org"]
	if !ok {
		t.Fatal("missing joined room")
	}
	if len(room.Timeline.Events) != 1 || room.Timeline.Events[0].EventID != "$msg1:example.org" {
		t.Fatalf("timeline = %+v", room.Timeline.Events)
	}
	id, err := c.CreateFilter(context.Background(), "@alice:example.org", LazyLoadMembersFilter())
	if err != nil {
		t.Fatal(err)
	}
	if id != "f1" {
		t.Fatalf("filter_id = %q", id)
	}
}

func TestSyncUnknownToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN","error":"expired","soft_logout":true}`))
	}))
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.SetAccessToken("old")
	_, err = c.Sync(context.Background(), SyncRequest{})
	if err == nil {
		t.Fatal("expected error")
	}
	var soft *SoftLogoutError
	if !AsSoft(err, &soft) {
		t.Fatalf("err = %v", err)
	}
}

func AsSoft(err error, dest **SoftLogoutError) bool {
	s, ok := err.(*SoftLogoutError)
	if ok {
		*dest = s
	}
	return ok
}
