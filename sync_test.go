package matcha

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

func TestSyncInitialAndIncremental(t *testing.T) {
	initial, err := os.ReadFile(filepath.Join("api", "testdata", "sync_initial.json"))
	if err != nil {
		t.Fatal(err)
	}
	inc, err := os.ReadFile(filepath.Join("api", "testdata", "sync_incremental.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sawLazy atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_MISSING_TOKEN"}`))
			return
		}
		if f := r.URL.Query().Get("filter"); f != "" {
			var decoded api.Filter
			if err := json.Unmarshal([]byte(f), &decoded); err == nil &&
				decoded.Room != nil && decoded.Room.State != nil && decoded.Room.State.LazyLoadMembers {
				sawLazy.Store(true)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("since") == "" {
			_, _ = w.Write(initial)
			return
		}
		if r.URL.Query().Get("since") != "s_initial" {
			t.Errorf("since = %q", r.URL.Query().Get("since"))
		}
		_, _ = w.Write(inc)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := loggedInClient(t, srv.URL)
	defer c.Close()

	opts := SyncOptions{Timeout: -1, LazyLoadMembers: true}
	if _, err := c.SyncOnce(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if !sawLazy.Load() {
		t.Fatal("lazy-loading member filter was not sent")
	}
	tok, err := c.Store().SyncToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tok != "s_initial" {
		t.Fatalf("token = %q", tok)
	}
	name, err := c.Store().StateEvent(context.Background(), "!room:example.org", event.TypeName, "")
	if err != nil {
		t.Fatal(err)
	}
	if name == nil || name.ContentString("name") != "Hall" {
		t.Fatalf("name = %+v", name)
	}
	if _, err := c.SyncOnce(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	tok, err = c.Store().SyncToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tok != "s_inc" {
		t.Fatalf("token after incremental = %q", tok)
	}
	evs, err := c.Store().RecentEvents(context.Background(), "!room:example.org", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[1].EventID != "$msg2:example.org" {
		t.Fatalf("timeline = %+v", evs)
	}
}

func TestLimitedTimelineGapFill(t *testing.T) {
	var messages atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/sync", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("since") == "" {
			_, _ = w.Write([]byte(`{
			  "next_batch":"since1",
			  "rooms":{"join":{"!room:example.org":{
			    "state":{"events":[]},
			    "timeline":{"events":[{"type":"m.room.message","event_id":"$old:example.org","sender":"@a:example.org","origin_server_ts":1,"content":{"body":"old","msgtype":"m.text"}}],"prev_batch":"p0"}
			  }}}
			}`))
			return
		}
		_, _ = w.Write([]byte(`{
		  "next_batch":"since2",
		  "rooms":{"join":{"!room:example.org":{
		    "state":{"events":[]},
		    "timeline":{"limited":true,"prev_batch":"gap_end","events":[{"type":"m.room.message","event_id":"$new:example.org","sender":"@a:example.org","origin_server_ts":3,"content":{"body":"new","msgtype":"m.text"}}]}
		  }}}
		}`))
	})
	mux.HandleFunc("/_matrix/client/v3/rooms/", func(w http.ResponseWriter, r *http.Request) {
		messages.Add(1)
		if r.URL.Query().Get("dir") != "f" {
			t.Errorf("dir = %q", r.URL.Query().Get("dir"))
		}
		if r.URL.Query().Get("from") != "since1" || r.URL.Query().Get("to") != "gap_end" {
			t.Errorf("from/to = %q %q", r.URL.Query().Get("from"), r.URL.Query().Get("to"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
		  "start":"since1",
		  "end":"gap_end",
		  "chunk":[{"type":"m.room.message","event_id":"$gap:example.org","sender":"@a:example.org","origin_server_ts":2,"content":{"body":"gap","msgtype":"m.text"},"room_id":"!room:example.org"}]
		}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := loggedInClient(t, srv.URL)
	defer c.Close()
	opts := SyncOptions{Timeout: -1}
	if _, err := c.SyncOnce(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SyncOnce(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if messages.Load() == 0 {
		t.Fatal("expected /messages gap fill")
	}
	evs, err := c.Store().RecentEvents(context.Background(), "!room:example.org", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 3 {
		t.Fatalf("len = %d events=%+v", len(evs), evs)
	}
	if evs[0].EventID != "$old:example.org" || evs[1].EventID != "$gap:example.org" || evs[2].EventID != "$new:example.org" {
		t.Fatalf("order = %s %s %s", evs[0].EventID, evs[1].EventID, evs[2].EventID)
	}
}

func TestSyncLoopStopsOnCancelAndTokenExpiry(t *testing.T) {
	var n atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/sync", func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"next_batch":"t1","rooms":{"join":{},"invite":{},"leave":{}}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN","error":"expired"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := loggedInClient(t, srv.URL)
	defer c.Close()
	err := c.Sync(context.Background(), SyncOptions{Timeout: -1})
	if err == nil {
		t.Fatal("expected token expiry to stop the loop")
	}
	if !api.IsCode(err, api.CodeUnknownToken) {
		t.Fatalf("err = %v", err)
	}

	block := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer block.Close()
	c2 := loggedInClient(t, block.URL)
	defer c2.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c2.Sync(ctx, SyncOptions{Timeout: 5 * time.Second}) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("sync loop did not stop")
	}
}

func loggedInClient(t *testing.T, hs string) *Client {
	t.Helper()
	c, err := New(Options{HomeserverURL: hs})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Restore(Session{
		UserID:        id.UserID("@alice:example.org"),
		DeviceID:      id.DeviceID("DEV"),
		AccessToken:   "access",
		HomeserverURL: hs,
		AuthAPI:       AuthLegacy,
	}); err != nil {
		t.Fatal(err)
	}
	return c
}
