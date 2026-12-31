package matcha

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IMetZach/matcha/id"
)

func TestRedactAppliesInStore(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
		  "next_batch":"s1",
		  "rooms":{"join":{"!room:example.org":{
		    "state":{"events":[{
		      "type":"m.room.create","state_key":"","sender":"@alice:example.org",
		      "event_id":"$create:example.org","origin_server_ts":1,
		      "content":{"room_version":"11","creator":"@alice:example.org"}
		    }]},
		    "timeline":{"events":[
		      {"type":"m.room.message","event_id":"$msg:example.org","sender":"@alice:example.org","origin_server_ts":2,
		       "content":{"body":"secret","msgtype":"m.text"}},
		      {"type":"m.room.redaction","event_id":"$red:example.org","sender":"@alice:example.org","origin_server_ts":3,
		       "content":{"redacts":"$msg:example.org","reason":"nope"}}
		    ]}
		  }}}
		}`))
	})
	mux.HandleFunc("/_matrix/client/v3/rooms/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_MISSING_TOKEN"}`))
			return
		}
		if !strings.Contains(r.URL.Path, "/redact/") || r.Method != http.MethodPut {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req map[string]string
		_ = json.Unmarshal(body, &req)
		if req["reason"] != "cleanup" {
			t.Errorf("reason = %q", req["reason"])
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"event_id":"$redactsend:example.org"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := loggedInClient(t, srv.URL)
	defer c.Close()
	if _, err := c.SyncOnce(context.Background(), SyncOptions{Timeout: -1, SkipGapFill: true}); err != nil {
		t.Fatal(err)
	}
	got, err := c.Store().Event(context.Background(), "!room:example.org", "$msg:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("missing redacted event")
	}
	if string(got.Content) != "{}" {
		t.Fatalf("redacted content = %s", got.Content)
	}
	if got.Unsigned.RedactedBecause == nil || got.Unsigned.RedactedBecause.EventID != "$red:example.org" {
		t.Fatalf("redacted_because = %+v", got.Unsigned.RedactedBecause)
	}

	eid, err := c.Redact(context.Background(), id.RoomID("!room:example.org"), "$msg:example.org", "cleanup", "")
	if err != nil {
		t.Fatal(err)
	}
	if eid != "$redactsend:example.org" {
		t.Fatalf("redact id = %s", eid)
	}
}

func TestAlreadyRedactedEventStripped(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/sync", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
		  "next_batch":"s1",
		  "rooms":{"join":{"!room:example.org":{
		    "state":{"events":[{
		      "type":"m.room.create","state_key":"","sender":"@alice:example.org",
		      "event_id":"$create:example.org","origin_server_ts":1,
		      "content":{"room_version":"1"}
		    }]},
		    "timeline":{"events":[{
		      "type":"m.room.message","event_id":"$msg:example.org","sender":"@alice:example.org","origin_server_ts":2,
		      "content":{"body":"still here","msgtype":"m.text"},
		      "unsigned":{"redacted_because":{"type":"m.room.redaction","event_id":"$red:example.org","sender":"@alice:example.org","content":{"reason":"x"},"redacts":"$msg:example.org"}}
		    }]}
		  }}}
		}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	if _, err := c.SyncOnce(context.Background(), SyncOptions{Timeout: -1, SkipGapFill: true}); err != nil {
		t.Fatal(err)
	}
	got, err := c.Store().Event(context.Background(), "!room:example.org", "$msg:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || string(got.Content) != "{}" {
		t.Fatalf("content = %+v", got)
	}
}
