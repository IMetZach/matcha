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

	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

type receiptFake struct {
	mu            sync.Mutex
	receipt       string
	markers       map[string]string
	typing        map[string]any
	unread        bool
	sawTypingUser string
}

func (f *receiptFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	case r.URL.Path == "/_matrix/client/v3/sync":
		_, _ = w.Write([]byte(`{
		  "next_batch":"s1",
		  "rooms":{"join":{"!room:example.org":{
		    "state":{"events":[]},
		    "timeline":{"events":[]},
		    "ephemeral":{"events":[
		      {"type":"m.receipt","content":{"$msg:example.org":{"m.read":{"@bob:example.org":{"ts":9}}}}},
		      {"type":"m.typing","content":{"user_ids":["@bob:example.org"]}}
		    ]},
		    "account_data":{"events":[
		      {"type":"m.fully_read","content":{"event_id":"$msg:example.org"}},
		      {"type":"m.marked_unread","content":{"unread":true}}
		    ]},
		    "unread_notifications":{"notification_count":3,"highlight_count":1},
		    "unread_thread_notifications":{"$root:example.org":{"notification_count":2,"highlight_count":0}}
		  }}}
		}`))
	case strings.Contains(r.URL.Path, "/receipt/") && r.Method == http.MethodPost:
		f.receipt = r.URL.Path
		_, _ = w.Write([]byte(`{}`))
	case strings.HasSuffix(r.URL.Path, "/read_markers") && r.Method == http.MethodPost:
		_ = json.Unmarshal(body, &f.markers)
		_, _ = w.Write([]byte(`{}`))
	case strings.Contains(r.URL.Path, "/typing/") && r.Method == http.MethodPut:
		_ = json.Unmarshal(body, &f.typing)
		parts := strings.Split(r.URL.Path, "/")
		f.sawTypingUser = parts[len(parts)-1]
		_, _ = w.Write([]byte(`{}`))
	case strings.Contains(r.URL.Path, "/account_data/m.marked_unread") && r.Method == http.MethodPut:
		var payload map[string]bool
		_ = json.Unmarshal(body, &payload)
		f.unread = payload["unread"]
		_, _ = w.Write([]byte(`{}`))
	default:
		http.NotFound(w, r)
	}
}

func TestReceiptsTypingAndUnread(t *testing.T) {
	fake := &receiptFake{}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()
	room := id.RoomID("!room:example.org")

	if _, err := c.SyncOnce(ctx, SyncOptions{Timeout: -1, SkipGapFill: true}); err != nil {
		t.Fatal(err)
	}
	receipts := c.Receipts(room)
	if len(receipts) != 1 || receipts[0].UserID != "@bob:example.org" || receipts[0].EventID != "$msg:example.org" {
		t.Fatalf("receipts = %+v", receipts)
	}
	typing := c.TypingUsers(room)
	if len(typing) != 1 || typing[0] != "@bob:example.org" {
		t.Fatalf("typing = %v", typing)
	}
	unread := c.UnreadNotifications(room)
	if unread.NotificationCount != 3 || unread.HighlightCount != 1 {
		t.Fatalf("unread = %+v", unread)
	}
	threadUnread := c.ThreadUnreadNotifications(room)
	if threadUnread["$root:example.org"].NotificationCount != 2 {
		t.Fatalf("thread unread = %+v", threadUnread)
	}
	fully, err := c.FullyRead(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if fully != "$msg:example.org" {
		t.Fatalf("fully read = %s", fully)
	}
	marked, err := c.MarkedUnread(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if !marked {
		t.Fatal("expected marked unread from sync")
	}

	if err := c.SendReceipt(ctx, room, "$msg:example.org", event.ReceiptRead, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.SetFullyRead(ctx, room, "$msg:example.org"); err != nil {
		t.Fatal(err)
	}
	if err := c.SendTyping(ctx, room, true, 0); err != nil {
		t.Fatal(err)
	}
	if err := c.SetMarkedUnread(ctx, room, false); err != nil {
		t.Fatal(err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if !strings.Contains(fake.receipt, "/receipt/m.read/$msg:example.org") && !strings.Contains(fake.receipt, "/receipt/m.read/") {
		t.Fatalf("receipt path = %s", fake.receipt)
	}
	if fake.markers["m.fully_read"] != "$msg:example.org" {
		t.Fatalf("markers = %#v", fake.markers)
	}
	if fake.typing["typing"] != true {
		t.Fatalf("typing body = %#v", fake.typing)
	}
	if fake.sawTypingUser != "@alice:example.org" {
		t.Fatalf("typing user = %q", fake.sawTypingUser)
	}
	if fake.unread {
		t.Fatal("marked unread was not cleared")
	}
}
