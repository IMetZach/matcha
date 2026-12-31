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
	"github.com/IMetZach/matcha/media"
)

type sendFake struct {
	mu       sync.Mutex
	lastPath string
	lastBody map[string]any
	txnIDs   []string
	events   []map[string]any
}

func (f *sendFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	case strings.Contains(r.URL.Path, "/send/") && r.Method == http.MethodPut:
		var content map[string]any
		_ = json.Unmarshal(body, &content)
		f.lastPath = r.URL.Path
		f.lastBody = content
		parts := strings.Split(r.URL.Path, "/")
		f.txnIDs = append(f.txnIDs, parts[len(parts)-1])
		_ = json.NewEncoder(w).Encode(map[string]string{"event_id": "$sent:example.org"})
	case strings.Contains(r.URL.Path, "/relations/") && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{
			"chunk": []map[string]any{{
				"type":             "m.reaction",
				"event_id":         "$react:example.org",
				"sender":           "@bob:example.org",
				"origin_server_ts": 1,
				"content": map[string]any{
					"m.relates_to": map[string]any{
						"rel_type": "m.annotation",
						"event_id": "$orig:example.org",
						"key":      "👍",
					},
				},
			}},
		})
	case strings.HasSuffix(r.URL.Path, "/threads") && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{
			"chunk": []map[string]any{{
				"type":             "m.room.message",
				"event_id":         "$root:example.org",
				"sender":           "@alice:example.org",
				"origin_server_ts": 1,
				"content":          map[string]any{"msgtype": "m.text", "body": "root"},
			}},
		})
	default:
		http.NotFound(w, r)
	}
}

func TestSendMessageRelations(t *testing.T) {
	fake := &sendFake{}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()
	room := id.RoomID("!room:example.org")

	if err := c.Store().AppendTimeline(ctx, room, []event.Event{{
		Type:    event.TypeMessage,
		EventID: "$orig:example.org",
		Sender:  "@bob:example.org",
		RoomID:  string(room),
		Content: json.RawMessage(`{"body":"hello","msgtype":"m.text"}`),
	}}); err != nil {
		t.Fatal(err)
	}

	id1, err := c.SendMessage(ctx, room, Message{
		MsgType:       event.MsgText,
		Body:          "Hello Alice!",
		FormattedBody: "Hello <b>Alice</b>!",
		Mentions:      &event.Mentions{UserIDs: []string{"@alice:example.org"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id1 != "$sent:example.org" {
		t.Fatalf("event id = %s", id1)
	}
	fake.mu.Lock()
	if fake.lastBody["msgtype"] != "m.text" || fake.lastBody["formatted_body"] == "" {
		t.Fatalf("text body = %#v", fake.lastBody)
	}
	if _, ok := fake.lastBody["m.mentions"]; !ok {
		t.Fatal("mentions missing")
	}
	if !strings.Contains(fake.lastPath, "/send/m.room.message/") {
		t.Fatalf("path = %s", fake.lastPath)
	}
	firstTxn := fake.txnIDs[0]
	fake.mu.Unlock()
	if firstTxn == "" {
		t.Fatal("missing txn id")
	}

	if _, err := c.SendMessage(ctx, room, Message{MsgType: event.MsgEmote, Body: "waves"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SendMessage(ctx, room, Message{MsgType: event.MsgNotice, Body: "bot"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SendMessage(ctx, room, Message{
		MsgType:  event.MsgImage,
		Body:     "pic.png",
		URL:      "mxc://example.org/abc",
		Filename: "pic.png",
		Info:     json.RawMessage(`{"mimetype":"image/png","size":12}`),
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := c.Reply(ctx, room, "$orig:example.org", Message{Body: "reply"}, true); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	rel, _ := fake.lastBody["m.relates_to"].(map[string]any)
	inReply, _ := rel["m.in_reply_to"].(map[string]any)
	if inReply["event_id"] != "$orig:example.org" {
		t.Fatalf("reply relates = %#v", fake.lastBody)
	}
	mentions, _ := fake.lastBody["m.mentions"].(map[string]any)
	users, _ := mentions["user_ids"].([]any)
	if len(users) != 1 || users[0] != "@bob:example.org" {
		t.Fatalf("reply mentions = %#v", mentions)
	}
	fake.mu.Unlock()

	if _, err := c.Edit(ctx, room, "$orig:example.org", Message{Body: "edited"}); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	rel, _ = fake.lastBody["m.relates_to"].(map[string]any)
	if rel["rel_type"] != "m.replace" || fake.lastBody["m.new_content"] == nil {
		t.Fatalf("edit = %#v", fake.lastBody)
	}
	if body, _ := fake.lastBody["body"].(string); !strings.HasPrefix(body, "* ") {
		t.Fatalf("edit fallback body = %q", body)
	}
	fake.mu.Unlock()

	if _, err := c.React(ctx, room, "$orig:example.org", "👍"); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	if !strings.Contains(fake.lastPath, "/send/m.reaction/") {
		t.Fatalf("react path = %s", fake.lastPath)
	}
	fake.mu.Unlock()

	if _, err := c.SendThread(ctx, room, "$root:example.org", Message{Body: "thread"}, ThreadOptions{}); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	rel, _ = fake.lastBody["m.relates_to"].(map[string]any)
	if rel["rel_type"] != "m.thread" || rel["event_id"] != "$root:example.org" || rel["is_falling_back"] != true {
		t.Fatalf("thread = %#v", fake.lastBody)
	}
	fake.mu.Unlock()

	if _, err := c.SendReference(ctx, room, "$orig:example.org", event.TypeMessage, map[string]any{
		"msgtype": "m.notice",
		"body":    "ref",
	}); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	rel, _ = fake.lastBody["m.relates_to"].(map[string]any)
	if rel["rel_type"] != "m.reference" {
		t.Fatalf("reference = %#v", fake.lastBody)
	}
	fake.mu.Unlock()

	rels, err := c.Relations(ctx, room, "$orig:example.org", event.RelAnnotation, event.TypeReaction, api.RelationsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rels.Chunk) != 1 || rels.Chunk[0].AnnotationKey() != "👍" {
		t.Fatalf("relations = %+v", rels.Chunk)
	}
	threads, err := c.Threads(ctx, room, api.ThreadsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(threads.Chunk) != 1 || threads.Chunk[0].EventID != "$root:example.org" {
		t.Fatalf("threads = %+v", threads.Chunk)
	}
}

func TestSendEncryptedFileMessage(t *testing.T) {
	fake := &sendFake{}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	file := &media.EncryptedFile{
		URL: "mxc://example.org/EncFile",
		V:   "v2",
		Key: media.JWK{
			Alg:    "A256CTR",
			Ext:    true,
			K:      "aWF6-32KGYaC3A_FEUCk1Bt0JA37zP0wrStgmdCaW-0",
			KeyOps: []string{"encrypt", "decrypt"},
			Kty:    "oct",
		},
		IV:     "w+sE15fzSc0AAAAAAAAAAA",
		Hashes: map[string]string{"sha256": "fdSLu/YkRx3Wyh3KQabP3rd6+SFiKg5lsJZQHtkSAYA"},
	}
	thumb := &media.EncryptedFile{
		URL: "mxc://example.org/EncThumb",
		V:   "v2",
		Key: media.JWK{
			Alg:    "A256CTR",
			Ext:    true,
			K:      "RMyd6zhlbifsACM1DXkCbioZ2u0SywGljTH8JmGcylg",
			KeyOps: []string{"encrypt", "decrypt"},
			Kty:    "oct",
		},
		IV:     "U+k7PfwLr6UAAAAAAAAAAA",
		Hashes: map[string]string{"sha256": "/NogKqW5bz/m8xHgFiH5haFGjCNVmUIPLzfvOhHdrxY"},
	}
	if _, err := c.SendMessage(context.Background(), "!room:example.org", Message{
		MsgType:       event.MsgImage,
		Body:          "pic.jpg",
		URL:           "mxc://example.org/plain",
		File:          file,
		ThumbnailFile: thumb,
		Info:          json.RawMessage(`{"mimetype":"image/jpeg","size":12}`),
	}); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if _, ok := fake.lastBody["url"]; ok {
		t.Fatalf("encrypted image still had url: %#v", fake.lastBody)
	}
	gotFile, _ := fake.lastBody["file"].(map[string]any)
	if gotFile["url"] != file.URL || gotFile["v"] != "v2" {
		t.Fatalf("file = %#v", fake.lastBody["file"])
	}
	info, _ := fake.lastBody["info"].(map[string]any)
	gotThumb, _ := info["thumbnail_file"].(map[string]any)
	if gotThumb["url"] != thumb.URL {
		t.Fatalf("thumbnail_file = %#v", info)
	}
	if _, ok := info["thumbnail_url"]; ok {
		t.Fatalf("encrypted image still had thumbnail_url: %#v", info)
	}
}
