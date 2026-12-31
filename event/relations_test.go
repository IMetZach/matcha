package event

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func loadEvent(t *testing.T, name string) Event {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var ev Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestRelationFixtures(t *testing.T) {
	reply := loadEvent(t, "reply.json")
	if reply.ReplyTo() != "$orig:example.org" {
		t.Fatalf("reply to = %q", reply.ReplyTo())
	}
	if reply.RelType() != "" {
		t.Fatalf("reply rel_type = %q", reply.RelType())
	}

	edit := loadEvent(t, "edit.json")
	if !edit.IsReplacement() || edit.RelEventID() != "$orig:example.org" {
		t.Fatalf("edit relation = %+v", edit.RelatesTo())
	}
	if len(edit.NewContent()) == 0 {
		t.Fatal("edit missing m.new_content")
	}

	react := loadEvent(t, "reaction.json")
	if !react.IsAnnotation() || react.AnnotationKey() != "👍" {
		t.Fatalf("reaction = %+v", react.RelatesTo())
	}

	thread := loadEvent(t, "thread.json")
	if thread.ThreadRoot() != "$root:example.org" {
		t.Fatalf("thread root = %q", thread.ThreadRoot())
	}
	if thread.ReplyTo() != "$prev:example.org" {
		t.Fatalf("thread reply = %q", thread.ReplyTo())
	}
	if rel := thread.RelatesTo(); rel == nil || !rel.IsFallingBack {
		t.Fatal("thread fallback flag missing")
	}

	ref := loadEvent(t, "reference.json")
	if ref.ReferenceTarget() != "$target:example.org" {
		t.Fatalf("reference = %q", ref.ReferenceTarget())
	}

	mentions := loadEvent(t, "mentions.json")
	m := mentions.Mentions()
	if m == nil || len(m.UserIDs) != 1 || m.UserIDs[0] != "@alice:example.org" || !m.Room {
		t.Fatalf("mentions = %+v", m)
	}
}

func TestApplyReplacement(t *testing.T) {
	orig := Event{
		EventID: "$orig:example.org",
		RoomID:  "!room:example.org",
		Sender:  "@alice:example.org",
		Type:    TypeMessage,
		Content: json.RawMessage(`{"body":"old","msgtype":"m.text","m.relates_to":{"m.in_reply_to":{"event_id":"$prev:example.org"}}}`),
	}
	edit := loadEvent(t, "edit.json")
	edit.RoomID = orig.RoomID
	got, ok := ApplyReplacement(orig, edit)
	if !ok {
		t.Fatal("expected valid replacement")
	}
	if got.ContentString("body") != "Hello! My name is bar" {
		t.Fatalf("body = %q", got.ContentString("body"))
	}
	if got.ReplyTo() != "$prev:example.org" {
		t.Fatalf("original reply relation was dropped: %q", got.ReplyTo())
	}
}

func TestInvalidReplacementIgnored(t *testing.T) {
	orig := Event{
		EventID: "$orig:example.org",
		Sender:  "@alice:example.org",
		Type:    TypeMessage,
		Content: json.RawMessage(`{"body":"old","msgtype":"m.text"}`),
	}
	edit := loadEvent(t, "edit.json")
	edit.Sender = "@mallory:example.org"
	if _, ok := ApplyReplacement(orig, edit); ok {
		t.Fatal("edit from another sender must be ignored")
	}
}

func TestStripReplyFallback(t *testing.T) {
	body, html := StripReplyFallback("> <@bob:example.org> hi\n\nthanks", "<mx-reply>quoted</mx-reply>thanks")
	if body != "thanks" {
		t.Fatalf("body = %q", body)
	}
	if html != "thanks" {
		t.Fatalf("html = %q", html)
	}
}
