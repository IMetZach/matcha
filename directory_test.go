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

type directoryFake struct {
	mu         sync.Mutex
	visibility string
	search     string
	joined     bool
}

func (f *directoryFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/_matrix/client/v3/publicRooms" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(api.PublicRoomsResponse{
			Chunk: []api.PublishedRoom{{
				RoomID:           "!pub:example.org",
				Name:             "Public Hall",
				NumJoinedMembers: 3,
				WorldReadable:    true,
				JoinRule:         "public",
			}},
			TotalRoomCountEstimate: 1,
		})
	case r.URL.Path == "/_matrix/client/v3/publicRooms" && r.Method == http.MethodPost:
		if r.Header.Get("Authorization") != "Bearer access" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_MISSING_TOKEN"}`))
			return
		}
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if filter, ok := req["filter"].(map[string]any); ok {
			f.search, _ = filter["generic_search_term"].(string)
		}
		name := "Public Hall"
		if f.search != "" && !strings.Contains(strings.ToLower(name), strings.ToLower(f.search)) && f.search != "hall" {
			_ = json.NewEncoder(w).Encode(api.PublicRoomsResponse{Chunk: []api.PublishedRoom{}})
			return
		}
		_ = json.NewEncoder(w).Encode(api.PublicRoomsResponse{
			Chunk: []api.PublishedRoom{{
				RoomID:           "!pub:example.org",
				Name:             name,
				NumJoinedMembers: 3,
				WorldReadable:    true,
			}},
		})
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/directory/list/room/"):
		if r.Method == http.MethodPut {
			if r.Header.Get("Authorization") != "Bearer access" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"errcode":"M_MISSING_TOKEN"}`))
				return
			}
			var req map[string]string
			_ = json.Unmarshal(body, &req)
			f.visibility = req["visibility"]
			_, _ = w.Write([]byte(`{}`))
			return
		}
		vis := f.visibility
		if vis == "" {
			vis = api.VisibilityPrivate
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"visibility": vis})
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v1/room_summary/"):
		_ = json.NewEncoder(w).Encode(api.PeekSummary{
			RoomID:           "!pub:example.org",
			Name:             "Public Hall",
			Topic:            "tea",
			NumJoinedMembers: 3,
			WorldReadable:    true,
			JoinRule:         "public",
			GuestCanJoin:     false,
		})
	case strings.HasSuffix(r.URL.Path, "/messages"):
		if r.Header.Get("Authorization") != "Bearer access" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_MISSING_TOKEN"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(api.MessagesResponse{
			Chunk: []event.Event{{
				Type:    event.TypeMessage,
				EventID: "$m:example.org",
				Sender:  "@alice:example.org",
				Content: json.RawMessage(`{"msgtype":"m.text","body":"hello"}`),
			}},
			Start: "s0",
			End:   "s1",
		})
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/join/"):
		f.joined = true
		_ = json.NewEncoder(w).Encode(map[string]string{"room_id": "!pub:example.org"})
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func TestPublicRoomsBrowseAndSearch(t *testing.T) {
	fake := &directoryFake{}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()

	listed, err := c.PublicRooms(ctx, PublicRoomsOptions{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Chunk) != 1 || listed.Chunk[0].RoomID != "!pub:example.org" {
		t.Fatalf("list = %+v", listed)
	}

	found, err := c.PublicRooms(ctx, PublicRoomsOptions{Search: "hall", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(found.Chunk) != 1 || found.Chunk[0].Name != "Public Hall" {
		t.Fatalf("search = %+v", found)
	}
}

func TestDirectoryVisibilityAndSummary(t *testing.T) {
	fake := &directoryFake{}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()
	room := id.RoomID("!pub:example.org")

	if err := c.SetDirectoryVisibility(ctx, room, api.VisibilityPublic); err != nil {
		t.Fatal(err)
	}
	vis, err := c.DirectoryVisibility(ctx, room)
	if err != nil {
		t.Fatal(err)
	}
	if vis != api.VisibilityPublic {
		t.Fatalf("visibility = %q", vis)
	}

	sum, err := c.RoomSummary(ctx, "#hall:example.org", []string{"example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if sum.RoomID != "!pub:example.org" || sum.Name != "Public Hall" || !sum.WorldReadable {
		t.Fatalf("summary = %+v", sum)
	}
}

func TestRoomPreviewWithoutJoin(t *testing.T) {
	fake := &directoryFake{}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()

	preview, err := c.RoomPreview(context.Background(), "!pub:example.org", nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Summary.Name != "Public Hall" {
		t.Fatalf("summary = %+v", preview.Summary)
	}
	if len(preview.Messages) != 1 || preview.Messages[0].EventID != "$m:example.org" {
		t.Fatalf("messages = %+v", preview.Messages)
	}
	if fake.joined {
		t.Fatal("preview must not join")
	}
}
