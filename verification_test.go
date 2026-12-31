package matcha

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/id"
)

type verifyHS struct {
	*e2eHS
	mu       sync.Mutex
	rooms    map[string][]map[string]any
	eventSeq int
}

func newVerifyHS() *verifyHS {
	return &verifyHS{e2eHS: newE2EHS(), rooms: map[string][]map[string]any{}}
}

func (h *verifyHS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.URL.Path, "/send/") && r.Method == http.MethodPut {
		w.Header().Set("Content-Type", "application/json")
		h.e2eHS.mu.Lock()
		dev := h.e2eHS.auth(r)
		h.e2eHS.mu.Unlock()
		if dev == nil {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN"}`))
			return
		}
		parts := strings.Split(r.URL.Path, "/")
		// /_matrix/client/v3/rooms/{room}/send/{type}/{txn}
		roomID := parts[5]
		eventType := parts[7]
		var content map[string]any
		_ = json.NewDecoder(r.Body).Decode(&content)
		h.mu.Lock()
		h.eventSeq++
		eid := fmt.Sprintf("$ev%d:example.org", h.eventSeq)
		h.rooms[roomID] = append(h.rooms[roomID], map[string]any{
			"type":             eventType,
			"sender":           dev.user,
			"event_id":         eid,
			"origin_server_ts": 1_700_000_000_000,
			"content":          content,
			"room_id":          roomID,
		})
		h.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"event_id": eid})
		return
	}
	if r.URL.Path == "/_matrix/client/v3/sync" {
		w.Header().Set("Content-Type", "application/json")
		h.e2eHS.mu.Lock()
		dev := h.e2eHS.auth(r)
		if dev == nil {
			h.e2eHS.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN"}`))
			return
		}
		inbox := dev.inbox
		dev.inbox = nil
		unused := []string{}
		if len(dev.fallback) > 0 {
			unused = []string{crypto.KeyAlgSignedCurve25519}
		}
		otk := len(dev.otks)
		h.e2eHS.mu.Unlock()
		h.mu.Lock()
		join := map[string]any{}
		for roomID, evs := range h.rooms {
			join[roomID] = map[string]any{
				"timeline": map[string]any{"events": evs},
				"state":    map[string]any{"events": []any{}},
			}
		}
		h.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"next_batch": "s1",
			"rooms":      map[string]any{"join": join, "invite": map[string]any{}, "leave": map[string]any{}},
			"to_device":  map[string]any{"events": inbox},
			"device_one_time_keys_count": map[string]int{
				"signed_curve25519": otk,
			},
			"device_unused_fallback_key_types": unused,
		})
		return
	}
	h.e2eHS.ServeHTTP(w, r)
}

func TestToDeviceVerificationFramework(t *testing.T) {
	hs := newVerifyHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	hs.add("@bob:example.org", "BOB", "bob-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()

	alice := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer alice.Close()
	bob := e2eClient(t, srv.URL, "@bob:example.org", "BOB", "bob-tok")
	defer bob.Close()
	ctx := context.Background()
	if _, err := alice.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.QueryKeys(ctx, map[id.UserID][]id.DeviceID{"@bob:example.org": nil}); err != nil {
		t.Fatal(err)
	}

	req, err := alice.RequestVerificationToDevice(ctx, "@bob:example.org", "BOB")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	got := bob.VerificationByID(req.ID)
	if got.Phase != crypto.PhaseRequested {
		t.Fatalf("bob phase %s events=%+v errs=%v", got.Phase, bob.ToDeviceEvents(), bob.ToDeviceErrors())
	}
	if err := bob.AcceptVerification(ctx, req.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if alice.VerificationByID(req.ID).Phase != crypto.PhaseReady {
		t.Fatalf("alice phase %s", alice.VerificationByID(req.ID).Phase)
	}
	if err := alice.StartVerification(ctx, req.ID, crypto.MethodSAS); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if bob.VerificationByID(req.ID).Phase != crypto.PhaseStarted {
		t.Fatalf("bob phase %s", bob.VerificationByID(req.ID).Phase)
	}
	if err := alice.FinishVerification(ctx, req.ID); err != nil {
		t.Fatal(err)
	}
	if err := bob.FinishVerification(ctx, req.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if alice.VerificationByID(req.ID).Phase != crypto.PhaseDone {
		t.Fatalf("alice done phase %s", alice.VerificationByID(req.ID).Phase)
	}
	if bob.VerificationByID(req.ID).Phase != crypto.PhaseDone {
		t.Fatalf("bob done phase %s", bob.VerificationByID(req.ID).Phase)
	}
}

func TestInRoomVerificationFramework(t *testing.T) {
	hs := newVerifyHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	hs.add("@bob:example.org", "BOB", "bob-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()

	alice := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer alice.Close()
	bob := e2eClient(t, srv.URL, "@bob:example.org", "BOB", "bob-tok")
	defer bob.Close()
	ctx := context.Background()
	room := id.RoomID("!dm:example.org")

	req, err := alice.RequestVerificationInRoom(ctx, room, "@bob:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	got := bob.VerificationByID(req.ID)
	if got.Phase != crypto.PhaseRequested {
		t.Fatalf("bob phase %s id=%s list=%+v", got.Phase, req.ID, bob.Verifications())
	}
	if err := bob.AcceptVerification(ctx, req.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if alice.VerificationByID(req.ID).Phase != crypto.PhaseReady {
		t.Fatalf("alice phase %s", alice.VerificationByID(req.ID).Phase)
	}
	if err := bob.StartVerification(ctx, req.ID, crypto.MethodSAS); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if alice.VerificationByID(req.ID).Phase != crypto.PhaseStarted {
		t.Fatalf("alice started %s", alice.VerificationByID(req.ID).Phase)
	}
	if err := alice.CancelVerification(ctx, req.ID, crypto.CancelUser, "stop"); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if bob.VerificationByID(req.ID).Phase != crypto.PhaseCancelled {
		t.Fatalf("bob cancel %s", bob.VerificationByID(req.ID).Phase)
	}
}

func TestVerificationCancelToDevice(t *testing.T) {
	hs := newVerifyHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	hs.add("@bob:example.org", "BOB", "bob-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()
	alice := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer alice.Close()
	bob := e2eClient(t, srv.URL, "@bob:example.org", "BOB", "bob-tok")
	defer bob.Close()
	ctx := context.Background()
	if _, err := alice.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.QueryKeys(ctx, map[id.UserID][]id.DeviceID{"@bob:example.org": nil}); err != nil {
		t.Fatal(err)
	}
	req, err := alice.RequestVerificationToDevice(ctx, "@bob:example.org", "BOB")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if err := bob.CancelVerification(ctx, req.ID, crypto.CancelUser, "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if alice.VerificationByID(req.ID).Phase != crypto.PhaseCancelled {
		t.Fatalf("phase %s", alice.VerificationByID(req.ID).Phase)
	}
}
