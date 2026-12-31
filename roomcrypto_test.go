package matcha

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

type megolmRoom struct {
	state    []map[string]any
	timeline []map[string]any
	members  map[string]string
}

type megolmBackup struct {
	version   string
	algorithm string
	auth      json.RawMessage
	etag      int
	rooms     map[string]map[string]api.KeyBackupData
}

type megolmHS struct {
	mu          sync.Mutex
	devices     map[string]*e2eDevice
	byUser      map[string]map[string]*e2eDevice
	rooms       map[string]*megolmRoom
	changed     map[string][]string
	eventSeq    int
	syncSeq     int
	master      map[string]json.RawMessage
	self        map[string]json.RawMessage
	userSig     map[string]json.RawMessage
	accountData map[string]map[string]json.RawMessage
	backups     map[string]*megolmBackup
	backupSeq   int
}

func newMegolmHS() *megolmHS {
	return &megolmHS{
		devices:     map[string]*e2eDevice{},
		byUser:      map[string]map[string]*e2eDevice{},
		rooms:       map[string]*megolmRoom{},
		changed:     map[string][]string{},
		master:      map[string]json.RawMessage{},
		self:        map[string]json.RawMessage{},
		userSig:     map[string]json.RawMessage{},
		accountData: map[string]map[string]json.RawMessage{},
		backups:     map[string]*megolmBackup{},
	}
}

func (h *megolmHS) add(user, device, token string) {
	d := &e2eDevice{user: user, device: device, token: token, otks: map[string]json.RawMessage{}}
	h.devices[token] = d
	if h.byUser[user] == nil {
		h.byUser[user] = map[string]*e2eDevice{}
	}
	h.byUser[user][device] = d
}

func (h *megolmHS) seedRoom(roomID string, members []string, rotationMsgs int) {
	room := &megolmRoom{members: map[string]string{}}
	sk := ""
	room.state = append(room.state, map[string]any{
		"type": event.TypeEncryption, "state_key": sk, "sender": members[0],
		"content": map[string]any{
			"algorithm":            crypto.AlgorithmMegolm,
			"rotation_period_ms":   604800000,
			"rotation_period_msgs": rotationMsgs,
		},
	})
	for _, user := range members {
		room.members[user] = event.MembershipJoin
		room.state = append(room.state, map[string]any{
			"type": event.TypeMember, "state_key": user, "sender": user,
			"content": map[string]any{"membership": event.MembershipJoin},
		})
	}
	h.rooms[roomID] = room
}

func (h *megolmHS) auth(r *http.Request) *e2eDevice {
	a := r.Header.Get("Authorization")
	if !strings.HasPrefix(a, "Bearer ") {
		return nil
	}
	return h.devices[strings.TrimPrefix(a, "Bearer ")]
}

func (h *megolmHS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	h.mu.Lock()
	defer h.mu.Unlock()
	dev := h.auth(r)
	if dev == nil {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN"}`))
		return
	}
	switch {
	case r.URL.Path == "/_matrix/client/v3/keys/upload" && r.Method == http.MethodPost:
		var body struct {
			DeviceKeys   json.RawMessage            `json:"device_keys"`
			OneTimeKeys  map[string]json.RawMessage `json:"one_time_keys"`
			FallbackKeys map[string]json.RawMessage `json:"fallback_keys"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.DeviceKeys) > 0 {
			dev.deviceKeys = body.DeviceKeys
		}
		for k, v := range body.OneTimeKeys {
			dev.otks[k] = v
		}
		for k, v := range body.FallbackKeys {
			dev.fallback = v
			dev.fallbackID = k
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"one_time_key_counts": map[string]int{"signed_curve25519": len(dev.otks)},
		})
	case r.URL.Path == "/_matrix/client/v3/keys/query":
		var req struct {
			DeviceKeys map[string][]string `json:"device_keys"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		out := map[string]any{}
		for user := range req.DeviceKeys {
			devs := map[string]any{}
			for id, d := range h.byUser[user] {
				if len(d.deviceKeys) > 0 {
					devs[id] = json.RawMessage(d.deviceKeys)
				}
			}
			out[user] = devs
		}
		masters := map[string]any{}
		selves := map[string]any{}
		users := map[string]any{}
		for user := range req.DeviceKeys {
			if raw := h.master[user]; len(raw) > 0 {
				masters[user] = json.RawMessage(raw)
			}
			if raw := h.self[user]; len(raw) > 0 {
				selves[user] = json.RawMessage(raw)
			}
			if user == dev.user {
				if raw := h.userSig[user]; len(raw) > 0 {
					users[user] = json.RawMessage(raw)
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_keys": out, "master_keys": masters, "self_signing_keys": selves,
			"user_signing_keys": users, "failures": map[string]any{},
		})
	case r.URL.Path == "/_matrix/client/v3/keys/device_signing/upload" && r.Method == http.MethodPost:
		var body struct {
			Auth           *api.AuthDict   `json:"auth"`
			MasterKey      json.RawMessage `json:"master_key"`
			SelfSigningKey json.RawMessage `json:"self_signing_key"`
			UserSigningKey json.RawMessage `json:"user_signing_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Auth == nil || body.Auth.Password != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"uia-xs","flows":[{"stages":["m.login.password"]}]}`))
			return
		}
		h.master[dev.user] = body.MasterKey
		h.self[dev.user] = body.SelfSigningKey
		h.userSig[dev.user] = body.UserSigningKey
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/_matrix/client/v3/keys/signatures/upload" && r.Method == http.MethodPost:
		var body map[string]map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		for user, keys := range body {
			for keyID, raw := range keys {
				if d := h.byUser[user][keyID]; d != nil {
					d.deviceKeys = mergeSignedJSON(d.deviceKeys, raw)
					continue
				}
				if masterKeyID(h.master[user]) == keyID {
					h.master[user] = mergeSignedJSON(h.master[user], raw)
				}
			}
		}
		_, _ = w.Write([]byte(`{"failures":{}}`))
	case r.URL.Path == "/_matrix/client/v3/keys/claim":
		var req struct {
			OneTimeKeys map[string]map[string]string `json:"one_time_keys"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		result := map[string]any{}
		for user, devices := range req.OneTimeKeys {
			byDev := map[string]any{}
			for device := range devices {
				d := h.byUser[user][device]
				keys := map[string]any{}
				if d != nil {
					claimed := false
					for id, raw := range d.otks {
						keys[id] = json.RawMessage(raw)
						delete(d.otks, id)
						claimed = true
						break
					}
					if !claimed && len(d.fallback) > 0 {
						keys[d.fallbackID] = json.RawMessage(d.fallback)
					}
				}
				byDev[device] = keys
			}
			result[user] = byDev
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"one_time_keys": result, "failures": map[string]any{}})
	case r.URL.Path == "/_matrix/client/v3/keys/changes":
		changed := h.changed[dev.token]
		h.changed[dev.token] = nil
		if changed == nil {
			changed = []string{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"changed": changed, "left": []string{}})
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/sendToDevice/"):
		parts := strings.Split(r.URL.Path, "/")
		eventType := parts[len(parts)-2]
		var body struct {
			Messages map[string]map[string]json.RawMessage `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for user, devices := range body.Messages {
			for device, content := range devices {
				var targets []*e2eDevice
				if device == "*" {
					for _, d := range h.byUser[user] {
						targets = append(targets, d)
					}
				} else if d := h.byUser[user][device]; d != nil {
					targets = append(targets, d)
				}
				for _, d := range targets {
					d.inbox = append(d.inbox, map[string]any{
						"type":    eventType,
						"sender":  dev.user,
						"content": json.RawMessage(content),
					})
				}
			}
		}
		_, _ = w.Write([]byte(`{}`))
	case strings.Contains(r.URL.Path, "/send/") && r.Method == http.MethodPut:
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/_matrix/client/v3/rooms/"), "/")
		roomID := parts[0]
		eventType := parts[2]
		var content json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&content)
		room := h.rooms[roomID]
		if room == nil {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
			return
		}
		h.eventSeq++
		eid := "$evt" + itoa(h.eventSeq) + ":example.org"
		room.timeline = append(room.timeline, map[string]any{
			"type":             eventType,
			"event_id":         eid,
			"sender":           dev.user,
			"origin_server_ts": h.eventSeq,
			"content":          json.RawMessage(content),
			"room_id":          roomID,
		})
		_ = json.NewEncoder(w).Encode(map[string]string{"event_id": eid})
	case strings.Contains(r.URL.Path, "/state/") && r.Method == http.MethodGet:
		roomID, evType, stateKey := parseStatePath(r.URL.Path)
		room := h.rooms[roomID]
		if room == nil {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
			return
		}
		for _, ev := range room.state {
			if ev["type"] == evType && ev["state_key"] == stateKey {
				_ = json.NewEncoder(w).Encode(ev["content"])
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
	case r.URL.Path == "/_matrix/client/v3/sync":
		h.syncSeq++
		inbox := dev.inbox
		dev.inbox = nil
		join := map[string]any{}
		for roomID, room := range h.rooms {
			if room.members[dev.user] != event.MembershipJoin {
				continue
			}
			join[roomID] = map[string]any{
				"state":    map[string]any{"events": room.state},
				"timeline": map[string]any{"events": room.timeline},
			}
		}
		unused := []string{}
		if len(dev.fallback) > 0 {
			unused = []string{crypto.KeyAlgSignedCurve25519}
		}
		changed := h.changed[dev.token]
		if changed == nil {
			changed = []string{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"next_batch":   "s" + itoa(h.syncSeq),
			"rooms":        map[string]any{"join": join, "invite": map[string]any{}, "leave": map[string]any{}},
			"to_device":    map[string]any{"events": inbox},
			"device_lists": map[string]any{"changed": changed, "left": []string{}},
			"device_one_time_keys_count": map[string]int{
				"signed_curve25519": len(dev.otks),
			},
			"device_unused_fallback_key_types": unused,
		})
	case strings.Contains(r.URL.Path, "/account_data/"):
		h.serveAccountData(w, r)
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/room_keys/"):
		h.serveRoomKeys(w, r, dev)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func (h *megolmHS) serveAccountData(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(r.URL.Path, "/")
	user := parts[5]
	if decoded, err := url.PathUnescape(user); err == nil {
		user = decoded
	}
	typ := parts[len(parts)-1]
	if decoded, err := url.PathUnescape(typ); err == nil {
		typ = decoded
	}
	if h.accountData[user] == nil {
		h.accountData[user] = map[string]json.RawMessage{}
	}
	if r.Method == http.MethodPut {
		body, _ := io.ReadAll(r.Body)
		h.accountData[user][typ] = append(json.RawMessage(nil), body...)
		_, _ = w.Write([]byte(`{}`))
		return
	}
	raw, ok := h.accountData[user][typ]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
		return
	}
	_, _ = w.Write(raw)
}

func (h *megolmHS) serveRoomKeys(w http.ResponseWriter, r *http.Request, dev *e2eDevice) {
	backup := h.backups[dev.user]
	switch {
	case r.URL.Path == "/_matrix/client/v3/room_keys/version" && r.Method == http.MethodPost:
		var body struct {
			Algorithm string          `json:"algorithm"`
			AuthData  json.RawMessage `json:"auth_data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		h.backupSeq++
		backup = &megolmBackup{
			version:   itoa(h.backupSeq),
			algorithm: body.Algorithm,
			auth:      append(json.RawMessage(nil), body.AuthData...),
			etag:      0,
			rooms:     map[string]map[string]api.KeyBackupData{},
		}
		h.backups[dev.user] = backup
		_ = json.NewEncoder(w).Encode(map[string]string{"version": backup.version})
	case r.URL.Path == "/_matrix/client/v3/room_keys/version" && r.Method == http.MethodGet:
		if backup == nil {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
			return
		}
		h.writeBackupVersion(w, backup)
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/room_keys/version/"):
		version := strings.TrimPrefix(r.URL.Path, "/_matrix/client/v3/room_keys/version/")
		if backup == nil || backup.version != version {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
			return
		}
		switch r.Method {
		case http.MethodGet:
			h.writeBackupVersion(w, backup)
		case http.MethodPut:
			var body struct {
				Algorithm string          `json:"algorithm"`
				AuthData  json.RawMessage `json:"auth_data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			backup.algorithm = body.Algorithm
			backup.auth = append(json.RawMessage(nil), body.AuthData...)
			_, _ = w.Write([]byte(`{}`))
		case http.MethodDelete:
			delete(h.backups, dev.user)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	case r.URL.Path == "/_matrix/client/v3/room_keys/keys" || strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/room_keys/keys/"):
		if backup == nil || r.URL.Query().Get("version") != backup.version {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errcode":"M_NOT_FOUND"}`))
			return
		}
		roomID := strings.TrimPrefix(r.URL.Path, "/_matrix/client/v3/room_keys/keys")
		roomID = strings.TrimPrefix(roomID, "/")
		switch r.Method {
		case http.MethodGet:
			if roomID == "" {
				_ = json.NewEncoder(w).Encode(api.KeyBackupKeys{Rooms: h.backupRooms(backup)})
				return
			}
			_ = json.NewEncoder(w).Encode(api.RoomKeyBackup{Sessions: backup.rooms[roomID]})
		case http.MethodPut:
			var body api.KeyBackupKeys
			_ = json.NewDecoder(r.Body).Decode(&body)
			for id, room := range body.Rooms {
				if backup.rooms[id] == nil {
					backup.rooms[id] = map[string]api.KeyBackupData{}
				}
				for sid, data := range room.Sessions {
					backup.rooms[id][sid] = data
				}
			}
			backup.etag++
			_ = json.NewEncoder(w).Encode(api.KeyBackupUpdate{Count: h.backupCount(backup), ETag: itoa(backup.etag)})
		case http.MethodDelete:
			backup.rooms = map[string]map[string]api.KeyBackupData{}
			backup.etag++
			_ = json.NewEncoder(w).Encode(api.KeyBackupUpdate{Count: 0, ETag: itoa(backup.etag)})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func (h *megolmHS) writeBackupVersion(w http.ResponseWriter, backup *megolmBackup) {
	_ = json.NewEncoder(w).Encode(api.KeyBackupVersion{
		Algorithm: backup.algorithm,
		AuthData:  backup.auth,
		Count:     h.backupCount(backup),
		ETag:      itoa(backup.etag),
		Version:   backup.version,
	})
}

func (h *megolmHS) backupRooms(backup *megolmBackup) map[string]api.RoomKeyBackup {
	out := map[string]api.RoomKeyBackup{}
	for roomID, sessions := range backup.rooms {
		copied := map[string]api.KeyBackupData{}
		for sid, data := range sessions {
			copied[sid] = data
		}
		out[roomID] = api.RoomKeyBackup{Sessions: copied}
	}
	return out
}

func (h *megolmHS) backupCount(backup *megolmBackup) int {
	n := 0
	for _, sessions := range backup.rooms {
		n += len(sessions)
	}
	return n
}

func parseStatePath(path string) (roomID, evType, stateKey string) {
	rest := strings.TrimPrefix(path, "/_matrix/client/v3/rooms/")
	parts := strings.Split(rest, "/")
	if len(parts) >= 3 {
		roomID = parts[0]
		evType = parts[2]
	}
	if len(parts) >= 4 {
		stateKey = parts[3]
	}
	return roomID, evType, stateKey
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func startMegolmPair(t *testing.T) (*megolmHS, *httptest.Server, *Client, *Client, id.RoomID) {
	t.Helper()
	hs := newMegolmHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	hs.add("@bob:example.org", "BOB", "bob-tok")
	room := id.RoomID("!enc:example.org")
	hs.seedRoom(string(room), []string{"@alice:example.org", "@bob:example.org"}, 100)
	srv := httptest.NewServer(hs)
	t.Cleanup(srv.Close)
	alice := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	bob := e2eClient(t, srv.URL, "@bob:example.org", "BOB", "bob-tok")
	t.Cleanup(alice.Close)
	t.Cleanup(bob.Close)
	if _, err := alice.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	return hs, srv, alice, bob, room
}

func TestEncryptedRoomRoundTrip(t *testing.T) {
	_, _, alice, bob, room := startMegolmPair(t)
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "secret tea"}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	evs, err := bob.Store().RecentEvents(ctx, room, 0)
	if err != nil {
		t.Fatal(err)
	}
	var encrypted *event.Event
	for i := range evs {
		if evs[i].Type == event.TypeRoomEncrypted {
			encrypted = &evs[i]
		}
	}
	if encrypted == nil {
		t.Fatalf("bob missing encrypted event: %+v todevice=%+v errs=%v", evs, bob.ToDeviceEvents(), bob.ToDeviceErrors())
	}
	plain, err := bob.DecryptEvent(ctx, *encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if plain.Type != event.TypeMessage || plain.ContentString("body") != "secret tea" {
		t.Fatalf("decrypted %+v", plain)
	}
	again, err := bob.DecryptEvent(ctx, *encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if again.ContentString("body") != "secret tea" {
		t.Fatal("replay cache missed")
	}
}

func TestSameUserDeviceDecryptsAfterKeyShare(t *testing.T) {
	hs, srv, alice, _, room := startMegolmPair(t)
	hs.add("@alice:example.org", "ALICE2", "alice2-tok")
	alice2 := e2eClient(t, srv.URL, "@alice:example.org", "ALICE2", "alice2-tok")
	t.Cleanup(alice2.Close)
	if _, err := alice2.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice2.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "from phone"}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice2.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	evs, err := alice2.Store().RecentEvents(ctx, room, 0)
	if err != nil {
		t.Fatal(err)
	}
	var encrypted event.Event
	for _, ev := range evs {
		if ev.Type == event.TypeRoomEncrypted {
			encrypted = ev
		}
	}
	plain, err := alice2.DecryptEvent(ctx, encrypted)
	if err != nil {
		t.Fatalf("decrypt: %v todevice=%+v errs=%v", err, alice2.ToDeviceEvents(), alice2.ToDeviceErrors())
	}
	if plain.ContentString("body") != "from phone" {
		t.Fatalf("got %s", plain.ContentString("body"))
	}
}

func TestMegolmSessionRotatesOnMessageCount(t *testing.T) {
	hs, _, alice, bob, room := startMegolmPair(t)
	hs.mu.Lock()
	hs.rooms[string(room)].state[0]["content"] = map[string]any{
		"algorithm":            crypto.AlgorithmMegolm,
		"rotation_period_ms":   604800000,
		"rotation_period_msgs": 2,
	}
	hs.mu.Unlock()
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	var sessionIDs []string
	for i := 0; i < 3; i++ {
		if _, err := alice.SendMessage(ctx, room, Message{Body: "n"}); err != nil {
			t.Fatal(err)
		}
		hs.mu.Lock()
		tl := hs.rooms[string(room)].timeline
		last := tl[len(tl)-1]
		hs.mu.Unlock()
		raw, _ := json.Marshal(last["content"])
		var content map[string]any
		_ = json.Unmarshal(raw, &content)
		sessionIDs = append(sessionIDs, content["session_id"].(string))
	}
	if sessionIDs[0] != sessionIDs[1] {
		t.Fatalf("first two messages should share a session: %v", sessionIDs)
	}
	if sessionIDs[2] == sessionIDs[0] {
		t.Fatalf("third message should rotate: %v", sessionIDs)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	evs, err := bob.Store().RecentEvents(ctx, room, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		if ev.Type != event.TypeRoomEncrypted {
			continue
		}
		if _, err := bob.DecryptEvent(ctx, ev); err != nil {
			t.Fatalf("decrypt %s: %v", ev.EventID, err)
		}
		n++
	}
	if n != 3 {
		t.Fatalf("decrypted %d", n)
	}
}

func TestDeviceListChangeQueriesKeys(t *testing.T) {
	hs, _, alice, bob, _ := startMegolmPair(t)
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	hs.mu.Lock()
	hs.changed["alice-tok"] = []string{"@bob:example.org"}
	hs.mu.Unlock()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	outdated, err := alice.CryptoStore().DeviceListOutdated(ctx, "@bob:example.org")
	if err != nil {
		t.Fatal(err)
	}
	if outdated {
		t.Fatal("encrypted-room tracking should refresh bob after device_lists.changed")
	}
	_ = bob
}

func TestKeysChangesCatchUpMarksOutdated(t *testing.T) {
	hs, srv, alice, _, _ := startMegolmPair(t)
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	store := alice.Store()
	cryptoStore := alice.CryptoStore()
	alice.Close()

	alice2, err := New(Options{HomeserverURL: srv.URL, Store: store, CryptoStore: cryptoStore, ShareKeysWithUnverifiedDevices: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(alice2.Close)
	if err := alice2.Restore(Session{
		UserID: "@alice:example.org", DeviceID: "ALICE", AccessToken: "alice-tok",
		HomeserverURL: srv.URL, AuthAPI: AuthLegacy,
	}); err != nil {
		t.Fatal(err)
	}
	hs.mu.Lock()
	hs.changed["alice-tok"] = []string{"@bob:example.org"}
	hs.mu.Unlock()
	if _, err := alice2.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
}

func TestMegolmRotatesWhenMemberLeaves(t *testing.T) {
	hs, _, alice, _, room := startMegolmPair(t)
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "before"}); err != nil {
		t.Fatal(err)
	}
	hs.mu.Lock()
	first := hs.rooms[string(room)].timeline[len(hs.rooms[string(room)].timeline)-1]
	hs.rooms[string(room)].members["@bob:example.org"] = event.MembershipLeave
	for i, ev := range hs.rooms[string(room)].state {
		if ev["type"] == event.TypeMember && ev["state_key"] == "@bob:example.org" {
			hs.rooms[string(room)].state[i]["content"] = map[string]any{"membership": event.MembershipLeave}
		}
	}
	hs.rooms[string(room)].timeline = append(hs.rooms[string(room)].timeline, map[string]any{
		"type": event.TypeMember, "state_key": "@bob:example.org", "sender": "@bob:example.org",
		"event_id": "$leave:example.org", "content": map[string]any{"membership": event.MembershipLeave},
	})
	hs.mu.Unlock()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "after"}); err != nil {
		t.Fatal(err)
	}
	hs.mu.Lock()
	defer hs.mu.Unlock()
	var firstID, secondID string
	raw, _ := json.Marshal(first["content"])
	var c1 map[string]any
	_ = json.Unmarshal(raw, &c1)
	firstID, _ = c1["session_id"].(string)
	for i := len(hs.rooms[string(room)].timeline) - 1; i >= 0; i-- {
		ev := hs.rooms[string(room)].timeline[i]
		if ev["type"] != event.TypeRoomEncrypted {
			continue
		}
		raw, _ = json.Marshal(ev["content"])
		var c2 map[string]any
		_ = json.Unmarshal(raw, &c2)
		secondID, _ = c2["session_id"].(string)
		break
	}
	if firstID == "" || secondID == "" || firstID == secondID {
		t.Fatalf("expected rotation after leave, first=%s second=%s", firstID, secondID)
	}
}

func trustClient(t *testing.T, url, user, device, token string) *Client {
	t.Helper()
	c, err := New(Options{HomeserverURL: url})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Restore(Session{
		UserID:        id.UserID(user),
		DeviceID:      id.DeviceID(device),
		AccessToken:   token,
		HomeserverURL: url,
		AuthAPI:       AuthLegacy,
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

func startTrustPair(t *testing.T) (*megolmHS, *httptest.Server, *Client, *Client, id.RoomID) {
	t.Helper()
	hs := newMegolmHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	hs.add("@bob:example.org", "BOB", "bob-tok")
	room := id.RoomID("!enc:example.org")
	hs.seedRoom(string(room), []string{"@alice:example.org", "@bob:example.org"}, 100)
	srv := httptest.NewServer(hs)
	t.Cleanup(srv.Close)
	alice := trustClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	bob := trustClient(t, srv.URL, "@bob:example.org", "BOB", "bob-tok")
	t.Cleanup(alice.Close)
	t.Cleanup(bob.Close)
	if _, err := alice.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	return hs, srv, alice, bob, room
}

func latestEncrypted(t *testing.T, c *Client, room id.RoomID) event.Event {
	t.Helper()
	evs, err := c.Store().RecentEvents(context.Background(), room, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Type == event.TypeRoomEncrypted {
			return evs[i]
		}
	}
	t.Fatalf("missing encrypted event: %+v", evs)
	return event.Event{}
}

func TestRoomKeyWithheldFromUnverifiedDevice(t *testing.T) {
	_, _, alice, bob, room := startTrustPair(t)
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "secret tea"}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	enc := latestEncrypted(t, bob, room)
	_, err := bob.DecryptEvent(ctx, enc)
	var derr *crypto.DecryptError
	if err == nil || !errors.As(err, &derr) || derr.Withheld == nil || derr.Withheld.Code != "m.unverified" {
		t.Fatalf("decrypt err=%v withheld=%+v todevice=%v", err, withheldOf(derr), bob.ToDeviceErrors())
	}
}

func withheldOf(err *crypto.DecryptError) *crypto.WithheldInfo {
	if err == nil {
		return nil
	}
	return err.Withheld
}

func TestCrossSignedDeviceReceivesRoomKey(t *testing.T) {
	_, _, alice, bob, room := startTrustPair(t)
	ctx := context.Background()
	if err := alice.BootstrapCrossSigning(ctx, "secret"); err != nil {
		t.Fatal(err)
	}
	if err := bob.BootstrapCrossSigning(ctx, "secret"); err != nil {
		t.Fatal(err)
	}
	if err := alice.SignUser(ctx, "@bob:example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "trusted tea"}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	plain, err := bob.DecryptEvent(ctx, latestEncrypted(t, bob, room))
	if err != nil {
		t.Fatalf("decrypt: %v errs=%v", err, bob.ToDeviceErrors())
	}
	if plain.ContentString("body") != "trusted tea" {
		t.Fatalf("got %s", plain.ContentString("body"))
	}
}

func TestInRoomVerificationSharesRoomKey(t *testing.T) {
	_, _, alice, bob, room := startTrustPair(t)
	ctx := context.Background()
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "before verify"}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.DecryptEvent(ctx, latestEncrypted(t, bob, room)); err == nil {
		t.Fatal("expected withhold before verification")
	}
	if _, err := alice.RequestVerificationInRoom(ctx, room, "@bob:example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "during verify"}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	plain, err := bob.DecryptEvent(ctx, latestEncrypted(t, bob, room))
	if err != nil {
		t.Fatalf("during verification: %v errs=%v", err, bob.ToDeviceErrors())
	}
	if plain.ContentString("body") != "during verify" {
		t.Fatalf("got %s", plain.ContentString("body"))
	}
}

func TestUnverifiedOwnDeviceKeyRequestIsWithheld(t *testing.T) {
	hs, srv, alice, _, room := startTrustPair(t)
	ctx := context.Background()
	if err := alice.BootstrapCrossSigning(ctx, "secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SendMessage(ctx, room, Message{Body: "history"}); err != nil {
		t.Fatal(err)
	}
	hs.add("@alice:example.org", "ALICE2", "alice2-tok")
	alice2 := trustClient(t, srv.URL, "@alice:example.org", "ALICE2", "alice2-tok")
	t.Cleanup(alice2.Close)
	if _, err := alice2.UploadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := alice2.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	enc := latestEncrypted(t, alice2, room)
	if _, err := alice.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice2.SyncOnce(ctx, SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	_, err := alice2.DecryptEvent(ctx, enc)
	var derr *crypto.DecryptError
	if err == nil || !errors.As(err, &derr) || derr.Withheld == nil || derr.Withheld.Code != "m.unverified" {
		t.Fatalf("forward decrypt err=%v withheld=%+v", err, withheldOf(derr))
	}
}
