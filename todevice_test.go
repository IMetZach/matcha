package matcha

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"errors"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

type e2eDevice struct {
	user, device, token string
	deviceKeys          json.RawMessage
	otks                map[string]json.RawMessage
	fallback            json.RawMessage
	fallbackID          string
	inbox               []map[string]any
}

type e2eHS struct {
	mu          sync.Mutex
	devices     map[string]*e2eDevice
	byUser      map[string]map[string]*e2eDevice
	master      map[string]json.RawMessage
	self        map[string]json.RawMessage
	userSig     map[string]json.RawMessage
	accountData map[string]map[string]json.RawMessage
}

func newE2EHS() *e2eHS {
	return &e2eHS{
		devices:     map[string]*e2eDevice{},
		byUser:      map[string]map[string]*e2eDevice{},
		master:      map[string]json.RawMessage{},
		self:        map[string]json.RawMessage{},
		userSig:     map[string]json.RawMessage{},
		accountData: map[string]map[string]json.RawMessage{},
	}
}

func (h *e2eHS) add(user, device, token string) {
	d := &e2eDevice{user: user, device: device, token: token, otks: map[string]json.RawMessage{}}
	h.devices[token] = d
	if h.byUser[user] == nil {
		h.byUser[user] = map[string]*e2eDevice{}
	}
	h.byUser[user][device] = d
}

func (h *e2eHS) auth(r *http.Request) *e2eDevice {
	a := r.Header.Get("Authorization")
	if !strings.HasPrefix(a, "Bearer ") {
		return nil
	}
	return h.devices[strings.TrimPrefix(a, "Bearer ")]
}

func (h *e2eHS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
		if len(h.master[dev.user]) > 0 && string(h.master[dev.user]) != string(body.MasterKey) && body.Auth == nil {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"uia-xs","flows":[{"stages":["m.login.password"]}]}`))
			return
		}
		if len(h.master[dev.user]) == 0 && (body.Auth == nil || body.Auth.Password != "secret" || body.Auth.Session != "uia-xs") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"uia-xs","flows":[{"stages":["m.login.password"]}]}`))
			return
		}
		if body.Auth != nil && body.Auth.Password != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"uia-xs","flows":[{"stages":["m.login.password"]}],"errcode":"M_FORBIDDEN"}`))
			return
		}
		if len(body.MasterKey) > 0 {
			h.master[dev.user] = body.MasterKey
		}
		if len(body.SelfSigningKey) > 0 {
			h.self[dev.user] = body.SelfSigningKey
		}
		if len(body.UserSigningKey) > 0 {
			h.userSig[dev.user] = body.UserSigningKey
		}
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/_matrix/client/v3/keys/signatures/upload" && r.Method == http.MethodPost:
		var body map[string]map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		failures := map[string]any{}
		for user, keys := range body {
			for keyID, raw := range keys {
				if d := h.byUser[user][keyID]; d != nil {
					d.deviceKeys = mergeSignedJSON(d.deviceKeys, raw)
					continue
				}
				if masterKeyID(h.master[user]) == keyID {
					h.master[user] = mergeSignedJSON(h.master[user], raw)
					continue
				}
				failures[user] = map[string]any{keyID: map[string]string{"errcode": "M_INVALID_SIGNATURE"}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"failures": failures})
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
	case strings.Contains(r.URL.Path, "/account_data/"):
		parts := strings.Split(r.URL.Path, "/")
		// /_matrix/client/v3/user/{user}/account_data/{type}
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
	case r.URL.Path == "/_matrix/client/v3/sync":
		inbox := dev.inbox
		dev.inbox = nil
		unused := []string{}
		if len(dev.fallback) > 0 {
			unused = []string{crypto.KeyAlgSignedCurve25519}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"next_batch": "s1",
			"rooms":      map[string]any{"join": map[string]any{}, "invite": map[string]any{}, "leave": map[string]any{}},
			"to_device":  map[string]any{"events": inbox},
			"device_one_time_keys_count": map[string]int{
				"signed_curve25519": len(dev.otks),
			},
			"device_unused_fallback_key_types": unused,
		})
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func e2eClient(t *testing.T, url, user, device, token string) *Client {
	t.Helper()
	c, err := New(Options{HomeserverURL: url, ShareKeysWithUnverifiedDevices: true})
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

func TestEncryptedToDeviceRoundTrip(t *testing.T) {
	hs := newE2EHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	hs.add("@bob:example.org", "BOB", "bob-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()

	alice := e2eClient(t, srv.URL, "@alice:example.org", "ALICE", "alice-tok")
	defer alice.Close()
	bob := e2eClient(t, srv.URL, "@bob:example.org", "BOB", "bob-tok")
	defer bob.Close()

	if _, err := alice.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}

	err := alice.SendEncryptedToDevice(context.Background(), "m.dummy", "txn1", map[id.UserID]map[id.DeviceID]any{
		"@bob:example.org": {
			"BOB": map[string]any{},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(context.Background(), SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	got := bob.ToDeviceEvents()
	if len(got) != 1 {
		t.Fatalf("bob events: %+v errs=%v", got, bob.ToDeviceErrors())
	}
	if got[0].Type != "m.dummy" || !got[0].Encrypted || got[0].Sender != "@alice:example.org" {
		t.Fatalf("event: %+v", got[0])
	}

	err = bob.SendEncryptedToDevice(context.Background(), event.TypeDummy, "txn2", map[id.UserID]map[id.DeviceID]any{
		"@alice:example.org": {
			"ALICE": map[string]any{"ok": true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.SyncOnce(context.Background(), SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	got = alice.ToDeviceEvents()
	if len(got) != 1 || got[0].Type != event.TypeDummy {
		t.Fatalf("alice events: %+v errs=%v", got, alice.ToDeviceErrors())
	}
}

func TestFileStoreKeepsSessionAcrossClients(t *testing.T) {
	hs := newE2EHS()
	hs.add("@alice:example.org", "ALICE", "alice-tok")
	hs.add("@bob:example.org", "BOB", "bob-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()

	key := []byte("0123456789abcdef0123456789abcdef")
	aliceStore, err := crypto.NewFileStore(t.TempDir(), key)
	if err != nil {
		t.Fatal(err)
	}
	bobDir := t.TempDir()
	bobStore, err := crypto.NewFileStore(bobDir, key)
	if err != nil {
		t.Fatal(err)
	}
	alice, err := New(Options{HomeserverURL: srv.URL, CryptoStore: aliceStore, ShareKeysWithUnverifiedDevices: true})
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()
	if err := alice.Restore(Session{UserID: "@alice:example.org", DeviceID: "ALICE", AccessToken: "alice-tok", HomeserverURL: srv.URL, AuthAPI: AuthLegacy}); err != nil {
		t.Fatal(err)
	}
	bob, err := New(Options{HomeserverURL: srv.URL, CryptoStore: bobStore, ShareKeysWithUnverifiedDevices: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.Restore(Session{UserID: "@bob:example.org", DeviceID: "BOB", AccessToken: "bob-tok", HomeserverURL: srv.URL, AuthAPI: AuthLegacy}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := alice.SendEncryptedToDevice(context.Background(), "m.dummy", "txn1", map[id.UserID]map[id.DeviceID]any{
		"@bob:example.org": {"BOB": map[string]any{}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.SyncOnce(context.Background(), SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	if len(bob.ToDeviceEvents()) != 1 {
		t.Fatalf("first decrypt: %+v %v", bob.ToDeviceEvents(), bob.ToDeviceErrors())
	}
	bob.Close()

	bobStore2, err := crypto.NewFileStore(bobDir, key)
	if err != nil {
		t.Fatal(err)
	}
	bob2, err := New(Options{HomeserverURL: srv.URL, CryptoStore: bobStore2, ShareKeysWithUnverifiedDevices: true})
	if err != nil {
		t.Fatal(err)
	}
	defer bob2.Close()
	if err := bob2.Restore(Session{UserID: "@bob:example.org", DeviceID: "BOB", AccessToken: "bob-tok", HomeserverURL: srv.URL, AuthAPI: AuthLegacy}); err != nil {
		t.Fatal(err)
	}
	if err := alice.SendEncryptedToDevice(context.Background(), event.TypeDummy, "txn2", map[id.UserID]map[id.DeviceID]any{
		"@bob:example.org": {"BOB": map[string]any{"n": 2}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob2.SyncOnce(context.Background(), SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	got := bob2.ToDeviceEvents()
	if len(got) != 1 || got[0].Type != event.TypeDummy {
		t.Fatalf("reloaded decrypt: %+v errs=%v", got, bob2.ToDeviceErrors())
	}
}

func TestToDeviceDecryptFailureIsTyped(t *testing.T) {
	hs := newE2EHS()
	hs.add("@bob:example.org", "BOB", "bob-tok")
	srv := httptest.NewServer(hs)
	defer srv.Close()
	bob := e2eClient(t, srv.URL, "@bob:example.org", "BOB", "bob-tok")
	defer bob.Close()
	if _, err := bob.UploadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	hs.mu.Lock()
	hs.byUser["@bob:example.org"]["BOB"].inbox = []map[string]any{{
		"type":   event.TypeRoomEncrypted,
		"sender": "@alice:example.org",
		"content": map[string]any{
			"algorithm":  crypto.AlgorithmOlm,
			"sender_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			"ciphertext": map[string]any{},
		},
	}}
	hs.mu.Unlock()
	if _, err := bob.SyncOnce(context.Background(), SyncOptions{Timeout: -1}); err != nil {
		t.Fatal(err)
	}
	errs := bob.ToDeviceErrors()
	if len(errs) != 1 {
		t.Fatalf("errs=%v", errs)
	}
	var de *crypto.DecryptError
	if !errors.As(errs[0], &de) {
		t.Fatalf("got %T %v", errs[0], errs[0])
	}
}

func masterKeyID(raw json.RawMessage) string {
	var obj struct {
		Keys map[string]string `json:"keys"`
	}
	_ = json.Unmarshal(raw, &obj)
	for _, pub := range obj.Keys {
		return pub
	}
	return ""
}

func mergeSignedJSON(old, incoming json.RawMessage) json.RawMessage {
	var base map[string]any
	_ = json.Unmarshal(old, &base)
	var next map[string]any
	_ = json.Unmarshal(incoming, &next)
	if base == nil {
		return incoming
	}
	baseSigs, _ := base["signatures"].(map[string]any)
	if baseSigs == nil {
		baseSigs = map[string]any{}
	}
	nextSigs, _ := next["signatures"].(map[string]any)
	for user, raw := range nextSigs {
		dst, _ := baseSigs[user].(map[string]any)
		if dst == nil {
			dst = map[string]any{}
		}
		src, _ := raw.(map[string]any)
		for k, v := range src {
			dst[k] = v
		}
		baseSigs[user] = dst
	}
	base["signatures"] = baseSigs
	out, err := json.Marshal(base)
	if err != nil {
		return incoming
	}
	return out
}
