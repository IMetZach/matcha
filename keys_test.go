package matcha

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/id"
)

type keysHS struct {
	mu         sync.Mutex
	user       string
	device     string
	token      string
	deviceKeys json.RawMessage
	otks       map[string]json.RawMessage
	fallback   json.RawMessage
	fallbackID string
	claimed    int
}

func newKeysHS() *keysHS {
	return &keysHS{
		user:   "@alice:example.org",
		device: "ALICEDEV",
		token:  "tok",
		otks:   map[string]json.RawMessage{},
	}
}

func (h *keysHS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer "+h.token {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN","error":"unknown"}`))
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case r.URL.Path == "/_matrix/client/v3/keys/upload" && r.Method == http.MethodPost:
		var body struct {
			DeviceKeys   json.RawMessage            `json:"device_keys"`
			OneTimeKeys  map[string]json.RawMessage `json:"one_time_keys"`
			FallbackKeys map[string]json.RawMessage `json:"fallback_keys"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.DeviceKeys) > 0 {
			h.deviceKeys = body.DeviceKeys
		}
		for k, v := range body.OneTimeKeys {
			h.otks[k] = v
		}
		for k, v := range body.FallbackKeys {
			h.fallback = v
			h.fallbackID = k
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"one_time_key_counts": map[string]int{"signed_curve25519": len(h.otks)},
		})
	case r.URL.Path == "/_matrix/client/v3/keys/query" && r.Method == http.MethodPost:
		out := map[string]any{"device_keys": map[string]any{}, "failures": map[string]any{}}
		if len(h.deviceKeys) > 0 {
			out["device_keys"] = map[string]any{
				h.user: map[string]any{h.device: json.RawMessage(h.deviceKeys)},
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.URL.Path == "/_matrix/client/v3/keys/claim" && r.Method == http.MethodPost:
		keys := map[string]any{}
		for id, raw := range h.otks {
			keys[id] = json.RawMessage(raw)
			delete(h.otks, id)
			h.claimed++
			break
		}
		if len(keys) == 0 && len(h.fallback) > 0 {
			keys[h.fallbackID] = json.RawMessage(h.fallback)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"failures": map[string]any{},
			"one_time_keys": map[string]any{
				h.user: map[string]any{h.device: keys},
			},
		})
	case r.URL.Path == "/_matrix/client/v3/keys/changes":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"changed": []string{h.user},
			"left":    []string{},
		})
	case r.URL.Path == "/_matrix/client/v3/logout":
		_, _ = w.Write([]byte(`{}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func loggedInKeysClient(t *testing.T, hsURL string) *Client {
	t.Helper()
	c, err := New(Options{HomeserverURL: hsURL})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Restore(Session{
		UserID:        "@alice:example.org",
		DeviceID:      "ALICEDEV",
		AccessToken:   "tok",
		HomeserverURL: hsURL,
		AuthAPI:       AuthLegacy,
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestUploadQueryClaimKeys(t *testing.T) {
	hs := newKeysHS()
	srv := httptest.NewServer(hs)
	defer srv.Close()
	c := loggedInKeysClient(t, srv.URL)
	defer c.Close()

	resp, err := c.UploadKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if resp.OneTimeKeyCounts[crypto.KeyAlgSignedCurve25519] == 0 {
		t.Fatalf("counts: %+v", resp.OneTimeKeyCounts)
	}
	got, err := c.QueryKeys(context.Background(), map[id.UserID][]id.DeviceID{
		"@alice:example.org": nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	dk := got["@alice:example.org"]["ALICEDEV"]
	if dk.Ed25519 == "" || dk.Curve25519 == "" {
		t.Fatalf("device keys: %+v", dk)
	}
	claimed, err := c.ClaimKeys(context.Background(), map[id.UserID][]id.DeviceID{
		"@alice:example.org": {"ALICEDEV"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 1 || len(claimed[0].Public) != crypto.KeySize {
		t.Fatalf("claimed: %+v", claimed)
	}
	changes, err := c.KeyChanges(context.Background(), "s0", "s1")
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Changed) != 1 {
		t.Fatalf("changes: %+v", changes)
	}
}

func TestHardLogoutClearsCryptoStore(t *testing.T) {
	hs := newKeysHS()
	srv := httptest.NewServer(hs)
	defer srv.Close()
	c := loggedInKeysClient(t, srv.URL)
	defer c.Close()
	if _, err := c.Account(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	acct, err := c.CryptoStore().Account(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if acct != nil {
		t.Fatal("hard logout kept the crypto store")
	}
}

func TestSoftLogoutKeepsCryptoStore(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_UNKNOWN_TOKEN","error":"expired","soft_logout":true}`))
	}))
	defer srv.Close()
	c := loggedInKeysClient(t, srv.URL)
	defer c.Close()
	if _, err := c.Account(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, err := c.Whoami(context.Background())
	if !IsSoftLogout(err) {
		t.Fatalf("got %v, want soft logout", err)
	}
	acct, err := c.CryptoStore().Account(context.Background())
	if err != nil || acct == nil {
		t.Fatal("soft logout cleared the crypto store")
	}
}
