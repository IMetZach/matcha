package matcha

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/id"
)

type deviceFake struct {
	mu       sync.Mutex
	devices  map[string]api.Device
	needUIA  bool
	password string
	user     string
}

func newDeviceFake() *deviceFake {
	return &deviceFake{
		devices: map[string]api.Device{
			"DEV":  {DeviceID: "DEV", DisplayName: "laptop"},
			"OLD":  {DeviceID: "OLD", DisplayName: "phone"},
			"GONE": {DeviceID: "GONE", DisplayName: "tablet"},
		},
		needUIA:  true,
		password: "secret",
		user:     "@alice:example.org",
	}
}

func (f *deviceFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	case r.URL.Path == "/_matrix/client/v3/devices" && r.Method == http.MethodGet:
		var list []api.Device
		for _, d := range f.devices {
			list = append(list, d)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"devices": list})
	case r.URL.Path == "/_matrix/client/v3/devices/OLD" && r.Method == http.MethodPut:
		var req struct {
			DisplayName string `json:"display_name"`
		}
		_ = json.Unmarshal(body, &req)
		d := f.devices["OLD"]
		d.DisplayName = req.DisplayName
		f.devices["OLD"] = d
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/_matrix/client/v3/devices/OLD" && r.Method == http.MethodDelete:
		f.handleDelete(w, body, []string{"OLD"})
	case r.URL.Path == "/_matrix/client/v3/delete_devices" && r.Method == http.MethodPost:
		var req api.DeleteDeviceRequest
		_ = json.Unmarshal(body, &req)
		f.handleDelete(w, body, req.Devices)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errcode":"M_UNRECOGNIZED"}`))
	}
}

func (f *deviceFake) handleDelete(w http.ResponseWriter, body []byte, ids []string) {
	var req struct {
		Auth *api.AuthDict `json:"auth"`
	}
	_ = json.Unmarshal(body, &req)
	if f.needUIA {
		ok := req.Auth != nil && req.Auth.Type == api.AuthPassword && req.Auth.Password == f.password && req.Auth.Session == "uia-session"
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"session":"uia-session","flows":[{"stages":["m.login.password"]}]}`))
			return
		}
	}
	for _, id := range ids {
		delete(f.devices, id)
	}
	_, _ = w.Write([]byte(`{}`))
}

func TestListRenameDeleteDevices(t *testing.T) {
	fake := newDeviceFake()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	c := loggedInClient(t, srv.URL)
	defer c.Close()
	ctx := context.Background()

	list, err := c.ListDevices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("devices = %d", len(list))
	}
	if err := c.RenameDevice(ctx, "OLD", "desk phone"); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	if fake.devices["OLD"].DisplayName != "desk phone" {
		t.Fatalf("rename = %q", fake.devices["OLD"].DisplayName)
	}
	fake.mu.Unlock()

	err = c.DeleteDevice(ctx, "OLD", "")
	var need *UIANeededError
	if err == nil || !asUIA(err, &need) {
		t.Fatalf("expected UIA, got %v", err)
	}
	if err := c.DeleteDevice(ctx, "OLD", "secret"); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	if _, ok := fake.devices["OLD"]; ok {
		t.Fatal("device still present")
	}
	fake.mu.Unlock()

	if err := c.DeleteDevices(ctx, []id.DeviceID{"GONE"}, "secret"); err != nil {
		t.Fatal(err)
	}
}

func TestOAuthDeleteDeviceRejected(t *testing.T) {
	c, err := New(Options{HomeserverURL: "http://127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Restore(Session{
		UserID:      "@alice:example.org",
		DeviceID:    "DEV",
		AccessToken: "access",
		AuthAPI:     AuthOAuth,
	}); err != nil {
		t.Fatal(err)
	}
	err = c.DeleteDevice(context.Background(), "OLD", "secret")
	var oe *OAuthDeviceDeleteError
	if err == nil {
		t.Fatal("expected OAuth device delete error")
	}
	if _, ok := err.(*OAuthDeviceDeleteError); !ok {
		t.Fatalf("err = %T %v", err, err)
	}
	_ = oe
}

func asUIA(err error, dest **UIANeededError) bool {
	u, ok := err.(*UIANeededError)
	if ok {
		*dest = u
	}
	return ok
}
