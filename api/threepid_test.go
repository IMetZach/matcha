package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestThreePIDAndInviteAPI(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/v3/account/3pid", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"threepids":[{"medium":"email","address":"a@example.org","added_at":1,"validated_at":1}]}`))
	})
	mux.HandleFunc("/_matrix/client/v3/account/3pid/bind", func(w http.ResponseWriter, r *http.Request) {
		var req BindThreePIDRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.IDServer != "id.example.org" {
			t.Errorf("id_server = %q", req.IDServer)
		}
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("/_matrix/client/v3/rooms/!r:example.org/invite", func(w http.ResponseWriter, r *http.Request) {
		var req InviteThirdPartyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Address != "b@example.org" || req.Medium != "email" {
			t.Errorf("invite = %+v", req)
		}
		_, _ = w.Write([]byte(`{}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.SetAccessToken("access")
	ctx := context.Background()
	list, err := c.ListThreePIDs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.ThreePIDs) != 1 {
		t.Fatalf("list = %+v", list)
	}
	if err := c.BindThreePID(ctx, BindThreePIDRequest{
		ClientSecret:  "s",
		SID:           "sid",
		IDServer:      "id.example.org",
		IDAccessToken: "tok",
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.InviteThirdParty(ctx, "!r:example.org", InviteThirdPartyRequest{
		IDServer: "id.example.org",
		Medium:   "email",
		Address:  "b@example.org",
	}); err != nil {
		t.Fatal(err)
	}
}
