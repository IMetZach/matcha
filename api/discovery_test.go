package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestFetchWellKnownFollowsRedirects(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "well_known.json"))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	var final *httptest.Server
	mux.HandleFunc("/.well-known/matrix/client", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL+"/wk", http.StatusFound)
	})
	mux.HandleFunc("/wk", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture)
	})
	final = httptest.NewServer(mux)
	defer final.Close()

	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.FetchWellKnown(context.Background(), final.URL+"/.well-known/matrix/client")
	if err != nil {
		t.Fatal(err)
	}
	if got.Ignored || got.Info == nil || got.Info.Homeserver == nil {
		t.Fatalf("result = %+v", got)
	}
	if got.Info.Homeserver.BaseURL != "https://matrix.example.com" {
		t.Fatalf("base_url = %q", got.Info.Homeserver.BaseURL)
	}
}

func TestFetchWellKnownRedirectLoop(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/.well-known/matrix/client", http.StatusFound)
	}))
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.FetchWellKnown(context.Background(), srv.URL+"/.well-known/matrix/client")
	if err == nil {
		t.Fatal("expected redirect loop error")
	}
}

func TestFetchWellKnown404Ignored(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	c, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.FetchWellKnown(context.Background(), srv.URL+"/.well-known/matrix/client")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Ignored {
		t.Fatal("404 should be ignored")
	}
}

func TestVersionsAndCapabilities(t *testing.T) {
	versions, err := os.ReadFile(filepath.Join("testdata", "versions.json"))
	if err != nil {
		t.Fatal(err)
	}
	caps, err := os.ReadFile(filepath.Join("testdata", "capabilities.json"))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/versions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(versions)
	})
	mux.HandleFunc("/_matrix/client/v3/capabilities", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errcode":"M_MISSING_TOKEN","error":"missing"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(caps)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.GetVersions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !v.Supports("v1.20") || !v.Unstable("org.example.my_feature") {
		t.Fatalf("versions = %+v", v)
	}

	c.SetAccessToken("tok")
	cap, err := c.GetCapabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cap.ChangePassword == nil || cap.ChangePassword.Enabled {
		t.Fatalf("change_password = %+v", cap.ChangePassword)
	}
	if cap.RoomVersions == nil || cap.RoomVersions.Default != "12" {
		t.Fatalf("room versions = %+v", cap.RoomVersions)
	}
	if _, ok := cap.Raw["com.example.custom.ratelimit"]; !ok {
		t.Fatal("custom capability missing from Raw")
	}
}

func TestValidateHomeserverURL(t *testing.T) {
	got, err := ValidateHomeserverURL("https://matrix.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://matrix.example.com" {
		t.Fatalf("got %q", got)
	}
	if _, err := ValidateHomeserverURL("not a url"); err == nil {
		t.Fatal("expected error")
	}
}
