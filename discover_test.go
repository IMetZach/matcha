package matcha

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDiscoverWellKnownAndVersions(t *testing.T) {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/matrix/client", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"m.homeserver": map[string]string{"base_url": srv.URL + "/"},
		})
	})
	mux.HandleFunc("/_matrix/client/versions", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"versions": []string{"v1.20"},
		})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	got, err := DiscoverURL(context.Background(), srv.URL+"/.well-known/matrix/client", "example.org", DiscoverOptions{
		Scheme: "http",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !got.UsedWellKnown {
		t.Fatal("expected well-known")
	}
	if got.HomeserverURL != srv.URL {
		t.Fatalf("homeserver = %q, want %q", got.HomeserverURL, srv.URL)
	}
	if got.Versions == nil || !got.Versions.Supports("v1.20") {
		t.Fatalf("versions = %+v", got.Versions)
	}
}

func TestDiscoverFallbackOn404(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/_matrix/client/versions", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"versions": []string{"v1.11"}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	host := srv.Listener.Addr().String()
	wk := srv.URL + "/.well-known/matrix/client"
	got, err := DiscoverURL(context.Background(), wk, host, DiscoverOptions{Scheme: "http"})
	if err != nil {
		t.Fatal(err)
	}
	if got.UsedWellKnown {
		t.Fatal("404 should fall back")
	}
	if got.HomeserverURL != "http://"+host {
		t.Fatalf("fallback = %q", got.HomeserverURL)
	}
}

func TestDiscoverRejectsBadBaseURL(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/matrix/client", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"m.homeserver":{"base_url":":not-a-url"}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, err := DiscoverURL(context.Background(), srv.URL+"/.well-known/matrix/client", "example.org", DiscoverOptions{
		Scheme:            "http",
		SkipVersionsCheck: true,
	})
	if err == nil {
		t.Fatal("expected invalid base_url to fail")
	}
}
