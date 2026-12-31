package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestBearerOnlyAndNoQueryToken(t *testing.T) {
	var gotAuth, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c.SetAccessToken("secret-token")
	var dest map[string]any
	if err := c.GetJSON(context.Background(), "/_matrix/client/v3/account/whoami", true, &dest); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer secret-token" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if gotQuery != "" {
		t.Fatalf("query = %q, tokens must not appear on the query string", gotQuery)
	}

	_, err = c.Do(context.Background(), Request{
		Method: http.MethodGet,
		Path:   "/x",
		Query:  map[string][]string{"access_token": {"nope"}},
	})
	if err == nil {
		t.Fatal("expected query token to be rejected")
	}
}

func TestLimitExceededRetries(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "limit_exceeded.json"))
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write(fixture)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"versions":["v1.20"]}`))
	}))
	defer srv.Close()

	c, err := New(Options{BaseURL: srv.URL, MaxRetries: 3})
	if err != nil {
		t.Fatal(err)
	}
	var waited time.Duration
	c.SetSleep(func(ctx context.Context, d time.Duration) error {
		waited = d
		return nil
	})
	var dest struct {
		Versions []string `json:"versions"`
	}
	if err := c.GetJSON(context.Background(), "/_matrix/client/versions", false, &dest); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 {
		t.Fatalf("hits = %d, want 2", hits.Load())
	}
	if waited != 5*time.Millisecond {
		t.Fatalf("waited %v, want retry_after_ms", waited)
	}
}

func TestRetryAfterHeaderPreferred(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"errcode":"M_LIMIT_EXCEEDED","error":"slow down","retry_after_ms":5}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	var waited time.Duration
	c.SetSleep(func(ctx context.Context, d time.Duration) error {
		waited = d
		return nil
	})
	if err := c.GetJSON(context.Background(), "/x", false, nil); err != nil {
		t.Fatal(err)
	}
	if waited != time.Second {
		t.Fatalf("waited %v, want Retry-After header", waited)
	}
}

func TestSoftLogoutError(t *testing.T) {
	soft, err := os.ReadFile(filepath.Join("testdata", "unknown_token_soft.json"))
	if err != nil {
		t.Fatal(err)
	}
	hard, err := os.ReadFile(filepath.Join("testdata", "unknown_token_hard.json"))
	if err != nil {
		t.Fatal(err)
	}

	serve := func(body []byte) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write(body)
		}))
	}

	srv := serve(soft)
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL, MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	err = c.GetJSON(context.Background(), "/whoami", true, nil)
	var softErr *SoftLogoutError
	if !errors.As(err, &softErr) {
		t.Fatalf("got %T %v, want SoftLogoutError", err, err)
	}
	if !errors.Is(err, ErrUnknownToken) {
		t.Fatal("soft logout should unwrap to M_UNKNOWN_TOKEN")
	}

	srv2 := serve(hard)
	defer srv2.Close()
	c2, err := New(Options{BaseURL: srv2.URL, MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	err = c2.GetJSON(context.Background(), "/whoami", true, nil)
	if errors.As(err, &softErr) {
		t.Fatal("hard unknown token must not be a soft logout")
	}
	if !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("got %v", err)
	}
}

func TestContextCancelsBackoff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"errcode":"M_LIMIT_EXCEEDED","error":"nope","retry_after_ms":60000}`))
	}))
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.SetSleep(func(ctx context.Context, d time.Duration) error {
		cancel()
		return defaultSleep(ctx, d)
	})
	err = c.GetJSON(ctx, "/x", false, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want canceled", err)
	}
}

func TestTxnIDReuseShape(t *testing.T) {
	var ids TxnIDs
	a := ids.Next()
	b := ids.Next()
	if a == "" || b == "" || a == b {
		t.Fatalf("txn ids %q %q", a, b)
	}
	if NewTxnID() == "" {
		t.Fatal("empty txn id")
	}
}

func TestTrailingSlashBaseURL(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.GetJSON(context.Background(), "/_matrix/client/versions", false, nil); err != nil {
		t.Fatal(err)
	}
	if path != "/_matrix/client/versions" {
		t.Fatalf("path = %q", path)
	}
}

func TestPostDefaultEmptyJSON(t *testing.T) {
	var body []byte
	var ctype string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctype = r.Header.Get("Content-Type")
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.PostJSON(context.Background(), "/_matrix/client/v3/refresh", false, map[string]string{"refresh_token": "r"}, nil); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]string
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["refresh_token"] != "r" {
		t.Fatalf("body = %s", body)
	}
	if ctype != "application/json" {
		t.Fatalf("content-type = %q", ctype)
	}
}
