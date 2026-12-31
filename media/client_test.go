package media

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/IMetZach/matcha/api"
)

type mediaFake struct {
	mu         sync.Mutex
	paths      []string
	uploadType string
	uploadName string
	uploadBody []byte
	auth       []string
	cdnAuth    string
	cdnHit     bool
}

func (f *mediaFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, r.URL.Path)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	if r.URL.Query().Get("access_token") != "" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN","error":"token on query"}`))
		return
	}
	if strings.HasPrefix(r.URL.Path, "/_matrix/media/v3/download") ||
		strings.HasPrefix(r.URL.Path, "/_matrix/media/v3/thumbnail") ||
		strings.HasPrefix(r.URL.Path, "/_matrix/media/v3/config") {
		http.Error(w, "deprecated unauthenticated media", http.StatusGone)
		return
	}
	if r.Header.Get("Authorization") != "Bearer access" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errcode":"M_MISSING_TOKEN"}`))
		return
	}
	switch {
	case r.URL.Path == "/_matrix/client/v1/media/config" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"m.upload.size":1048576}`))
	case r.URL.Path == "/_matrix/media/v3/upload" && r.Method == http.MethodPost:
		body, _ := io.ReadAll(r.Body)
		f.uploadBody = body
		f.uploadType = r.Header.Get("Content-Type")
		f.uploadName = r.URL.Query().Get("filename")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"content_uri":"mxc://example.org/AbCdEf"}`))
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v1/media/download/") && r.Method == http.MethodGet:
		http.Redirect(w, r, "/cdn/file", http.StatusTemporaryRedirect)
	case strings.HasPrefix(r.URL.Path, "/_matrix/client/v1/media/thumbnail/") && r.Method == http.MethodGet:
		if r.URL.Query().Get("width") != "32" || r.URL.Query().Get("height") != "32" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Content-Disposition", `inline; filename="thumbnail.png"`)
		_, _ = w.Write([]byte("png-thumb"))
	case r.URL.Path == "/cdn/file":
		f.cdnHit = true
		f.cdnAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Disposition", `attachment; filename="note.txt"`)
		_, _ = w.Write([]byte("hello-media"))
	default:
		http.NotFound(w, r)
	}
}

func TestParseURI(t *testing.T) {
	u, err := ParseURI("mxc://example.org/AbCdEf")
	if err != nil {
		t.Fatal(err)
	}
	if u.ServerName != "example.org" || u.MediaID != "AbCdEf" || u.String() != "mxc://example.org/AbCdEf" {
		t.Fatalf("uri = %+v", u)
	}
	if _, err := ParseURI("https://example.org/x"); err == nil {
		t.Fatal("expected parse error")
	}
	if _, err := ParseURI("mxc://example.org/a/b"); err == nil {
		t.Fatal("expected extra path error")
	}
}

func TestAuthenticatedMediaRoundTrip(t *testing.T) {
	fake := &mediaFake{}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	apiClient, err := api.New(api.Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	apiClient.SetAccessToken("access")
	mc := New(apiClient)
	ctx := context.Background()

	cfg, err := mc.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UploadSize != 1048576 {
		t.Fatalf("upload size = %d", cfg.UploadSize)
	}

	mxc, err := mc.Upload(ctx, []byte("payload"), UploadOptions{
		Filename:    "note.txt",
		ContentType: "text/plain",
	})
	if err != nil {
		t.Fatal(err)
	}
	if mxc != "mxc://example.org/AbCdEf" {
		t.Fatalf("mxc = %s", mxc)
	}
	fake.mu.Lock()
	if !bytes.Equal(fake.uploadBody, []byte("payload")) || fake.uploadType != "text/plain" || fake.uploadName != "note.txt" {
		t.Fatalf("upload = body %q type %q name %q", fake.uploadBody, fake.uploadType, fake.uploadName)
	}
	fake.mu.Unlock()

	got, err := mc.Download(ctx, mxc, DownloadOptions{Filename: "note.txt", TimeoutMS: 1000, MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Data) != "hello-media" || got.ContentType != "text/plain" || got.Filename != "note.txt" {
		t.Fatalf("download = %+v", got)
	}
	fake.mu.Lock()
	if !fake.cdnHit {
		t.Fatal("expected 307 redirect to CDN path")
	}
	for _, p := range fake.paths {
		if strings.Contains(p, "/_matrix/media/v3/download") || strings.Contains(p, "/_matrix/media/v3/thumbnail") {
			t.Fatalf("used deprecated media path %s", p)
		}
		if strings.HasPrefix(p, "/_matrix/client/v1/media/download/") && !strings.Contains(p, "/example.org/AbCdEf") {
			t.Fatalf("download path = %s", p)
		}
	}
	for i, a := range fake.auth {
		if fake.paths[i] != "/cdn/file" && a != "Bearer access" {
			t.Fatalf("auth on %s = %q", fake.paths[i], a)
		}
	}
	fake.mu.Unlock()

	thumb, err := mc.Thumbnail(ctx, mxc, ThumbnailOptions{Width: 32, Height: 32, Method: "crop", MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if string(thumb.Data) != "png-thumb" || thumb.Filename != "thumbnail.png" {
		t.Fatalf("thumbnail = %+v", thumb)
	}
}

func TestCrossOriginRedirectDropsBearer(t *testing.T) {
	var cdnAuth, cdnQuery string
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnAuth = r.Header.Get("Authorization")
		cdnQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("cdn-bytes"))
	}))
	defer cdn.Close()

	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("access_token") != "" {
			t.Errorf("token on query: %s", r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "Bearer access" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, cdn.URL+"/obj", http.StatusTemporaryRedirect)
	}))
	defer hs.Close()

	apiClient, err := api.New(api.Options{BaseURL: hs.URL})
	if err != nil {
		t.Fatal(err)
	}
	apiClient.SetAccessToken("access")
	got, err := New(apiClient).Download(context.Background(), "mxc://example.org/xyz", DownloadOptions{MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Data) != "cdn-bytes" {
		t.Fatalf("data = %q", got.Data)
	}
	if cdnAuth != "" {
		t.Fatalf("CDN saw Authorization %q", cdnAuth)
	}
	if cdnQuery != "" {
		t.Fatalf("CDN query = %q", cdnQuery)
	}
}

func TestMediaBodyLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(bytes.Repeat([]byte("x"), 32))
	}))
	defer srv.Close()
	apiClient, err := api.New(api.Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	apiClient.SetAccessToken("access")
	_, err = New(apiClient).Download(context.Background(), "mxc://example.org/big", DownloadOptions{MaxBytes: 16})
	if err == nil {
		t.Fatal("expected body limit error")
	}
}
