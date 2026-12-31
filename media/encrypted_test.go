package media

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/id"
)

func TestEncryptDecryptAttachment(t *testing.T) {
	plain := []byte("secret photo bytes")
	ct, file, err := EncryptAttachment(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ct, plain) {
		t.Fatal("ciphertext matched plaintext")
	}
	iv, err := id.DecodeUnpadded(file.IV)
	if err != nil {
		t.Fatal(err)
	}
	if len(iv) != 16 {
		t.Fatalf("iv length %d", len(iv))
	}
	for _, b := range iv[8:] {
		if b != 0 {
			t.Fatalf("counter suffix not zero: %v", iv)
		}
	}
	if file.Key.Alg != "A256CTR" || file.Key.Kty != "oct" || !file.Key.Ext || file.V != "v2" {
		t.Fatalf("jwk %+v", file)
	}
	if _, err := id.DecodeUnpaddedURL(file.Key.K); err != nil {
		t.Fatal(err)
	}
	got, err := DecryptAttachment(ct, file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q", got)
	}
	ct[0] ^= 0xff
	if _, err := DecryptAttachment(ct, file); err == nil {
		t.Fatal("expected hash mismatch")
	}
}

func TestSpecExampleIVHasZeroCounter(t *testing.T) {
	iv, err := id.DecodeUnpadded("w+sE15fzSc0AAAAAAAAAAA")
	if err != nil {
		t.Fatal(err)
	}
	if len(iv) != 16 {
		t.Fatalf("iv length %d", len(iv))
	}
	for _, b := range iv[8:] {
		if b != 0 {
			t.Fatalf("spec IV counter suffix not zero: %v", iv)
		}
	}
}

func TestEncryptDecryptEmptyAttachment(t *testing.T) {
	ct, file, err := EncryptAttachment(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptAttachment(ct, file)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("got %q", got)
	}
}

func TestEncryptedUploadDownload(t *testing.T) {
	var stored []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/_matrix/client/v1/media/config":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"m.upload.size":1048576}`))
		case r.URL.Path == "/_matrix/media/v3/upload" && r.Method == http.MethodPost:
			stored, _ = io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"content_uri":"mxc://example.org/EncFile"}`))
		case strings.HasPrefix(r.URL.Path, "/_matrix/client/v1/media/download/"):
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(stored)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	apiClient, err := api.New(api.Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	apiClient.SetAccessToken("access")
	mc := New(apiClient)
	plain := []byte("attachment-round-trip")
	file, err := mc.UploadEncrypted(context.Background(), plain, UploadOptions{Filename: "a.bin"})
	if err != nil {
		t.Fatal(err)
	}
	if file.URL != "mxc://example.org/EncFile" {
		t.Fatalf("url %s", file.URL)
	}
	if bytes.Equal(stored, plain) {
		t.Fatal("homeserver received plaintext")
	}
	got, err := mc.DownloadEncrypted(context.Background(), *file, DownloadOptions{MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q", got)
	}
}
