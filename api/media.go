package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// defaultMediaBodyBytes is used when the caller does not set a download cap
// and the homeserver has not advertised m.upload.size. 50 MiB matches the
// spec example for media config.
const defaultMediaBodyBytes = 50 << 20

// MediaConfig is GET /_matrix/client/v1/media/config.
type MediaConfig struct {
	UploadSize int64 `json:"m.upload.size,omitempty"`
}

// MediaContent is a downloaded media object or thumbnail.
type MediaContent struct {
	Data               []byte
	ContentType        string
	ContentDisposition string
}

// DownloadOptions configures authenticated media download and thumbnail.
type DownloadOptions struct {
	TimeoutMS    int
	MaxBodyBytes int64
}

// ThumbnailOptions configures GET /_matrix/client/v1/media/thumbnail.
type ThumbnailOptions struct {
	Width        int
	Height       int
	Method       string
	TimeoutMS    int
	Animated     *bool
	MaxBodyBytes int64
}

// UploadOptions configures POST /_matrix/media/v3/upload.
type UploadOptions struct {
	Filename    string
	ContentType string
}

// GetMediaConfig fetches authenticated content-repository configuration.
func (c *Client) GetMediaConfig(ctx context.Context) (*MediaConfig, error) {
	var out MediaConfig
	if err := c.GetJSON(ctx, "/_matrix/client/v1/media/config", true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UploadMedia posts raw bytes to POST /_matrix/media/v3/upload. The
// deprecated unauthenticated media endpoints are unused.
func (c *Client) UploadMedia(ctx context.Context, data []byte, opts UploadOptions) (string, error) {
	contentType := opts.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	q := url.Values{}
	if opts.Filename != "" {
		q.Set("filename", opts.Filename)
	}
	if data == nil {
		data = []byte{}
	}
	var dest struct {
		ContentURI string `json:"content_uri"`
	}
	_, err := c.Do(ctx, Request{
		Method:      http.MethodPost,
		Path:        "/_matrix/media/v3/upload",
		Query:       q,
		RawBody:     data,
		ContentType: contentType,
		Auth:        true,
		Dest:        &dest,
	})
	if err != nil {
		return "", err
	}
	if dest.ContentURI == "" {
		return "", fmt.Errorf("api: upload missing content_uri")
	}
	return dest.ContentURI, nil
}

// DownloadMedia fetches authenticated media. fileName, when set, is appended
// so the server can put that name in Content-Disposition.
func (c *Client) DownloadMedia(ctx context.Context, serverName, mediaID, fileName string, opts DownloadOptions) (*MediaContent, error) {
	path := "/_matrix/client/v1/media/download/" + serverName + "/" + mediaID
	if fileName != "" {
		path += "/" + fileName
	}
	q := url.Values{}
	if opts.TimeoutMS > 0 {
		q.Set("timeout_ms", strconv.Itoa(opts.TimeoutMS))
	}
	return c.getMedia(ctx, path, q, mediaLimit(opts.MaxBodyBytes))
}

// Thumbnail fetches an authenticated thumbnail.
func (c *Client) Thumbnail(ctx context.Context, serverName, mediaID string, opts ThumbnailOptions) (*MediaContent, error) {
	if opts.Width <= 0 || opts.Height <= 0 {
		return nil, fmt.Errorf("api: thumbnail width and height must be positive")
	}
	path := "/_matrix/client/v1/media/thumbnail/" + serverName + "/" + mediaID
	q := url.Values{}
	q.Set("width", strconv.Itoa(opts.Width))
	q.Set("height", strconv.Itoa(opts.Height))
	if opts.Method != "" {
		q.Set("method", opts.Method)
	}
	if opts.TimeoutMS > 0 {
		q.Set("timeout_ms", strconv.Itoa(opts.TimeoutMS))
	}
	if opts.Animated != nil {
		q.Set("animated", strconv.FormatBool(*opts.Animated))
	}
	return c.getMedia(ctx, path, q, mediaLimit(opts.MaxBodyBytes))
}

func (c *Client) getMedia(ctx context.Context, path string, q url.Values, maxBytes int64) (*MediaContent, error) {
	resp, err := c.Do(ctx, Request{
		Method:       http.MethodGet,
		Path:         path,
		Query:        q,
		Auth:         true,
		Accept:       "*/*",
		MaxBodyBytes: maxBytes,
	})
	if err != nil {
		return nil, err
	}
	return &MediaContent{
		Data:               resp.Body,
		ContentType:        resp.Header.Get("Content-Type"),
		ContentDisposition: resp.Header.Get("Content-Disposition"),
	}, nil
}

func mediaLimit(n int64) int64 {
	if n > 0 {
		return n
	}
	return defaultMediaBodyBytes
}
