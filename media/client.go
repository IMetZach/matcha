package media

import (
	"context"
	"fmt"
	"mime"
	"strings"

	"github.com/IMetZach/matcha/api"
)

// Content is downloaded media or a thumbnail.
type Content struct {
	Data        []byte
	ContentType string
	Filename    string
	Disposition string
}

// Client talks to the content repository through an authenticated api.Client.
type Client struct {
	api *api.Client
}

// New wraps apiClient. apiClient must already hold a homeserver URL and,
// for authenticated calls, an access token.
func New(apiClient *api.Client) *Client {
	return &Client{api: apiClient}
}

// Config fetches GET /_matrix/client/v1/media/config.
func (c *Client) Config(ctx context.Context) (*api.MediaConfig, error) {
	if c == nil || c.api == nil {
		return nil, fmt.Errorf("media: no API client")
	}
	return c.api.GetMediaConfig(ctx)
}

// UploadOptions names an upload.
type UploadOptions struct {
	Filename    string
	ContentType string
}

// UploadEncrypted encrypts data, uploads the ciphertext, and returns the
// EncryptedFile metadata that belongs in the room event.
func (c *Client) UploadEncrypted(ctx context.Context, data []byte, opts UploadOptions) (*EncryptedFile, error) {
	ct, file, err := EncryptAttachment(data)
	if err != nil {
		return nil, err
	}
	if opts.ContentType == "" {
		opts.ContentType = "application/octet-stream"
	}
	mxc, err := c.Upload(ctx, ct, opts)
	if err != nil {
		return nil, err
	}
	file.URL = mxc
	return &file, nil
}

// DownloadEncrypted downloads an EncryptedFile by its mxc URL and returns
// the plaintext after the ciphertext hash checks out. Encrypted thumbnails
// use this path because the thumbnail endpoint would scale the ciphertext.
func (c *Client) DownloadEncrypted(ctx context.Context, file EncryptedFile, opts DownloadOptions) ([]byte, error) {
	got, err := c.Download(ctx, file.URL, opts)
	if err != nil {
		return nil, err
	}
	return DecryptAttachment(got.Data, file)
}

// Upload posts bytes and returns the mxc:// URI.
func (c *Client) Upload(ctx context.Context, data []byte, opts UploadOptions) (string, error) {
	if c == nil || c.api == nil {
		return "", fmt.Errorf("media: no API client")
	}
	return c.api.UploadMedia(ctx, data, api.UploadOptions{
		Filename:    opts.Filename,
		ContentType: opts.ContentType,
	})
}

// DownloadOptions configures a media download.
type DownloadOptions struct {
	// Filename, when set, is requested in the download path.
	Filename  string
	TimeoutMS int
	MaxBytes  int64
}

// Download fetches mxc through GET /_matrix/client/v1/media/download.
func (c *Client) Download(ctx context.Context, mxc string, opts DownloadOptions) (*Content, error) {
	if c == nil || c.api == nil {
		return nil, fmt.Errorf("media: no API client")
	}
	uri, err := ParseURI(mxc)
	if err != nil {
		return nil, err
	}
	maxBytes := opts.MaxBytes
	if maxBytes == 0 {
		maxBytes = c.uploadLimit(ctx)
	}
	got, err := c.api.DownloadMedia(ctx, string(uri.ServerName), uri.MediaID, opts.Filename, api.DownloadOptions{
		TimeoutMS:    opts.TimeoutMS,
		MaxBodyBytes: maxBytes,
	})
	if err != nil {
		return nil, err
	}
	return contentFromAPI(got), nil
}

// ThumbnailOptions configures a thumbnail request. Width and Height are required.
type ThumbnailOptions struct {
	Width     int
	Height    int
	Method    string
	TimeoutMS int
	Animated  *bool
	MaxBytes  int64
}

// Thumbnail fetches GET /_matrix/client/v1/media/thumbnail.
func (c *Client) Thumbnail(ctx context.Context, mxc string, opts ThumbnailOptions) (*Content, error) {
	if c == nil || c.api == nil {
		return nil, fmt.Errorf("media: no API client")
	}
	uri, err := ParseURI(mxc)
	if err != nil {
		return nil, err
	}
	maxBytes := opts.MaxBytes
	if maxBytes == 0 {
		maxBytes = c.uploadLimit(ctx)
	}
	got, err := c.api.Thumbnail(ctx, string(uri.ServerName), uri.MediaID, api.ThumbnailOptions{
		Width:        opts.Width,
		Height:       opts.Height,
		Method:       opts.Method,
		TimeoutMS:    opts.TimeoutMS,
		Animated:     opts.Animated,
		MaxBodyBytes: maxBytes,
	})
	if err != nil {
		return nil, err
	}
	return contentFromAPI(got), nil
}

func (c *Client) uploadLimit(ctx context.Context) int64 {
	cfg, err := c.api.GetMediaConfig(ctx)
	if err != nil || cfg == nil || cfg.UploadSize <= 0 {
		return 0
	}
	return cfg.UploadSize
}

func contentFromAPI(got *api.MediaContent) *Content {
	if got == nil {
		return &Content{}
	}
	return &Content{
		Data:        got.Data,
		ContentType: got.ContentType,
		Filename:    filenameFromDisposition(got.ContentDisposition),
		Disposition: got.ContentDisposition,
	}
}

func filenameFromDisposition(header string) string {
	if header == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(header)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(params["filename"])
}
