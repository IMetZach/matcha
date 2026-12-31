package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxRetries = 5
	defaultMaxBackoff = 30 * time.Second
	defaultUserAgent  = "matcha"
	maxBodyBytes      = 16 << 20
)

type sleeper func(context.Context, time.Duration) error

// Options configures an HTTP Client.
type Options struct {
	// HTTPClient is the underlying client. A default client is used when nil.
	HTTPClient *http.Client
	// BaseURL is the homeserver base URL, with or without a trailing slash.
	BaseURL string
	// Logger defaults to a discard logger.
	Logger *slog.Logger
	// MaxRetries is the number of retries after the first attempt.
	// Zero uses the default of 5. Negative disables retries.
	MaxRetries int
	// MaxBackoff caps wait time between retries. Zero uses 30s.
	MaxBackoff time.Duration
	// UserAgent is sent on every request. Empty uses "matcha".
	UserAgent string
}

// Client talks to a Matrix homeserver over HTTP.
type Client struct {
	mu          sync.RWMutex
	httpClient  *http.Client
	baseURL     *url.URL
	accessToken string
	logger      *slog.Logger
	maxRetries  int
	maxBackoff  time.Duration
	userAgent   string
	sleep       sleeper
}

// Request is one HTTP call.
type Request struct {
	Method string
	Path   string
	Query  url.Values
	// Body is JSON-encoded when non-nil. Use RawBody for other encodings.
	Body any
	// RawBody is sent as-is. ContentType should be set when RawBody is used.
	RawBody []byte
	// ContentType defaults to application/json when a body is present.
	ContentType string
	// Auth sends Authorization: Bearer when an access token is set.
	// Tokens are never placed on the query string.
	Auth bool
	// AbsoluteURL, if set, is used instead of BaseURL+Path.
	AbsoluteURL string
	// Dest, if non-nil, is the JSON destination for a 2xx body.
	Dest any
	// NoRetry disables retries for this call.
	NoRetry bool
	// EmptyBody sends a request with no body even for POST/PUT.
	EmptyBody bool
	// Accept defaults to application/json.
	Accept string
	// MaxBodyBytes caps the response body. Zero uses the default 16 MiB
	// JSON limit. Media downloads set a higher cap.
	MaxBodyBytes int64
}

// Response holds status and raw body after a successful or failed call.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// New constructs a Client. BaseURL may be empty until SetBaseURL.
func New(opts Options) (*Client, error) {
	c := &Client{
		httpClient: opts.HTTPClient,
		logger:     opts.Logger,
		maxRetries: opts.MaxRetries,
		maxBackoff: opts.MaxBackoff,
		userAgent:  opts.UserAgent,
		sleep:      defaultSleep,
	}
	if c.httpClient == nil {
		// No client-wide timeout: /sync long-polls, and every call already
		// takes a context. Callers may still pass their own HTTPClient.
		c.httpClient = &http.Client{}
	}
	c.httpClient = wrapHTTPClient(c.httpClient)
	if c.logger == nil {
		c.logger = slog.New(slog.DiscardHandler)
	}
	if c.maxRetries == 0 {
		c.maxRetries = defaultMaxRetries
	}
	if c.maxRetries < 0 {
		c.maxRetries = 0
	}
	if c.maxBackoff <= 0 {
		c.maxBackoff = defaultMaxBackoff
	}
	if c.userAgent == "" {
		c.userAgent = defaultUserAgent
	}
	if opts.BaseURL != "" {
		if err := c.SetBaseURL(opts.BaseURL); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// SetSleep replaces the backoff sleeper. Tests use this to avoid waiting.
func (c *Client) SetSleep(fn func(context.Context, time.Duration) error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if fn == nil {
		c.sleep = defaultSleep
		return
	}
	c.sleep = fn
}

// SetBaseURL sets the homeserver base URL. A trailing slash is stripped.
func (c *Client) SetBaseURL(raw string) error {
	u, err := parseBaseURL(raw)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.baseURL = u
	c.mu.Unlock()
	return nil
}

// BaseURL returns the current homeserver base URL without a trailing slash.
func (c *Client) BaseURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.baseURL == nil {
		return ""
	}
	return strings.TrimRight(c.baseURL.String(), "/")
}

// SetAccessToken sets the Bearer token used when Request.Auth is true.
func (c *Client) SetAccessToken(token string) {
	c.mu.Lock()
	c.accessToken = token
	c.mu.Unlock()
}

// AccessToken returns the current access token.
func (c *Client) AccessToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.accessToken
}

// HTTPClient returns the underlying HTTP client.
func (c *Client) HTTPClient() *http.Client {
	return c.httpClient
}

// Do performs req, retrying transient failures and M_LIMIT_EXCEEDED.
func (c *Client) Do(ctx context.Context, req Request) (*Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	maxRetries := c.maxRetries
	if req.NoRetry {
		maxRetries = 0
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, retryAfter, err := c.doOnce(ctx, req)
		if err == nil {
			return resp, nil
		}
		lastErr = err

		retry := false
		var matrixErr *Error
		if AsError(err, &matrixErr) && matrixErr.Code == CodeLimitExceeded {
			retry = true
			if retryAfter == 0 {
				retryAfter = retryAfterFrom(nil, matrixErr.RetryAfterMS)
			}
		} else if resp == nil && retryableTransport(err) {
			retry = true
		}
		if !retry || attempt == maxRetries {
			return resp, err
		}

		wait := backoffDuration(attempt, retryAfter, c.maxBackoff)
		c.logger.Debug("retrying request",
			"method", req.Method,
			"path", req.Path,
			"attempt", attempt+1,
			"wait", wait,
		)
		c.mu.RLock()
		sleep := c.sleep
		c.mu.RUnlock()
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

func (c *Client) doOnce(ctx context.Context, req Request) (*Response, time.Duration, error) {
	httpReq, err := c.buildRequest(ctx, req)
	if err != nil {
		return nil, 0, err
	}

	c.logger.Debug("http request", "method", httpReq.Method, "path", httpReq.URL.Path)

	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, 0, fmt.Errorf("api: %s %s: %w", req.Method, requestPath(req), err)
	}
	defer httpResp.Body.Close()

	limit := int64(maxBodyBytes)
	if req.MaxBodyBytes > 0 {
		limit = req.MaxBodyBytes
	}
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, limit+1))
	if err != nil {
		return nil, 0, fmt.Errorf("api: read body: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, 0, fmt.Errorf("api: response body exceeds %d bytes", limit)
	}

	out := &Response{
		StatusCode: httpResp.StatusCode,
		Header:     httpResp.Header.Clone(),
		Body:       body,
	}

	if httpResp.StatusCode >= 200 && httpResp.StatusCode < 300 {
		if req.Dest != nil && len(body) > 0 {
			if err := json.Unmarshal(body, req.Dest); err != nil {
				return out, 0, fmt.Errorf("api: decode response: %w", err)
			}
		}
		return out, 0, nil
	}

	retryMS := int64(0)
	var probe struct {
		RetryAfterMS int64 `json:"retry_after_ms"`
	}
	_ = json.Unmarshal(body, &probe)
	retryMS = probe.RetryAfterMS
	wait := retryAfterFrom(httpResp, retryMS)
	return out, wait, parseErrorBody(httpResp.StatusCode, body, retryMS)
}

func (c *Client) buildRequest(ctx context.Context, req Request) (*http.Request, error) {
	if req.Method == "" {
		return nil, fmt.Errorf("api: missing HTTP method")
	}
	rawURL, err := c.resolveURL(req)
	if err != nil {
		return nil, err
	}

	var body io.Reader
	contentType := req.ContentType
	switch {
	case req.EmptyBody:
		body = nil
	case req.RawBody != nil:
		body = bytes.NewReader(req.RawBody)
		if contentType == "" {
			contentType = "application/json"
		}
	case req.Body != nil:
		encoded, err := json.Marshal(req.Body)
		if err != nil {
			return nil, fmt.Errorf("api: encode body: %w", err)
		}
		body = bytes.NewReader(encoded)
		if contentType == "" {
			contentType = "application/json"
		}
	case req.Method == http.MethodPost || req.Method == http.MethodPut:
		body = bytes.NewReader([]byte("{}"))
		if contentType == "" {
			contentType = "application/json"
		}
	}

	httpReq, err := http.NewRequestWithContext(ctx, req.Method, rawURL, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" && body != nil {
		httpReq.Header.Set("Content-Type", contentType)
	}
	accept := req.Accept
	if accept == "" {
		accept = "application/json"
	}
	httpReq.Header.Set("Accept", accept)
	httpReq.Header.Set("User-Agent", c.userAgent)

	if req.Auth {
		token := c.AccessToken()
		if token != "" {
			httpReq.Header.Set("Authorization", "Bearer "+token)
		}
	}
	return httpReq, nil
}

func (c *Client) resolveURL(req Request) (string, error) {
	var u *url.URL
	if req.AbsoluteURL != "" {
		parsed, err := url.Parse(req.AbsoluteURL)
		if err != nil {
			return "", fmt.Errorf("api: absolute URL: %w", err)
		}
		u = parsed
	} else {
		c.mu.RLock()
		base := c.baseURL
		c.mu.RUnlock()
		if base == nil {
			return "", fmt.Errorf("api: homeserver base URL is not set")
		}
		u = cloneURL(base)
		path := req.Path
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		joined := strings.TrimRight(base.Path, "/") + path
		u.Path = joined
		if escaped := escapeURLPath(joined); escaped != joined {
			u.RawPath = escaped
		}
		u.RawQuery = ""
	}
	if len(req.Query) > 0 {
		q := u.Query()
		for k, vs := range req.Query {
			for _, v := range vs {
				q.Add(k, v)
			}
		}
		u.RawQuery = q.Encode()
	}
	if tok := u.Query().Get("access_token"); tok != "" {
		return "", fmt.Errorf("api: access tokens must not be sent as query parameters")
	}
	return u.String(), nil
}

func parseBaseURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("api: empty base URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("api: base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("api: base URL must be http or https")
	}
	if u.Host == "" {
		return nil, fmt.Errorf("api: base URL missing host")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}

func cloneURL(u *url.URL) *url.URL {
	c := *u
	return &c
}

// escapeURLPath percent-encodes each path segment. Callers pass unescaped
// Matrix identifiers; '#' and other reserved characters must not leak into
// the request target unencoded.
func escapeURLPath(path string) string {
	if path == "" {
		return "/"
	}
	parts := strings.Split(path, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func requestPath(req Request) string {
	if req.AbsoluteURL != "" {
		return req.AbsoluteURL
	}
	return req.Path
}

// GetJSON is a convenience wrapper for authenticated or unauthenticated GET.
func (c *Client) GetJSON(ctx context.Context, path string, auth bool, dest any) error {
	_, err := c.Do(ctx, Request{Method: http.MethodGet, Path: path, Auth: auth, Dest: dest})
	return err
}

// PostJSON posts a JSON body.
func (c *Client) PostJSON(ctx context.Context, path string, auth bool, body, dest any) error {
	_, err := c.Do(ctx, Request{Method: http.MethodPost, Path: path, Auth: auth, Body: body, Dest: dest})
	return err
}

// PutJSON puts a JSON body. path should already include the transaction ID
// when the endpoint uses one.
func (c *Client) PutJSON(ctx context.Context, path string, auth bool, body, dest any) error {
	_, err := c.Do(ctx, Request{Method: http.MethodPut, Path: path, Auth: auth, Body: body, Dest: dest})
	return err
}

const maxHTTPRedirects = 10

// wrapHTTPClient clones base and installs redirect rules that keep Bearer
// tokens off a different origin. Go's default copies Authorization to
// another port on the same hostname, which would leak the token to a CDN.
func wrapHTTPClient(base *http.Client) *http.Client {
	if base == nil {
		base = &http.Client{}
	}
	clone := *base
	if clone.CheckRedirect == nil {
		clone.CheckRedirect = safeCheckRedirect
	}
	return &clone
}

func safeCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxHTTPRedirects {
		return fmt.Errorf("api: stopped after %d redirects", maxHTTPRedirects)
	}
	if req.URL != nil && req.URL.Query().Get("access_token") != "" {
		return fmt.Errorf("api: redirect URL must not carry an access token")
	}
	if len(via) > 0 && via[0].URL != nil && req.URL != nil && !sameOrigin(via[0].URL, req.URL) {
		req.Header.Del("Authorization")
	}
	return nil
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}
