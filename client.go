package matcha

import (
	"context"
	"fmt"
	"sync"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/crypto/olm"
	"github.com/IMetZach/matcha/id"
	"github.com/IMetZach/matcha/media"
	"github.com/IMetZach/matcha/store"
)

// Client is the public Matrix client facade.
type Client struct {
	mu             sync.Mutex
	api            *api.Client
	opts           Options
	session        Session
	meta           *api.AuthMetadata
	txn            api.TxnIDs
	ctx            context.Context
	cancel         context.CancelFunc
	store          store.EventStore
	crypto         crypto.Store
	ephem          ephemeralState
	toDevice       toDeviceState
	sessions       map[string][]*olm.Session
	sessionsLoaded map[string]bool
	sessionMu      sync.Mutex
	pickleKey      []byte
	megolm         megolmState
	verify         *crypto.VerificationManager
	verifySeen     map[string]bool
	verifySeenMu   sync.Mutex
	secretMu       sync.Mutex
	secretKey      []byte
	secretKeyID    string
	secrets        map[string]string
	secretRequests map[string]secretRequest
	backupKey      []byte
	backupVersion  string
	backupPublic   string
}

type secretRequest struct {
	Name    string
	Devices []id.DeviceID
}

type ephemeralState struct {
	mu           sync.Mutex
	receipts     map[id.RoomID]map[string]map[string]map[string]Receipt // room -> type -> thread -> user
	typing       map[id.RoomID][]id.UserID
	unread       map[id.RoomID]api.UnreadNotifications
	threadUnread map[id.RoomID]map[string]api.UnreadNotifications
}

// Receipt is one user's read receipt for a room.
type Receipt struct {
	UserID   id.UserID
	EventID  id.EventID
	Type     string
	ThreadID string
	TS       int64
}

// New constructs a Client. HomeserverURL may be empty until discovery or login.
func New(opts Options) (*Client, error) {
	apiClient, err := api.New(api.Options{
		HTTPClient: opts.HTTPClient,
		BaseURL:    opts.HomeserverURL,
		Logger:     opts.Logger,
		UserAgent:  opts.UserAgent,
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	st := opts.Store
	if st == nil {
		st = store.NewMemory()
	}
	cs := opts.CryptoStore
	if cs == nil {
		cs = crypto.NewMemoryStore()
	}
	pickleKey := append([]byte(nil), opts.PickleKey...)
	if len(pickleKey) == 0 {
		if fs, ok := cs.(*crypto.FileStore); ok {
			pickleKey = fs.PickleKey()
		}
	}
	return &Client{
		api:            apiClient,
		opts:           opts,
		ctx:            ctx,
		cancel:         cancel,
		store:          st,
		crypto:         cs,
		sessions:       map[string][]*olm.Session{},
		sessionsLoaded: map[string]bool{},
		pickleKey:      pickleKey,
		megolm:         newMegolmState(),
		verify:         crypto.NewVerificationManager(),
		verifySeen:     map[string]bool{},
		secrets:        map[string]string{},
		secretRequests: map[string]secretRequest{},
		ephem: ephemeralState{
			receipts:     map[id.RoomID]map[string]map[string]map[string]Receipt{},
			typing:       map[id.RoomID][]id.UserID{},
			unread:       map[id.RoomID]api.UnreadNotifications{},
			threadUnread: map[id.RoomID]map[string]api.UnreadNotifications{},
		},
	}, nil
}

// Close cancels the session context.
func (c *Client) Close() {
	c.cancel()
}

// Session returns a copy of the current session.
func (c *Client) Session() Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

// Restore installs a previously saved session. The host owns persistence.
func (c *Client) Restore(s Session) error {
	if s.HomeserverURL != "" {
		if err := c.api.SetBaseURL(s.HomeserverURL); err != nil {
			return err
		}
	}
	c.api.SetAccessToken(s.AccessToken)
	c.mu.Lock()
	c.session = s
	c.mu.Unlock()
	return nil
}

// API returns the underlying HTTP client for advanced callers.
func (c *Client) API() *api.Client { return c.api }

// Store returns the event store used by this client.
func (c *Client) Store() store.EventStore { return c.store }

// CryptoStore returns the crypto store used by this client.
func (c *Client) CryptoStore() crypto.Store { return c.crypto }

// Media returns an authenticated content-repository client.
func (c *Client) Media() *media.Client { return media.New(c.api) }

// NextTxnID returns a transaction ID for a later send.
func (c *Client) NextTxnID() string { return c.txn.Next() }

// Versions fetches homeserver versions.
func (c *Client) Versions(ctx context.Context) (*api.Versions, error) {
	return c.api.GetVersions(c.sessionCtx(ctx))
}

// Capabilities fetches homeserver capabilities. Requires a logged-in session.
func (c *Client) Capabilities(ctx context.Context) (*api.Capabilities, error) {
	return c.api.GetCapabilities(c.sessionCtx(ctx))
}

// LoginFlows discovers legacy login types.
func (c *Client) LoginFlows(ctx context.Context) (*api.LoginFlows, error) {
	return c.api.GetLoginFlows(c.sessionCtx(ctx))
}

// AuthMetadata discovers the OAuth 2.0 API.
func (c *Client) AuthMetadata(ctx context.Context) (*api.AuthMetadata, error) {
	meta, err := c.api.GetAuthMetadata(c.sessionCtx(ctx))
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.meta = meta
	c.mu.Unlock()
	return meta, nil
}

func (c *Client) sessionCtx(ctx context.Context) context.Context {
	if ctx == nil || ctx == context.Background() {
		return c.ctx
	}
	return ctx
}

func (c *Client) applyLegacyLogin(resp *api.LoginResponse) error {
	uid, err := id.ParseUserID(resp.UserID)
	if err != nil {
		return fmt.Errorf("matcha: login user_id: %w", err)
	}
	did, err := id.ParseDeviceID(resp.DeviceID)
	if err != nil {
		return fmt.Errorf("matcha: login device_id: %w", err)
	}
	hs := c.api.BaseURL()
	if resp.WellKnown != nil && resp.WellKnown.Homeserver != nil && resp.WellKnown.Homeserver.BaseURL != "" {
		if validated, err := api.ValidateHomeserverURL(resp.WellKnown.Homeserver.BaseURL); err == nil {
			hs = validated
			_ = c.api.SetBaseURL(hs)
		}
	}
	c.api.SetAccessToken(resp.AccessToken)
	c.mu.Lock()
	c.session = Session{
		UserID:        uid,
		DeviceID:      did,
		AccessToken:   resp.AccessToken,
		RefreshToken:  resp.RefreshToken,
		HomeserverURL: hs,
		AuthAPI:       AuthLegacy,
		ExpiresInMS:   resp.ExpiresInMS,
	}
	c.mu.Unlock()
	return nil
}

func (c *Client) applyOAuthTokens(tok *api.TokenResponse, deviceID, clientID string) error {
	hs := c.api.BaseURL()
	did := deviceID
	if did == "" {
		did = api.DeviceIDFromScope(tok.Scope)
	}
	parsed, err := id.ParseDeviceID(did)
	if err != nil {
		return fmt.Errorf("matcha: oauth device_id: %w", err)
	}
	c.api.SetAccessToken(tok.AccessToken)
	c.mu.Lock()
	refresh := tok.RefreshToken
	if refresh == "" {
		refresh = c.session.RefreshToken
	}
	c.session = Session{
		UserID:        c.session.UserID,
		DeviceID:      parsed,
		AccessToken:   tok.AccessToken,
		RefreshToken:  refresh,
		HomeserverURL: hs,
		AuthAPI:       AuthOAuth,
		ClientID:      clientID,
		ExpiresInMS:   tok.ExpiresIn * 1000,
	}
	c.mu.Unlock()
	return nil
}

func (c *Client) clearSession() {
	c.api.SetAccessToken("")
	c.mu.Lock()
	hs := c.session.HomeserverURL
	c.session = Session{HomeserverURL: hs}
	c.mu.Unlock()
}
