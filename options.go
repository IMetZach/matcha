package matcha

import (
	"log/slog"
	"net/http"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/store"
)

// Options configures a Client.
type Options struct {
	// HomeserverURL is the Client-Server base URL.
	HomeserverURL string
	// HTTPClient is used for homeserver and discovery requests.
	HTTPClient *http.Client
	// Logger defaults to a discard logger. Tokens and passwords are not logged.
	Logger *slog.Logger
	// UserAgent is sent on HTTP requests.
	UserAgent string
	// Store holds sync results. Nil uses store.Memory.
	Store store.EventStore
	// CryptoStore holds Olm keys and cached device keys. Nil uses
	// crypto.MemoryStore.
	CryptoStore crypto.Store
	// PickleKey encrypts Olm session pickles. When CryptoStore is a
	// *crypto.FileStore and PickleKey is empty, the store key is used.
	PickleKey []byte
	// ShareKeysWithUnverifiedDevices sends room keys and forwarded keys to
	// devices that are not cross-signed or locally verified. The default
	// follows the recommended client behaviour and withholds those keys.
	ShareKeysWithUnverifiedDevices bool
}
