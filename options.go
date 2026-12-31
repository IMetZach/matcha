package matcha

import (
	"log/slog"
	"net/http"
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
}
