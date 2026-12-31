package matcha

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/id"
)

// Discovery is the result of resolving a server name to a homeserver.
type Discovery struct {
	ServerName        id.ServerName
	HomeserverURL     string
	IdentityServerURL string
	UsedWellKnown     bool
	WellKnown         *api.DiscoveryInformation
	Versions          *api.Versions
}

// DiscoverOptions configures Discover.
type DiscoverOptions struct {
	HTTPClient *http.Client
	// Scheme is used for well-known and fallback URLs. Empty means https.
	// Tests may set http.
	Scheme string
	// SkipVersionsCheck skips the /versions validation request.
	SkipVersionsCheck bool
}

// Discover resolves serverName with /.well-known/matrix/client.
// 30x redirects are followed. A 404 falls back to scheme://hostname.
func Discover(ctx context.Context, serverName string, opts DiscoverOptions) (*Discovery, error) {
	sn, err := id.ParseServerName(serverName)
	if err != nil {
		// Allow a bare MXID domain by accepting the raw name if it parses.
		return nil, err
	}
	scheme := opts.Scheme
	if scheme == "" {
		scheme = "https"
	}

	apiClient, err := api.New(api.Options{HTTPClient: opts.HTTPClient})
	if err != nil {
		return nil, err
	}

	wkURL, err := api.WellKnownURL(scheme, sn.String())
	if err != nil {
		return nil, err
	}
	// Tests often run well-known on an httptest host that is not the Matrix
	// server name. Callers that already have a URL should use DiscoverURL.
	return discoverFromWellKnown(ctx, apiClient, sn, wkURL, scheme, opts.SkipVersionsCheck)
}

// DiscoverURL runs well-known discovery against an explicit well-known URL.
// fallbackHost is used when the well-known resource returns 404; it is a
// hostname or host:port, not a full URL.
func DiscoverURL(ctx context.Context, wellKnownURL, fallbackHost string, opts DiscoverOptions) (*Discovery, error) {
	scheme := opts.Scheme
	if scheme == "" {
		scheme = "https"
	}
	apiClient, err := api.New(api.Options{HTTPClient: opts.HTTPClient})
	if err != nil {
		return nil, err
	}
	var sn id.ServerName
	if fallbackHost != "" {
		sn, _ = id.ParseServerName(fallbackHost)
	}
	return discoverFromWellKnown(ctx, apiClient, sn, wellKnownURL, scheme, opts.SkipVersionsCheck)
}

func discoverFromWellKnown(ctx context.Context, apiClient *api.Client, sn id.ServerName, wkURL, scheme string, skipVersions bool) (*Discovery, error) {
	res, err := apiClient.FetchWellKnown(ctx, wkURL)
	if err != nil {
		return nil, err
	}

	out := &Discovery{ServerName: sn}
	if res.Ignored {
		host := sn.String()
		if host == "" {
			return nil, fmt.Errorf("matcha: well-known 404 and no fallback server name")
		}
		fallback := scheme + "://" + host
		base, err := api.ValidateHomeserverURL(fallback)
		if err != nil {
			return nil, fmt.Errorf("matcha: fallback homeserver URL: %w", err)
		}
		out.HomeserverURL = base
	} else {
		if res.Info == nil || res.Info.Homeserver == nil || res.Info.Homeserver.BaseURL == "" {
			return nil, fmt.Errorf("matcha: well-known response missing m.homeserver.base_url")
		}
		base, err := api.ValidateHomeserverURL(res.Info.Homeserver.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("matcha: homeserver base_url: %w", err)
		}
		out.HomeserverURL = base
		out.UsedWellKnown = true
		out.WellKnown = res.Info
		if res.Info.IdentityServer != nil {
			if res.Info.IdentityServer.BaseURL == "" {
				return nil, fmt.Errorf("matcha: m.identity_server missing base_url")
			}
			idURL, err := api.ValidateHomeserverURL(res.Info.IdentityServer.BaseURL)
			if err != nil {
				return nil, fmt.Errorf("matcha: identity server base_url: %w", err)
			}
			out.IdentityServerURL = idURL
		}
	}

	if skipVersions {
		return out, nil
	}
	if err := apiClient.SetBaseURL(out.HomeserverURL); err != nil {
		return nil, err
	}
	versions, err := apiClient.GetVersions(ctx)
	if err != nil {
		return nil, fmt.Errorf("matcha: homeserver /versions: %w", err)
	}
	if len(versions.Versions) == 0 {
		return nil, fmt.Errorf("matcha: homeserver /versions listed no versions")
	}
	out.Versions = versions
	return out, nil
}

// ServerNameFromUserID extracts the server name from a user ID.
func ServerNameFromUserID(userID string) (string, error) {
	u, err := id.ParseUserID(userID)
	if err != nil {
		// Allow a localpart-less input that is already a server name.
		if sn, err2 := id.ParseServerName(userID); err2 == nil {
			return sn.String(), nil
		}
		if strings.Contains(userID, ":") && !strings.HasPrefix(userID, "@") {
			return "", err
		}
		return "", err
	}
	return u.Domain().String(), nil
}
