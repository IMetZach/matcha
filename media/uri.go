package media

import (
	"fmt"
	"strings"

	"github.com/IMetZach/matcha/id"
)

// URI is an mxc:// content URI.
type URI struct {
	ServerName id.ServerName
	MediaID    string
}

func (u URI) String() string {
	if u.ServerName == "" || u.MediaID == "" {
		return ""
	}
	return "mxc://" + string(u.ServerName) + "/" + u.MediaID
}

// ParseURI parses an mxc:// URI. The media ID is the path after the server
// name and must be a single path segment with no extra slashes.
func ParseURI(raw string) (URI, error) {
	raw = strings.TrimSpace(raw)
	const prefix = "mxc://"
	if !strings.HasPrefix(raw, prefix) {
		return URI{}, fmt.Errorf("media: content URI must start with mxc://")
	}
	rest := raw[len(prefix):]
	server, mediaID, ok := strings.Cut(rest, "/")
	if !ok || server == "" || mediaID == "" {
		return URI{}, fmt.Errorf("media: content URI missing server or media id")
	}
	if strings.Contains(mediaID, "/") {
		return URI{}, fmt.Errorf("media: media id must be a single path segment")
	}
	name, err := id.ParseServerName(server)
	if err != nil {
		return URI{}, err
	}
	return URI{ServerName: name, MediaID: mediaID}, nil
}
