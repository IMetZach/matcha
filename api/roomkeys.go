package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
)

// KeyBackupVersion is GET /room_keys/version or /room_keys/version/{version}.
type KeyBackupVersion struct {
	Algorithm string          `json:"algorithm"`
	AuthData  json.RawMessage `json:"auth_data"`
	Count     int             `json:"count"`
	ETag      string          `json:"etag"`
	Version   string          `json:"version"`
}

// KeyBackupVersionCreate is the body of POST /room_keys/version.
type KeyBackupVersionCreate struct {
	Algorithm string `json:"algorithm"`
	AuthData  any    `json:"auth_data"`
}

// KeyBackupVersionCreated is the POST /room_keys/version success body.
type KeyBackupVersionCreated struct {
	Version string `json:"version"`
}

// KeyBackupData is one encrypted session in a backup.
type KeyBackupData struct {
	FirstMessageIndex int             `json:"first_message_index"`
	ForwardedCount    int             `json:"forwarded_count"`
	IsVerified        bool            `json:"is_verified"`
	SessionData       json.RawMessage `json:"session_data"`
}

// RoomKeyBackup is the sessions map for one room.
type RoomKeyBackup struct {
	Sessions map[string]KeyBackupData `json:"sessions"`
}

// KeyBackupKeys is GET /room_keys/keys.
type KeyBackupKeys struct {
	Rooms map[string]RoomKeyBackup `json:"rooms"`
}

// KeyBackupUpdate is the success body of PUT or DELETE /room_keys/keys.
type KeyBackupUpdate struct {
	Count int    `json:"count"`
	ETag  string `json:"etag"`
}

// GetKeyBackupVersion fetches the latest backup version.
func (c *Client) GetKeyBackupVersion(ctx context.Context) (*KeyBackupVersion, error) {
	var out KeyBackupVersion
	if err := c.GetJSON(ctx, "/_matrix/client/v3/room_keys/version", true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetKeyBackupVersionInfo fetches one backup version.
func (c *Client) GetKeyBackupVersionInfo(ctx context.Context, version string) (*KeyBackupVersion, error) {
	var out KeyBackupVersion
	if err := c.GetJSON(ctx, "/_matrix/client/v3/room_keys/version/"+version, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateKeyBackupVersion creates a new backup.
func (c *Client) CreateKeyBackupVersion(ctx context.Context, req KeyBackupVersionCreate) (*KeyBackupVersionCreated, error) {
	var out KeyBackupVersionCreated
	if err := c.PostJSON(ctx, "/_matrix/client/v3/room_keys/version", true, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateKeyBackupVersion replaces auth_data for an existing backup version.
func (c *Client) UpdateKeyBackupVersion(ctx context.Context, version string, req KeyBackupVersionCreate) error {
	return c.PutJSON(ctx, "/_matrix/client/v3/room_keys/version/"+version, true, req, nil)
}

// DeleteKeyBackupVersion deletes a backup version and its keys.
func (c *Client) DeleteKeyBackupVersion(ctx context.Context, version string) error {
	_, err := c.Do(ctx, Request{
		Method: http.MethodDelete,
		Path:   "/_matrix/client/v3/room_keys/version/" + version,
		Auth:   true,
	})
	return err
}

// GetKeyBackupKeys downloads every key in version.
func (c *Client) GetKeyBackupKeys(ctx context.Context, version string) (*KeyBackupKeys, error) {
	var out KeyBackupKeys
	_, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v3/room_keys/keys",
		Query:  url.Values{"version": {version}},
		Auth:   true,
		Dest:   &out,
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// GetRoomKeyBackupKeys downloads backed-up keys for one room.
func (c *Client) GetRoomKeyBackupKeys(ctx context.Context, version, roomID string) (*RoomKeyBackup, error) {
	var out RoomKeyBackup
	_, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v3/room_keys/keys/" + roomID,
		Query:  url.Values{"version": {version}},
		Auth:   true,
		Dest:   &out,
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// PutKeyBackupKeys uploads keys to the current backup version.
func (c *Client) PutKeyBackupKeys(ctx context.Context, version string, keys KeyBackupKeys) (*KeyBackupUpdate, error) {
	var out KeyBackupUpdate
	_, err := c.Do(ctx, Request{
		Method: http.MethodPut,
		Path:   "/_matrix/client/v3/room_keys/keys",
		Query:  url.Values{"version": {version}},
		Auth:   true,
		Body:   keys,
		Dest:   &out,
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteKeyBackupKeys deletes every key in version.
func (c *Client) DeleteKeyBackupKeys(ctx context.Context, version string) (*KeyBackupUpdate, error) {
	var out KeyBackupUpdate
	_, err := c.Do(ctx, Request{
		Method: http.MethodDelete,
		Path:   "/_matrix/client/v3/room_keys/keys",
		Query:  url.Values{"version": {version}},
		Auth:   true,
		Dest:   &out,
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}
