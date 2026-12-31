package api

import (
	"context"
	"encoding/json"
)

// GetRoomAccountData fetches per-room account data content.
func (c *Client) GetRoomAccountData(ctx context.Context, userID, roomID, eventType string) (json.RawMessage, error) {
	path := "/_matrix/client/v3/user/" + userID + "/rooms/" + roomID + "/account_data/" + eventType
	var raw json.RawMessage
	if err := c.GetJSON(ctx, path, true, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// SetRoomAccountData writes per-room account data.
func (c *Client) SetRoomAccountData(ctx context.Context, userID, roomID, eventType string, content any) error {
	path := "/_matrix/client/v3/user/" + userID + "/rooms/" + roomID + "/account_data/" + eventType
	return c.PutJSON(ctx, path, true, content, nil)
}
