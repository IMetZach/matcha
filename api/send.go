package api

import (
	"context"
)

// SendEventResponse is the send/redact success body.
type SendEventResponse struct {
	EventID string `json:"event_id"`
}

// SendEvent puts a message event with a transaction ID.
// PUT /_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}
func (c *Client) SendEvent(ctx context.Context, roomID, eventType, txnID string, content any) (*SendEventResponse, error) {
	path := "/_matrix/client/v3/rooms/" + roomID + "/send/" + eventType + "/" + txnID
	var out SendEventResponse
	if err := c.PutJSON(ctx, path, true, content, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
