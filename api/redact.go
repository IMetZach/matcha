package api

import (
	"context"
	"net/http"
)

// RedactEvent redacts an event.
// PUT /_matrix/client/v3/rooms/{roomId}/redact/{eventId}/{txnId}
func (c *Client) RedactEvent(ctx context.Context, roomID, eventID, txnID, reason string) (*SendEventResponse, error) {
	path := "/_matrix/client/v3/rooms/" + roomID + "/redact/" + eventID + "/" + txnID
	body := map[string]string{}
	if reason != "" {
		body["reason"] = reason
	}
	var out SendEventResponse
	if _, err := c.Do(ctx, Request{
		Method: http.MethodPut,
		Path:   path,
		Auth:   true,
		Body:   body,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}
