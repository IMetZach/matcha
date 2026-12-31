package api

import (
	"context"
)

// SendToDeviceRequest is the body of PUT /sendToDevice/{eventType}/{txnId}.
type SendToDeviceRequest struct {
	Messages map[string]map[string]any `json:"messages"`
}

// SendToDevice sends a to-device event. txnID must be reused on retry.
func (c *Client) SendToDevice(ctx context.Context, eventType, txnID string, messages map[string]map[string]any) error {
	path := "/_matrix/client/v3/sendToDevice/" + eventType + "/" + txnID
	return c.PutJSON(ctx, path, true, SendToDeviceRequest{Messages: messages}, nil)
}
