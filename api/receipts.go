package api

import (
	"context"
	"net/http"
)

// ReceiptRequest is the optional body of POST /receipt.
type ReceiptRequest struct {
	ThreadID string `json:"thread_id,omitempty"`
}

// ReadMarkersRequest is the body of POST /read_markers.
type ReadMarkersRequest struct {
	FullyRead   string `json:"m.fully_read,omitempty"`
	Read        string `json:"m.read,omitempty"`
	ReadPrivate string `json:"m.read.private,omitempty"`
}

// TypingRequest is the body of PUT /typing/{userId}.
type TypingRequest struct {
	Typing  bool `json:"typing"`
	Timeout int  `json:"timeout,omitempty"`
}

// SendReceipt posts a read receipt.
func (c *Client) SendReceipt(ctx context.Context, roomID, receiptType, eventID, threadID string) error {
	path := "/_matrix/client/v3/rooms/" + roomID + "/receipt/" + receiptType + "/" + eventID
	body := ReceiptRequest{ThreadID: threadID}
	_, err := c.Do(ctx, Request{Method: http.MethodPost, Path: path, Auth: true, Body: body})
	return err
}

// SetReadMarkers sets m.fully_read and optional read receipts.
func (c *Client) SetReadMarkers(ctx context.Context, roomID string, req ReadMarkersRequest) error {
	path := "/_matrix/client/v3/rooms/" + roomID + "/read_markers"
	return c.PostJSON(ctx, path, true, req, nil)
}

// SetTyping sets the local user's typing state in a room.
func (c *Client) SetTyping(ctx context.Context, roomID, userID string, typing bool, timeoutMS int) error {
	path := "/_matrix/client/v3/rooms/" + roomID + "/typing/" + userID
	body := TypingRequest{Typing: typing}
	if typing && timeoutMS > 0 {
		body.Timeout = timeoutMS
	}
	return c.PutJSON(ctx, path, true, body, nil)
}
