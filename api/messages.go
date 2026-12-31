package api

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/IMetZach/matcha/event"
)

// MessagesRequest is the query for GET /rooms/{roomId}/messages.
type MessagesRequest struct {
	Dir    string
	Filter string
	From   string
	Limit  int
	To     string
}

// MessagesResponse is the /messages body.
type MessagesResponse struct {
	Chunk []event.Event `json:"chunk"`
	End   string        `json:"end,omitempty"`
	Start string        `json:"start"`
	State []event.Event `json:"state,omitempty"`
}

// Messages fetches room history.
func (c *Client) Messages(ctx context.Context, roomID string, req MessagesRequest) (*MessagesResponse, error) {
	q := url.Values{}
	dir := req.Dir
	if dir == "" {
		dir = "b"
	}
	q.Set("dir", dir)
	if req.Filter != "" {
		q.Set("filter", req.Filter)
	}
	if req.From != "" {
		q.Set("from", req.From)
	}
	if req.Limit > 0 {
		q.Set("limit", strconv.Itoa(req.Limit))
	}
	if req.To != "" {
		q.Set("to", req.To)
	}
	var out MessagesResponse
	path := "/_matrix/client/v3/rooms/" + url.PathEscape(roomID) + "/messages"
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   path,
		Query:  q,
		Auth:   true,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// RoomEvent fetches a single event from a room.
func (c *Client) RoomEvent(ctx context.Context, roomID, eventID string) (*event.Event, error) {
	var out event.Event
	path := "/_matrix/client/v3/rooms/" + url.PathEscape(roomID) + "/event/" + url.PathEscape(eventID)
	if err := c.GetJSON(ctx, path, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
