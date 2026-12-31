package api

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/IMetZach/matcha/event"
)

// RelationsRequest is the query for GET /rooms/{roomId}/relations/...
type RelationsRequest struct {
	Dir     string
	From    string
	To      string
	Limit   int
	Recurse *bool
}

// RelationsResponse is a relations or threads page.
type RelationsResponse struct {
	Chunk          []event.Event `json:"chunk"`
	NextBatch      string        `json:"next_batch,omitempty"`
	PrevBatch      string        `json:"prev_batch,omitempty"`
	RecursionDepth *int          `json:"recursion_depth,omitempty"`
}

// ThreadsRequest is the query for GET /rooms/{roomId}/threads.
type ThreadsRequest struct {
	From    string
	Include string
	Limit   int
}

// Relations lists child events of parent. Empty relType and eventType use
// the unfiltered /relations/{eventId} path. Replies omit rel_type and are
// not returned by this API.
func (c *Client) Relations(ctx context.Context, roomID, eventID, relType, eventType string, req RelationsRequest) (*RelationsResponse, error) {
	path := "/_matrix/client/v1/rooms/" + roomID + "/relations/" + eventID
	if relType != "" {
		path += "/" + relType
		if eventType != "" {
			path += "/" + eventType
		}
	}
	q := url.Values{}
	if req.Dir != "" {
		q.Set("dir", req.Dir)
	}
	if req.From != "" {
		q.Set("from", req.From)
	}
	if req.To != "" {
		q.Set("to", req.To)
	}
	if req.Limit > 0 {
		q.Set("limit", strconv.Itoa(req.Limit))
	}
	if req.Recurse != nil {
		if *req.Recurse {
			q.Set("recurse", "true")
		} else {
			q.Set("recurse", "false")
		}
	}
	var out RelationsResponse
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

// Threads lists thread roots in a room.
func (c *Client) Threads(ctx context.Context, roomID string, req ThreadsRequest) (*RelationsResponse, error) {
	q := url.Values{}
	if req.From != "" {
		q.Set("from", req.From)
	}
	if req.Include != "" {
		q.Set("include", req.Include)
	}
	if req.Limit > 0 {
		q.Set("limit", strconv.Itoa(req.Limit))
	}
	var out RelationsResponse
	path := "/_matrix/client/v1/rooms/" + roomID + "/threads"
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
