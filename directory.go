package matcha

import (
	"context"
	"fmt"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

// PublicRoomsOptions configures a published-room directory listing.
type PublicRoomsOptions = api.PublicRoomsRequest

// PublicRooms lists or searches the published room directory.
func (c *Client) PublicRooms(ctx context.Context, opts PublicRoomsOptions) (*api.PublicRoomsResponse, error) {
	if opts.Search != "" || len(opts.RoomTypes) > 0 || opts.IncludeUntyped || opts.IncludeAllNetworks {
		if err := c.requireSession(); err != nil {
			return nil, err
		}
	}
	return c.api.PublicRooms(c.sessionCtx(ctx), opts)
}

// DirectoryVisibility returns whether the room is published in the directory.
func (c *Client) DirectoryVisibility(ctx context.Context, roomID id.RoomID) (string, error) {
	resp, err := c.api.GetDirectoryVisibility(c.sessionCtx(ctx), string(roomID))
	if err != nil {
		return "", err
	}
	return resp.Visibility, nil
}

// SetDirectoryVisibility publishes or unpublishes a room in the directory.
func (c *Client) SetDirectoryVisibility(ctx context.Context, roomID id.RoomID, visibility string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	return c.api.SetDirectoryVisibility(c.sessionCtx(ctx), string(roomID), visibility)
}

// RoomSummary is a peek-style summary that does not require joining.
type RoomSummary = api.PeekSummary

// RoomSummary fetches GET /room_summary for a room ID or alias.
func (c *Client) RoomSummary(ctx context.Context, roomIDOrAlias string, via []string) (*RoomSummary, error) {
	auth := c.Session().AccessToken != ""
	return c.api.RoomSummary(c.sessionCtx(ctx), roomIDOrAlias, via, auth)
}

// RoomPreview is world-readable history fetched without joining.
type RoomPreview struct {
	Summary  RoomSummary
	Messages []event.Event
	Start    string
	End      string
}

// RoomPreview peeks a room summary and, when the room is world-readable,
// fetches recent history through /messages. Deprecated /events and
// /initialSync are unused. The room is not joined.
func (c *Client) RoomPreview(ctx context.Context, roomIDOrAlias string, via []string, limit int) (*RoomPreview, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	sum, err := c.RoomSummary(ctx, roomIDOrAlias, via)
	if err != nil {
		return nil, err
	}
	out := &RoomPreview{Summary: *sum}
	if !sum.WorldReadable {
		return out, nil
	}
	rid, err := id.ParseRoomID(sum.RoomID)
	if err != nil {
		return nil, fmt.Errorf("matcha: preview room_id: %w", err)
	}
	if limit <= 0 {
		limit = 20
	}
	msgs, err := c.Messages(ctx, rid, api.MessagesRequest{Dir: "b", Limit: limit})
	if err != nil {
		return nil, err
	}
	out.Messages = msgs.Chunk
	out.Start = msgs.Start
	out.End = msgs.End
	return out, nil
}
