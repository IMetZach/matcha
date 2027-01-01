package api

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
)

const (
	VisibilityPublic  = "public"
	VisibilityPrivate = "private"
)

// PublishedRoom is one entry in the published room directory.
type PublishedRoom struct {
	AvatarURL        string `json:"avatar_url,omitempty"`
	CanonicalAlias   string `json:"canonical_alias,omitempty"`
	GuestCanJoin     bool   `json:"guest_can_join"`
	JoinRule         string `json:"join_rule,omitempty"`
	Name             string `json:"name,omitempty"`
	NumJoinedMembers int    `json:"num_joined_members"`
	RoomID           string `json:"room_id"`
	RoomType         string `json:"room_type,omitempty"`
	Topic            string `json:"topic,omitempty"`
	WorldReadable    bool   `json:"world_readable"`
}

// PublicRoomsResponse is GET or POST /publicRooms.
type PublicRoomsResponse struct {
	Chunk                  []PublishedRoom `json:"chunk"`
	NextBatch              string          `json:"next_batch,omitempty"`
	PrevBatch              string          `json:"prev_batch,omitempty"`
	TotalRoomCountEstimate int             `json:"total_room_count_estimate,omitempty"`
}

// PublicRoomsRequest filters a published-room listing.
type PublicRoomsRequest struct {
	Limit              int
	Since              string
	Server             string
	Search             string
	RoomTypes          []string
	IncludeUntyped     bool
	IncludeAllNetworks bool
}

// DirectoryVisibility is GET /directory/list/room/{roomId}.
type DirectoryVisibility struct {
	Visibility string `json:"visibility"`
}

// PeekSummary is GET /_matrix/client/v1/room_summary/{roomIdOrAlias}.
// Named apart from the /sync RoomSummary counts.
type PeekSummary struct {
	AllowedRoomIDs   []string `json:"allowed_room_ids,omitempty"`
	AvatarURL        string   `json:"avatar_url,omitempty"`
	CanonicalAlias   string   `json:"canonical_alias,omitempty"`
	Encryption       string   `json:"encryption,omitempty"`
	GuestCanJoin     bool     `json:"guest_can_join"`
	JoinRule         string   `json:"join_rule,omitempty"`
	Membership       string   `json:"membership,omitempty"`
	Name             string   `json:"name,omitempty"`
	NumJoinedMembers int      `json:"num_joined_members"`
	RoomID           string   `json:"room_id"`
	RoomType         string   `json:"room_type,omitempty"`
	RoomVersion      string   `json:"room_version,omitempty"`
	Topic            string   `json:"topic,omitempty"`
	WorldReadable    bool     `json:"world_readable"`
}

// PublicRooms lists the published room directory. A search term or room-type
// filter uses POST; otherwise GET. GET does not require authentication.
func (c *Client) PublicRooms(ctx context.Context, req PublicRoomsRequest) (*PublicRoomsResponse, error) {
	q := url.Values{}
	if req.Server != "" {
		q.Set("server", req.Server)
	}
	var out PublicRoomsResponse
	if req.Search != "" || len(req.RoomTypes) > 0 || req.IncludeUntyped || req.IncludeAllNetworks {
		body := map[string]any{}
		if req.Limit > 0 {
			body["limit"] = req.Limit
		}
		if req.Since != "" {
			body["since"] = req.Since
		}
		if req.IncludeAllNetworks {
			body["include_all_networks"] = true
		}
		filter := map[string]any{}
		if req.Search != "" {
			filter["generic_search_term"] = req.Search
		}
		if len(req.RoomTypes) > 0 || req.IncludeUntyped {
			types := make([]any, 0, len(req.RoomTypes)+1)
			if req.IncludeUntyped {
				types = append(types, nil)
			}
			for _, t := range req.RoomTypes {
				types = append(types, t)
			}
			filter["room_types"] = types
		}
		if len(filter) > 0 {
			body["filter"] = filter
		}
		if _, err := c.Do(ctx, Request{
			Method: http.MethodPost,
			Path:   "/_matrix/client/v3/publicRooms",
			Query:  q,
			Auth:   true,
			Body:   body,
			Dest:   &out,
		}); err != nil {
			return nil, err
		}
		return &out, nil
	}
	if req.Limit > 0 {
		q.Set("limit", strconv.Itoa(req.Limit))
	}
	if req.Since != "" {
		q.Set("since", req.Since)
	}
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v3/publicRooms",
		Query:  q,
		Auth:   false,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetDirectoryVisibility reads a room's published-directory visibility.
func (c *Client) GetDirectoryVisibility(ctx context.Context, roomID string) (*DirectoryVisibility, error) {
	var out DirectoryVisibility
	path := "/_matrix/client/v3/directory/list/room/" + roomID
	if err := c.GetJSON(ctx, path, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetDirectoryVisibility publishes or unpublishes a room.
func (c *Client) SetDirectoryVisibility(ctx context.Context, roomID, visibility string) error {
	path := "/_matrix/client/v3/directory/list/room/" + roomID
	return c.PutJSON(ctx, path, true, map[string]string{"visibility": visibility}, nil)
}

// RoomSummary fetches a peek-style room summary. Authentication is optional
// on the homeserver; Matcha sends the access token when a session is set.
func (c *Client) RoomSummary(ctx context.Context, roomIDOrAlias string, via []string, auth bool) (*PeekSummary, error) {
	q := url.Values{}
	for _, s := range via {
		q.Add("via", s)
	}
	var out PeekSummary
	path := "/_matrix/client/v1/room_summary/" + roomIDOrAlias
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   path,
		Query:  q,
		Auth:   auth,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}
