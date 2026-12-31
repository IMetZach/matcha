package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// Filter is a homeserver filter definition. It may be uploaded for an ID
// or passed inline on /sync.
type Filter struct {
	AccountData *EventFilter `json:"account_data,omitempty"`
	EventFields []string     `json:"event_fields,omitempty"`
	EventFormat string       `json:"event_format,omitempty"`
	Presence    *EventFilter `json:"presence,omitempty"`
	Room        *RoomFilter  `json:"room,omitempty"`
}

// EventFilter selects events by type, sender, and limit.
type EventFilter struct {
	Limit      int      `json:"limit,omitempty"`
	NotSenders []string `json:"not_senders,omitempty"`
	NotTypes   []string `json:"not_types,omitempty"`
	Senders    []string `json:"senders,omitempty"`
	Types      []string `json:"types,omitempty"`
}

// RoomFilter applies to room data in /sync.
type RoomFilter struct {
	AccountData  *RoomEventFilter `json:"account_data,omitempty"`
	Ephemeral    *RoomEventFilter `json:"ephemeral,omitempty"`
	IncludeLeave bool             `json:"include_leave,omitempty"`
	NotRooms     []string         `json:"not_rooms,omitempty"`
	Rooms        []string         `json:"rooms,omitempty"`
	State        *RoomEventFilter `json:"state,omitempty"`
	Timeline     *RoomEventFilter `json:"timeline,omitempty"`
}

// RoomEventFilter adds lazy-loading and room-scoped event selection.
type RoomEventFilter struct {
	ContainsURL               *bool    `json:"contains_url,omitempty"`
	IncludeRedundantMembers   bool     `json:"include_redundant_members,omitempty"`
	LazyLoadMembers           bool     `json:"lazy_load_members,omitempty"`
	Limit                     int      `json:"limit,omitempty"`
	NotRooms                  []string `json:"not_rooms,omitempty"`
	NotSenders                []string `json:"not_senders,omitempty"`
	NotTypes                  []string `json:"not_types,omitempty"`
	Rooms                     []string `json:"rooms,omitempty"`
	Senders                   []string `json:"senders,omitempty"`
	Types                     []string `json:"types,omitempty"`
	UnreadThreadNotifications bool     `json:"unread_thread_notifications,omitempty"`
}

// LazyLoadMembersFilter returns a filter that enables lazy-loading of
// membership events on /sync state.
func LazyLoadMembersFilter() Filter {
	return Filter{
		Room: &RoomFilter{
			State: &RoomEventFilter{LazyLoadMembers: true},
		},
	}
}

// CreateFilter uploads a filter and returns its ID.
func (c *Client) CreateFilter(ctx context.Context, userID string, filter Filter) (string, error) {
	var out struct {
		FilterID string `json:"filter_id"`
	}
	path := "/_matrix/client/v3/user/" + url.PathEscape(userID) + "/filter"
	if _, err := c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   path,
		Auth:   true,
		Body:   filter,
		Dest:   &out,
	}); err != nil {
		return "", err
	}
	if out.FilterID == "" {
		return "", fmt.Errorf("api: empty filter_id")
	}
	return out.FilterID, nil
}

// GetFilter downloads a previously uploaded filter.
func (c *Client) GetFilter(ctx context.Context, userID, filterID string) (*Filter, error) {
	var out Filter
	path := "/_matrix/client/v3/user/" + url.PathEscape(userID) + "/filter/" + url.PathEscape(filterID)
	if err := c.GetJSON(ctx, path, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EncodeFilter returns the inline JSON form accepted by /sync.
func EncodeFilter(f Filter) (string, error) {
	b, err := json.Marshal(f)
	if err != nil {
		return "", fmt.Errorf("api: encode filter: %w", err)
	}
	return string(b), nil
}
