package api

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/IMetZach/matcha/event"
)

// SyncRequest is the query for GET /_matrix/client/v3/sync.
type SyncRequest struct {
	Filter        string
	FullState     bool
	SetPresence   string
	Since         string
	TimeoutMS     int
	UseStateAfter bool
}

// SyncResponse is the /sync body.
type SyncResponse struct {
	AccountData                  AccountDataEvents `json:"account_data"`
	DeviceLists                  DeviceLists       `json:"device_lists,omitempty"`
	DeviceOneTimeKeysCount       map[string]int    `json:"device_one_time_keys_count,omitempty"`
	DeviceUnusedFallbackKeyTypes []string          `json:"device_unused_fallback_key_types,omitempty"`
	NextBatch                    string            `json:"next_batch"`
	Presence                     AccountDataEvents `json:"presence"`
	Rooms                        SyncRooms         `json:"rooms"`
	ToDevice                     ToDeviceEvents    `json:"to_device"`
}

// AccountDataEvents is a list of account-data or presence events.
type AccountDataEvents struct {
	Events []event.Event `json:"events"`
}

// ToDeviceEvents is the to-device section of /sync.
type ToDeviceEvents struct {
	Events []event.Event `json:"events"`
}

// SyncRooms groups rooms by membership.
type SyncRooms struct {
	Invite map[string]InvitedRoom `json:"invite"`
	Join   map[string]JoinedRoom  `json:"join"`
	Knock  map[string]KnockedRoom `json:"knock"`
	Leave  map[string]LeftRoom    `json:"leave"`
}

// InvitedRoom holds stripped invite state.
type InvitedRoom struct {
	InviteState InviteState `json:"invite_state"`
}

// KnockedRoom holds stripped knock state.
type KnockedRoom struct {
	KnockState InviteState `json:"knock_state"`
}

// InviteState is a list of stripped state events.
type InviteState struct {
	Events []event.StrippedState `json:"events"`
}

// JoinedRoom is the joined-room section of /sync.
type JoinedRoom struct {
	AccountData               AccountDataEvents              `json:"account_data"`
	Ephemeral                 AccountDataEvents              `json:"ephemeral"`
	State                     StateEvents                    `json:"state"`
	StateAfter                *StateEvents                   `json:"state_after,omitempty"`
	Summary                   RoomSummary                    `json:"summary"`
	Timeline                  Timeline                       `json:"timeline"`
	UnreadNotifications       UnreadNotifications            `json:"unread_notifications"`
	UnreadThreadNotifications map[string]UnreadNotifications `json:"unread_thread_notifications,omitempty"`
}

// LeftRoom is the left-room section of /sync.
type LeftRoom struct {
	AccountData AccountDataEvents `json:"account_data"`
	State       StateEvents       `json:"state"`
	StateAfter  *StateEvents      `json:"state_after,omitempty"`
	Timeline    Timeline          `json:"timeline"`
}

// StateEvents is a list of state events, often without room_id.
type StateEvents struct {
	Events []event.Event `json:"events"`
}

// Timeline is the room timeline section of /sync.
type Timeline struct {
	Events    []event.Event `json:"events"`
	Limited   bool          `json:"limited,omitempty"`
	PrevBatch string        `json:"prev_batch,omitempty"`
}

// RoomSummary is lazy room metadata from /sync.
type RoomSummary struct {
	Heroes             []string `json:"m.heroes,omitempty"`
	InvitedMemberCount *int     `json:"m.invited_member_count,omitempty"`
	JoinedMemberCount  *int     `json:"m.joined_member_count,omitempty"`
}

// UnreadNotifications is the unread count object from /sync.
type UnreadNotifications struct {
	HighlightCount    int `json:"highlight_count,omitempty"`
	NotificationCount int `json:"notification_count,omitempty"`
}

// Sync calls GET /_matrix/client/v3/sync.
func (c *Client) Sync(ctx context.Context, req SyncRequest) (*SyncResponse, error) {
	q := url.Values{}
	if req.Filter != "" {
		q.Set("filter", req.Filter)
	}
	if req.FullState {
		q.Set("full_state", "true")
	}
	if req.SetPresence != "" {
		q.Set("set_presence", req.SetPresence)
	}
	if req.Since != "" {
		q.Set("since", req.Since)
	}
	if req.TimeoutMS > 0 {
		q.Set("timeout", strconv.Itoa(req.TimeoutMS))
	}
	if req.UseStateAfter {
		q.Set("use_state_after", "true")
	}
	var out SyncResponse
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v3/sync",
		Query:  q,
		Auth:   true,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}
