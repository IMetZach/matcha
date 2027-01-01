package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/IMetZach/matcha/event"
)

// CreateRoomRequest is the body of POST /createRoom.
type CreateRoomRequest struct {
	CreationContent           map[string]any     `json:"creation_content,omitempty"`
	InitialState              []CreateStateEvent `json:"initial_state,omitempty"`
	Invite                    []string           `json:"invite,omitempty"`
	IsDirect                  bool               `json:"is_direct,omitempty"`
	Name                      string             `json:"name,omitempty"`
	PowerLevelContentOverride json.RawMessage    `json:"power_level_content_override,omitempty"`
	Preset                    string             `json:"preset,omitempty"`
	RoomAliasName             string             `json:"room_alias_name,omitempty"`
	RoomVersion               string             `json:"room_version,omitempty"`
	Topic                     string             `json:"topic,omitempty"`
	Visibility                string             `json:"visibility,omitempty"`
}

// CreateStateEvent is an initial_state entry.
type CreateStateEvent struct {
	Type     string          `json:"type"`
	StateKey string          `json:"state_key,omitempty"`
	Content  json.RawMessage `json:"content"`
}

// CreateRoomResponse is the createRoom success body.
type CreateRoomResponse struct {
	RoomID string `json:"room_id"`
}

// JoinResponse is the join success body.
type JoinResponse struct {
	RoomID string `json:"room_id"`
}

// KnockResponse is the knock success body.
type KnockResponse struct {
	RoomID string `json:"room_id"`
}

// JoinRuleAllow is one restricted-join allow condition.
type JoinRuleAllow struct {
	Type   string `json:"type"`
	RoomID string `json:"room_id"`
}

// JoinRulesContent is m.room.join_rules content, including restricted allow.
type JoinRulesContent struct {
	JoinRule string          `json:"join_rule"`
	Allow    []JoinRuleAllow `json:"allow,omitempty"`
}

// ResolvedAlias is GET /directory/room/{roomAlias}.
type ResolvedAlias struct {
	RoomID  string   `json:"room_id"`
	Servers []string `json:"servers"`
}

// RoomAliases is GET /rooms/{roomId}/aliases.
type RoomAliases struct {
	Aliases []string `json:"aliases"`
}

// MembershipRequest is the body of invite/kick/ban/unban/leave.
type MembershipRequest struct {
	UserID string `json:"user_id,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// CreateRoom posts POST /_matrix/client/v3/createRoom.
func (c *Client) CreateRoom(ctx context.Context, req CreateRoomRequest) (*CreateRoomResponse, error) {
	var out CreateRoomResponse
	if err := c.PostJSON(ctx, "/_matrix/client/v3/createRoom", true, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Join joins a room by ID or alias.
func (c *Client) Join(ctx context.Context, roomIDOrAlias string, via []string, reason string) (*JoinResponse, error) {
	q := url.Values{}
	for _, s := range via {
		q.Add("via", s)
	}
	body := map[string]string{}
	if reason != "" {
		body["reason"] = reason
	}
	var out JoinResponse
	path := "/_matrix/client/v3/join/" + roomIDOrAlias
	if _, err := c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   path,
		Query:  q,
		Auth:   true,
		Body:   body,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// Knock knocks on a room by ID or alias.
func (c *Client) Knock(ctx context.Context, roomIDOrAlias string, via []string, reason string) (*KnockResponse, error) {
	q := url.Values{}
	for _, s := range via {
		q.Add("via", s)
	}
	body := map[string]string{}
	if reason != "" {
		body["reason"] = reason
	}
	var out KnockResponse
	path := "/_matrix/client/v3/knock/" + roomIDOrAlias
	if _, err := c.Do(ctx, Request{
		Method: http.MethodPost,
		Path:   path,
		Query:  q,
		Auth:   true,
		Body:   body,
		Dest:   &out,
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// Leave leaves a room.
func (c *Client) Leave(ctx context.Context, roomID, reason string) error {
	body := MembershipRequest{Reason: reason}
	path := "/_matrix/client/v3/rooms/" + roomID + "/leave"
	return c.PostJSON(ctx, path, true, body, nil)
}

// Forget forgets a left room.
func (c *Client) Forget(ctx context.Context, roomID string) error {
	path := "/_matrix/client/v3/rooms/" + roomID + "/forget"
	_, err := c.Do(ctx, Request{Method: http.MethodPost, Path: path, Auth: true, EmptyBody: true})
	return err
}

func (c *Client) membershipAction(ctx context.Context, roomID, action, userID, reason string) error {
	path := "/_matrix/client/v3/rooms/" + roomID + "/" + action
	return c.PostJSON(ctx, path, true, MembershipRequest{UserID: userID, Reason: reason}, nil)
}

// Invite invites a user to a room.
func (c *Client) Invite(ctx context.Context, roomID, userID, reason string) error {
	return c.membershipAction(ctx, roomID, "invite", userID, reason)
}

// Kick kicks a user from a room.
func (c *Client) Kick(ctx context.Context, roomID, userID, reason string) error {
	return c.membershipAction(ctx, roomID, "kick", userID, reason)
}

// Ban bans a user from a room.
func (c *Client) Ban(ctx context.Context, roomID, userID, reason string) error {
	return c.membershipAction(ctx, roomID, "ban", userID, reason)
}

// Unban unbans a user from a room.
func (c *Client) Unban(ctx context.Context, roomID, userID, reason string) error {
	return c.membershipAction(ctx, roomID, "unban", userID, reason)
}

// RoomState fetches all current state events for a room.
func (c *Client) RoomState(ctx context.Context, roomID string) ([]event.Event, error) {
	var out []event.Event
	path := "/_matrix/client/v3/rooms/" + roomID + "/state"
	if err := c.GetJSON(ctx, path, true, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetStateEvent fetches one state event. An empty stateKey uses the
// trailing-slash form.
func (c *Client) GetStateEvent(ctx context.Context, roomID, eventType, stateKey string) (*event.Event, error) {
	path := "/_matrix/client/v3/rooms/" + roomID + "/state/" + eventType
	if stateKey != "" {
		path += "/" + stateKey
	}
	var content json.RawMessage
	if err := c.GetJSON(ctx, path, true, &content); err != nil {
		return nil, err
	}
	ev := event.Event{
		Type:     eventType,
		RoomID:   roomID,
		Content:  content,
		StateKey: event.StateKeyPtr(stateKey),
	}
	return &ev, nil
}

// SetStateEvent sends a state event. State puts do not use txn IDs.
func (c *Client) SetStateEvent(ctx context.Context, roomID, eventType, stateKey string, content any) (string, error) {
	path := "/_matrix/client/v3/rooms/" + roomID + "/state/" + eventType + "/" + stateKey
	var out struct {
		EventID string `json:"event_id"`
	}
	if err := c.PutJSON(ctx, path, true, content, &out); err != nil {
		return "", err
	}
	return out.EventID, nil
}

// ResolveAlias resolves a room alias. Authentication is not required.
func (c *Client) ResolveAlias(ctx context.Context, alias string) (*ResolvedAlias, error) {
	var out ResolvedAlias
	path := "/_matrix/client/v3/directory/room/" + alias
	if err := c.GetJSON(ctx, path, false, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAliases lists local aliases for a room.
func (c *Client) ListAliases(ctx context.Context, roomID string) (*RoomAliases, error) {
	var out RoomAliases
	path := "/_matrix/client/v3/rooms/" + roomID + "/aliases"
	if err := c.GetJSON(ctx, path, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetAccountData fetches global account data. The response body is the
// content object, not a wrapped event.
func (c *Client) GetAccountData(ctx context.Context, userID, eventType string) (json.RawMessage, error) {
	path := "/_matrix/client/v3/user/" + userID + "/account_data/" + eventType
	var raw json.RawMessage
	if err := c.GetJSON(ctx, path, true, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// SetAccountData writes global account data.
func (c *Client) SetAccountData(ctx context.Context, userID, eventType string, content any) error {
	path := "/_matrix/client/v3/user/" + userID + "/account_data/" + eventType
	return c.PutJSON(ctx, path, true, content, nil)
}
