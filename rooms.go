package matcha

import (
	"context"
	"encoding/json"
	"fmt"
	"math"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

// CreateRoomOptions is the public create-room request. RoomVersion may be
// any version the homeserver offers; Matcha does not impose a minimum.
type CreateRoomOptions = api.CreateRoomRequest

// PowerLevels is the content of m.room.power_levels plus the local
// user's computed level.
type PowerLevels struct {
	Ban           int            `json:"ban"`
	Events        map[string]int `json:"events,omitempty"`
	EventsDefault int            `json:"events_default"`
	Invite        int            `json:"invite"`
	Kick          int            `json:"kick"`
	Redact        int            `json:"redact"`
	StateDefault  int            `json:"state_default"`
	Users         map[string]int `json:"users,omitempty"`
	UsersDefault  int            `json:"users_default"`
	Notifications map[string]int `json:"notifications,omitempty"`

	// UserLevel is the local user's power level in this room.
	UserLevel int `json:"-"`
	// Creator is true when the local user is a room creator. In room
	// version 12 and later, creators have an unbounded level.
	Creator bool `json:"-"`
}

// CreateRoom creates a room. An empty RoomVersion lets the homeserver
// pick its default.
func (c *Client) CreateRoom(ctx context.Context, opts CreateRoomOptions) (id.RoomID, error) {
	if err := c.requireSession(); err != nil {
		return "", err
	}
	resp, err := c.api.CreateRoom(c.sessionCtx(ctx), opts)
	if err != nil {
		return "", err
	}
	rid, err := id.ParseRoomID(resp.RoomID)
	if err != nil {
		return "", fmt.Errorf("matcha: createRoom room_id: %w", err)
	}
	return rid, nil
}

// JoinOptions configures a join or restricted join.
type JoinOptions struct {
	Via    []string
	Reason string
}

// Join joins a room by ID or alias.
func (c *Client) Join(ctx context.Context, roomIDOrAlias string, via []string) (id.RoomID, error) {
	return c.JoinWithOptions(ctx, roomIDOrAlias, JoinOptions{Via: via})
}

// JoinWithOptions joins a room, including restricted and knock_restricted
// rooms the homeserver allows. Via servers and an optional reason are sent
// with the request. The homeserver evaluates restricted allow conditions.
func (c *Client) JoinWithOptions(ctx context.Context, roomIDOrAlias string, opts JoinOptions) (id.RoomID, error) {
	if err := c.requireSession(); err != nil {
		return "", err
	}
	resp, err := c.api.Join(c.sessionCtx(ctx), roomIDOrAlias, opts.Via, opts.Reason)
	if err != nil {
		return "", err
	}
	rid, err := id.ParseRoomID(resp.RoomID)
	if err != nil {
		return "", fmt.Errorf("matcha: join room_id: %w", err)
	}
	_ = c.store.SetMembership(c.sessionCtx(ctx), rid, event.MembershipJoin)
	return rid, nil
}

// Knock knocks on a room by ID or alias. Room versions 7 and later
// support knock; knock_restricted needs a version that offers that rule.
// Matcha does not refuse a version the homeserver accepts. Leave retracts
// the knock.
func (c *Client) Knock(ctx context.Context, roomIDOrAlias string, via []string, reason string) (id.RoomID, error) {
	if err := c.requireSession(); err != nil {
		return "", err
	}
	resp, err := c.api.Knock(c.sessionCtx(ctx), roomIDOrAlias, via, reason)
	if err != nil {
		return "", err
	}
	rid, err := id.ParseRoomID(resp.RoomID)
	if err != nil {
		return "", fmt.Errorf("matcha: knock room_id: %w", err)
	}
	_ = c.store.SetMembership(c.sessionCtx(ctx), rid, event.MembershipKnock)
	return rid, nil
}

// Leave leaves a room.
func (c *Client) Leave(ctx context.Context, roomID id.RoomID) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	if err := c.api.Leave(c.sessionCtx(ctx), string(roomID), ""); err != nil {
		return err
	}
	return c.store.SetMembership(c.sessionCtx(ctx), roomID, event.MembershipLeave)
}

// Forget forgets a room the user has left.
func (c *Client) Forget(ctx context.Context, roomID id.RoomID) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	return c.api.Forget(c.sessionCtx(ctx), string(roomID))
}

// Invite invites a user.
func (c *Client) Invite(ctx context.Context, roomID id.RoomID, userID id.UserID) error {
	return c.membership(ctx, roomID, userID, c.api.Invite)
}

// Kick kicks a user.
func (c *Client) Kick(ctx context.Context, roomID id.RoomID, userID id.UserID) error {
	return c.membership(ctx, roomID, userID, c.api.Kick)
}

// Ban bans a user.
func (c *Client) Ban(ctx context.Context, roomID id.RoomID, userID id.UserID) error {
	return c.membership(ctx, roomID, userID, c.api.Ban)
}

// Unban unbans a user.
func (c *Client) Unban(ctx context.Context, roomID id.RoomID, userID id.UserID) error {
	return c.membership(ctx, roomID, userID, c.api.Unban)
}

func (c *Client) membership(ctx context.Context, roomID id.RoomID, userID id.UserID, fn func(context.Context, string, string, string) error) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	return fn(c.sessionCtx(ctx), string(roomID), string(userID), "")
}

// GetStateEvent reads one state event, preferring the store after sync
// and falling back to the homeserver.
func (c *Client) GetStateEvent(ctx context.Context, roomID id.RoomID, eventType, stateKey string) (*event.Event, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	if ev, err := c.store.StateEvent(ctx, roomID, eventType, stateKey); err != nil {
		return nil, err
	} else if ev != nil {
		return ev, nil
	}
	ev, err := c.api.GetStateEvent(ctx, string(roomID), eventType, stateKey)
	if err != nil {
		return nil, err
	}
	_ = c.store.UpsertState(ctx, roomID, *ev)
	return ev, nil
}

// SetStateEvent writes one state event and records it in the store.
func (c *Client) SetStateEvent(ctx context.Context, roomID id.RoomID, eventType, stateKey string, content any) (id.EventID, error) {
	if err := c.requireSession(); err != nil {
		return "", err
	}
	ctx = c.sessionCtx(ctx)
	raw, err := json.Marshal(content)
	if err != nil {
		return "", err
	}
	eid, err := c.api.SetStateEvent(ctx, string(roomID), eventType, stateKey, json.RawMessage(raw))
	if err != nil {
		return "", err
	}
	ev := event.Event{
		Type:     eventType,
		StateKey: event.StateKeyPtr(stateKey),
		RoomID:   string(roomID),
		Sender:   string(c.Session().UserID),
		EventID:  eid,
		Content:  raw,
	}
	_ = c.store.UpsertState(ctx, roomID, ev)
	parsed, err := id.ParseEventID(eid)
	if err != nil {
		return id.EventID(eid), nil
	}
	return parsed, nil
}

func (c *Client) setNamedState(ctx context.Context, roomID id.RoomID, eventType string, content any) error {
	_, err := c.SetStateEvent(ctx, roomID, eventType, "", content)
	return err
}

// RoomName returns m.room.name.
func (c *Client) RoomName(ctx context.Context, roomID id.RoomID) (string, error) {
	ev, err := c.GetStateEvent(ctx, roomID, event.TypeName, "")
	if err != nil {
		return "", err
	}
	return ev.ContentString("name"), nil
}

// SetRoomName sets m.room.name.
func (c *Client) SetRoomName(ctx context.Context, roomID id.RoomID, name string) error {
	return c.setNamedState(ctx, roomID, event.TypeName, map[string]string{"name": name})
}

// RoomTopic returns m.room.topic. v1.20 topic content uses m.topic; the
// historical "topic" key is also accepted when reading.
func (c *Client) RoomTopic(ctx context.Context, roomID id.RoomID) (string, error) {
	ev, err := c.GetStateEvent(ctx, roomID, event.TypeTopic, "")
	if err != nil {
		return "", err
	}
	if t := ev.ContentString("topic"); t != "" {
		return t, nil
	}
	m, err := ev.ContentMap()
	if err != nil {
		return "", err
	}
	if topic, ok := m["m.topic"].(map[string]any); ok {
		if text, ok := topic["m.text"].([]any); ok && len(text) > 0 {
			if item, ok := text[0].(map[string]any); ok {
				if body, ok := item["body"].(string); ok {
					return body, nil
				}
			}
		}
	}
	return "", nil
}

// SetRoomTopic sets m.room.topic using the historical topic key, which
// homeservers still accept, and the v1.20 m.topic block.
func (c *Client) SetRoomTopic(ctx context.Context, roomID id.RoomID, topic string) error {
	content := map[string]any{
		"topic": topic,
		"m.topic": map[string]any{
			"m.text": []map[string]string{{
				"body":     topic,
				"mimetype": "text/plain",
			}},
		},
	}
	return c.setNamedState(ctx, roomID, event.TypeTopic, content)
}

// RoomAvatar returns m.room.avatar url.
func (c *Client) RoomAvatar(ctx context.Context, roomID id.RoomID) (string, error) {
	ev, err := c.GetStateEvent(ctx, roomID, event.TypeAvatar, "")
	if err != nil {
		return "", err
	}
	return ev.ContentString("url"), nil
}

// SetRoomAvatar sets m.room.avatar.
func (c *Client) SetRoomAvatar(ctx context.Context, roomID id.RoomID, url string) error {
	return c.setNamedState(ctx, roomID, event.TypeAvatar, map[string]string{"url": url})
}

// JoinRules returns m.room.join_rules join_rule.
func (c *Client) JoinRules(ctx context.Context, roomID id.RoomID) (string, error) {
	content, err := c.JoinRulesContent(ctx, roomID)
	if err != nil {
		return "", err
	}
	return content.JoinRule, nil
}

// JoinRulesContent returns m.room.join_rules, including restricted allow
// conditions when present.
func (c *Client) JoinRulesContent(ctx context.Context, roomID id.RoomID) (api.JoinRulesContent, error) {
	ev, err := c.GetStateEvent(ctx, roomID, event.TypeJoinRules, "")
	if err != nil {
		return api.JoinRulesContent{}, err
	}
	var content api.JoinRulesContent
	if len(ev.Content) > 0 {
		if err := json.Unmarshal(ev.Content, &content); err != nil {
			return api.JoinRulesContent{}, fmt.Errorf("matcha: join rules: %w", err)
		}
	}
	return content, nil
}

// SetJoinRules sets m.room.join_rules. Restricted and knock rules are
// sent as given; Matcha does not refuse a version the homeserver accepts.
func (c *Client) SetJoinRules(ctx context.Context, roomID id.RoomID, rule string) error {
	return c.SetJoinRulesContent(ctx, roomID, api.JoinRulesContent{JoinRule: rule})
}

// SetJoinRulesContent writes m.room.join_rules, including allow conditions
// for restricted and knock_restricted rooms.
func (c *Client) SetJoinRulesContent(ctx context.Context, roomID id.RoomID, content api.JoinRulesContent) error {
	return c.setNamedState(ctx, roomID, event.TypeJoinRules, content)
}

// CanonicalAlias returns m.room.canonical_alias alias.
func (c *Client) CanonicalAlias(ctx context.Context, roomID id.RoomID) (string, error) {
	ev, err := c.GetStateEvent(ctx, roomID, event.TypeCanonicalAlias, "")
	if err != nil {
		return "", err
	}
	return ev.ContentString("alias"), nil
}

// SetCanonicalAlias sets m.room.canonical_alias.
func (c *Client) SetCanonicalAlias(ctx context.Context, roomID id.RoomID, alias string) error {
	return c.setNamedState(ctx, roomID, event.TypeCanonicalAlias, map[string]string{"alias": alias})
}

// EncryptionAlgorithm returns m.room.encryption algorithm, or empty if unset.
func (c *Client) EncryptionAlgorithm(ctx context.Context, roomID id.RoomID) (string, error) {
	ev, err := c.GetStateEvent(ctx, roomID, event.TypeEncryption, "")
	if err != nil {
		if api.IsCode(err, api.CodeNotFound) {
			return "", nil
		}
		return "", err
	}
	return ev.ContentString("algorithm"), nil
}

// SetEncryption sets m.room.encryption. Megolm defaults are a one-week
// rotation period and 100 messages.
func (c *Client) SetEncryption(ctx context.Context, roomID id.RoomID, algorithm string) error {
	content := map[string]any{"algorithm": algorithm}
	if algorithm == "m.megolm.v1.aes-sha2" {
		content["rotation_period_ms"] = 604800000
		content["rotation_period_msgs"] = 100
	}
	return c.setNamedState(ctx, roomID, event.TypeEncryption, content)
}

// HistoryVisibility returns m.room.history_visibility, defaulting to shared.
func (c *Client) HistoryVisibility(ctx context.Context, roomID id.RoomID) (string, error) {
	ev, err := c.GetStateEvent(ctx, roomID, event.TypeHistoryVisibility, "")
	if err != nil {
		if api.IsCode(err, api.CodeNotFound) {
			return event.HistoryShared, nil
		}
		return "", err
	}
	v := ev.ContentString("history_visibility")
	if v == "" {
		return event.HistoryShared, nil
	}
	return v, nil
}

// SetHistoryVisibility sets m.room.history_visibility.
func (c *Client) SetHistoryVisibility(ctx context.Context, roomID id.RoomID, visibility string) error {
	return c.setNamedState(ctx, roomID, event.TypeHistoryVisibility, map[string]string{"history_visibility": visibility})
}

// RoomVersion returns the room version from m.room.create. Missing
// room_version defaults to "1" as the spec describes.
func (c *Client) RoomVersion(ctx context.Context, roomID id.RoomID) (string, error) {
	ev, err := c.GetStateEvent(ctx, roomID, event.TypeCreate, "")
	if err != nil {
		return "", err
	}
	v := ev.ContentString("room_version")
	if v == "" {
		return "1", nil
	}
	return v, nil
}

// Tombstone returns the replacement room ID from m.room.tombstone, or
// empty if the room has not been upgraded.
func (c *Client) Tombstone(ctx context.Context, roomID id.RoomID) (id.RoomID, error) {
	ev, err := c.GetStateEvent(ctx, roomID, event.TypeTombstone, "")
	if err != nil {
		if api.IsCode(err, api.CodeNotFound) {
			return "", nil
		}
		return "", err
	}
	rep := ev.ContentString("replacement_room")
	if rep == "" {
		return "", nil
	}
	return id.ParseRoomID(rep)
}

// MemberEvent returns m.room.member for userID.
func (c *Client) MemberEvent(ctx context.Context, roomID id.RoomID, userID id.UserID) (*event.Event, error) {
	return c.GetStateEvent(ctx, roomID, event.TypeMember, string(userID))
}

// PowerLevels reads m.room.power_levels and reports what the local user
// may send. Editing levels can follow.
func (c *Client) PowerLevels(ctx context.Context, roomID id.RoomID) (*PowerLevels, error) {
	ev, err := c.GetStateEvent(ctx, roomID, event.TypePowerLevels, "")
	if err != nil && !api.IsCode(err, api.CodeNotFound) {
		return nil, err
	}
	pl := defaultPowerLevels()
	if ev != nil && len(ev.Content) > 0 {
		if err := json.Unmarshal(ev.Content, pl); err != nil {
			return nil, fmt.Errorf("matcha: power levels: %w", err)
		}
		applyPowerDefaults(pl)
	}
	user := string(c.Session().UserID)
	create, _ := c.GetStateEvent(ctx, roomID, event.TypeCreate, "")
	version := "1"
	if create != nil {
		if v := create.ContentString("room_version"); v != "" {
			version = v
		}
	}
	pl.Creator = isCreator(create, user)
	pl.UserLevel = userPower(pl, create, user, version)
	return pl, nil
}

// CanSend reports whether the local user may send eventType. state
// selects the state-event default.
func (pl *PowerLevels) CanSend(eventType string, state bool) bool {
	if pl == nil {
		return false
	}
	if pl.Creator && pl.UserLevel == math.MaxInt {
		return true
	}
	need := pl.EventsDefault
	if state {
		need = pl.StateDefault
	}
	if pl.Events != nil {
		if v, ok := pl.Events[eventType]; ok {
			need = v
		}
	}
	return pl.UserLevel >= need
}

// ResolveAlias resolves a room alias to a room ID.
func (c *Client) ResolveAlias(ctx context.Context, alias id.RoomAlias) (id.RoomID, []id.ServerName, error) {
	resp, err := c.api.ResolveAlias(c.sessionCtx(ctx), string(alias))
	if err != nil {
		return "", nil, err
	}
	rid, err := id.ParseRoomID(resp.RoomID)
	if err != nil {
		return "", nil, err
	}
	servers := make([]id.ServerName, 0, len(resp.Servers))
	for _, s := range resp.Servers {
		servers = append(servers, id.ServerName(s))
	}
	return rid, servers, nil
}

// ListAliases lists aliases the local homeserver holds for the room.
func (c *Client) ListAliases(ctx context.Context, roomID id.RoomID) ([]id.RoomAlias, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	resp, err := c.api.ListAliases(c.sessionCtx(ctx), string(roomID))
	if err != nil {
		return nil, err
	}
	out := make([]id.RoomAlias, 0, len(resp.Aliases))
	for _, a := range resp.Aliases {
		parsed, err := id.ParseRoomAlias(a)
		if err != nil {
			return nil, err
		}
		out = append(out, parsed)
	}
	return out, nil
}

// DirectRooms reads m.direct account data from the store, fetching it
// from the homeserver when the store has none.
func (c *Client) DirectRooms(ctx context.Context) (map[id.UserID][]id.RoomID, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	raw, err := c.store.AccountData(ctx, event.TypeDirect)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		raw, err = c.api.GetAccountData(ctx, string(c.Session().UserID), event.TypeDirect)
		if err != nil {
			if api.IsCode(err, api.CodeNotFound) {
				return map[id.UserID][]id.RoomID{}, nil
			}
			return nil, err
		}
		_ = c.store.SetAccountData(ctx, event.TypeDirect, raw)
	}
	return parseDirect(raw)
}

// SetDirectRooms writes m.direct account data.
func (c *Client) SetDirectRooms(ctx context.Context, direct map[id.UserID][]id.RoomID) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	body := map[string][]string{}
	for u, rooms := range direct {
		ids := make([]string, len(rooms))
		for i, r := range rooms {
			ids[i] = string(r)
		}
		body[string(u)] = ids
	}
	if err := c.api.SetAccountData(ctx, string(c.Session().UserID), event.TypeDirect, body); err != nil {
		return err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.store.SetAccountData(ctx, event.TypeDirect, raw)
}

func parseDirect(raw json.RawMessage) (map[id.UserID][]id.RoomID, error) {
	var body map[string][]string
	if len(raw) == 0 {
		return map[id.UserID][]id.RoomID{}, nil
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("matcha: m.direct: %w", err)
	}
	out := map[id.UserID][]id.RoomID{}
	for u, rooms := range body {
		uid, err := id.ParseUserID(u)
		if err != nil {
			return nil, err
		}
		for _, r := range rooms {
			rid, err := id.ParseRoomID(r)
			if err != nil {
				return nil, err
			}
			out[uid] = append(out[uid], rid)
		}
	}
	return out, nil
}

func defaultPowerLevels() *PowerLevels {
	return &PowerLevels{
		Ban:           50,
		EventsDefault: 0,
		Invite:        0,
		Kick:          50,
		Redact:        50,
		StateDefault:  50,
		UsersDefault:  0,
		Users:         map[string]int{},
		Events:        map[string]int{},
	}
}

func applyPowerDefaults(pl *PowerLevels) {
	if pl.Users == nil {
		pl.Users = map[string]int{}
	}
	if pl.Events == nil {
		pl.Events = map[string]int{}
	}
}

func userPower(pl *PowerLevels, create *event.Event, user, version string) int {
	if isCreator(create, user) && roomVersionAtLeast(version, 12) {
		return math.MaxInt
	}
	if pl != nil {
		if v, ok := pl.Users[user]; ok {
			return v
		}
		if create == nil && pl.UsersDefault == 0 && len(pl.Users) == 0 {
			// no power levels event: creator 100 in v1-11
		}
		return pl.UsersDefault
	}
	if isCreator(create, user) {
		return 100
	}
	return 0
}

func isCreator(create *event.Event, user string) bool {
	if create == nil || user == "" {
		return false
	}
	if create.Sender == user {
		return true
	}
	if c := create.ContentString("creator"); c == user {
		return true
	}
	m, err := create.ContentMap()
	if err != nil {
		return false
	}
	raw, ok := m["additional_creators"].([]any)
	if !ok {
		return false
	}
	for _, v := range raw {
		if s, ok := v.(string); ok && s == user {
			return true
		}
	}
	return false
}

func roomVersionAtLeast(version string, n int) bool {
	var v int
	for i := 0; i < len(version); i++ {
		if version[i] < '0' || version[i] > '9' {
			return false
		}
		v = v*10 + int(version[i]-'0')
	}
	return v >= n
}
