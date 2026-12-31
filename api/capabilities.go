package api

import (
	"context"
	"encoding/json"
	"net/http"
)

// BooleanCapability is a capability with an enabled flag.
type BooleanCapability struct {
	Enabled bool `json:"enabled"`
}

// RoomVersionsCapability describes room versions the homeserver supports.
type RoomVersionsCapability struct {
	Default   string            `json:"default"`
	Available map[string]string `json:"available"`
}

// ProfileFieldsCapability describes extended profile field support.
type ProfileFieldsCapability struct {
	Enabled    bool     `json:"enabled"`
	Allowed    []string `json:"allowed,omitempty"`
	Disallowed []string `json:"disallowed,omitempty"`
}

// DelayedEventsCapability describes delayed-event limits.
type DelayedEventsCapability struct {
	MaxDelayMS   int64 `json:"max_delay_ms"`
	MaxScheduled int64 `json:"max_scheduled"`
}

// AccountModerationCapability describes admin lock and suspend support.
type AccountModerationCapability struct {
	Lock    bool `json:"lock"`
	Suspend bool `json:"suspend"`
}

// Capabilities is the typed view of GET /_matrix/client/v3/capabilities.
type Capabilities struct {
	ChangePassword      *BooleanCapability           `json:"m.change_password,omitempty"`
	RoomVersions        *RoomVersionsCapability      `json:"m.room_versions,omitempty"`
	ProfileFields       *ProfileFieldsCapability     `json:"m.profile_fields,omitempty"`
	SetDisplayName      *BooleanCapability           `json:"m.set_displayname,omitempty"`
	SetAvatarURL        *BooleanCapability           `json:"m.set_avatar_url,omitempty"`
	ThreePIDChanges     *BooleanCapability           `json:"m.3pid_changes,omitempty"`
	GetLoginToken       *BooleanCapability           `json:"m.get_login_token,omitempty"`
	ForgetForcedOnLeave *BooleanCapability           `json:"m.forget_forced_upon_leave,omitempty"`
	PreviewURL          *BooleanCapability           `json:"m.preview_url,omitempty"`
	DelayedEvents       *DelayedEventsCapability     `json:"m.delayed_events,omitempty"`
	AccountModeration   *AccountModerationCapability `json:"m.account_moderation,omitempty"`
	Raw                 map[string]json.RawMessage   `json:"-"`
}

type capabilitiesResponse struct {
	Capabilities map[string]json.RawMessage `json:"capabilities"`
}

// GetCapabilities fetches GET /_matrix/client/v3/capabilities.
func (c *Client) GetCapabilities(ctx context.Context) (*Capabilities, error) {
	var raw capabilitiesResponse
	if _, err := c.Do(ctx, Request{
		Method: http.MethodGet,
		Path:   "/_matrix/client/v3/capabilities",
		Auth:   true,
		Dest:   &raw,
	}); err != nil {
		return nil, err
	}
	out := &Capabilities{Raw: raw.Capabilities}
	if out.Raw == nil {
		out.Raw = map[string]json.RawMessage{}
	}
	decodeCap(raw.Capabilities, "m.change_password", &out.ChangePassword)
	decodeCap(raw.Capabilities, "m.room_versions", &out.RoomVersions)
	decodeCap(raw.Capabilities, "m.profile_fields", &out.ProfileFields)
	decodeCap(raw.Capabilities, "m.set_displayname", &out.SetDisplayName)
	decodeCap(raw.Capabilities, "m.set_avatar_url", &out.SetAvatarURL)
	decodeCap(raw.Capabilities, "m.3pid_changes", &out.ThreePIDChanges)
	decodeCap(raw.Capabilities, "m.get_login_token", &out.GetLoginToken)
	decodeCap(raw.Capabilities, "m.forget_forced_upon_leave", &out.ForgetForcedOnLeave)
	decodeCap(raw.Capabilities, "m.preview_url", &out.PreviewURL)
	decodeCap(raw.Capabilities, "m.delayed_events", &out.DelayedEvents)
	decodeCap(raw.Capabilities, "m.account_moderation", &out.AccountModeration)
	return out, nil
}

func decodeCap[T any](raw map[string]json.RawMessage, key string, dest **T) {
	b, ok := raw[key]
	if !ok {
		return
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return
	}
	*dest = &v
}
