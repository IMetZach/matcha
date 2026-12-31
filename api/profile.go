package api

import (
	"context"
	"encoding/json"
)

// Profile is GET /_matrix/client/v3/profile/{userId}.
type Profile struct {
	DisplayName string                     `json:"displayname,omitempty"`
	AvatarURL   string                     `json:"avatar_url,omitempty"`
	Timezone    string                     `json:"m.tz,omitempty"`
	Extra       map[string]json.RawMessage `json:"-"`
}

// UnmarshalJSON keeps known profile fields and any extra keys.
func (p *Profile) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if v, ok := raw["displayname"]; ok {
		_ = json.Unmarshal(v, &p.DisplayName)
		delete(raw, "displayname")
	}
	if v, ok := raw["avatar_url"]; ok {
		_ = json.Unmarshal(v, &p.AvatarURL)
		delete(raw, "avatar_url")
	}
	if v, ok := raw["m.tz"]; ok {
		_ = json.Unmarshal(v, &p.Timezone)
		delete(raw, "m.tz")
	}
	if len(raw) > 0 {
		p.Extra = raw
	}
	return nil
}

// GetProfile fetches a user's profile. Authentication is optional on this
// endpoint; Matcha still sends Bearer when a token is set.
func (c *Client) GetProfile(ctx context.Context, userID string) (*Profile, error) {
	var out Profile
	if err := c.GetJSON(ctx, "/_matrix/client/v3/profile/"+userID, true, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetProfileField writes one profile key for userID.
func (c *Client) SetProfileField(ctx context.Context, userID, key string, value any) error {
	path := "/_matrix/client/v3/profile/" + userID + "/" + key
	return c.PutJSON(ctx, path, true, map[string]any{key: value}, nil)
}
