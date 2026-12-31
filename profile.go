package matcha

import (
	"context"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/id"
)

// Profile is a user's display name, avatar, and optional extra fields.
type Profile struct {
	UserID      id.UserID
	DisplayName string
	AvatarURL   string
	Timezone    string
}

// GetProfile fetches profile information for userID.
func (c *Client) GetProfile(ctx context.Context, userID id.UserID) (*Profile, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	got, err := c.api.GetProfile(c.sessionCtx(ctx), string(userID))
	if err != nil {
		return nil, err
	}
	return profileFromAPI(userID, got), nil
}

// SetDisplayName sets the local user's display name.
func (c *Client) SetDisplayName(ctx context.Context, name string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	user := c.Session().UserID
	return c.api.SetProfileField(c.sessionCtx(ctx), string(user), "displayname", name)
}

// SetAvatar sets the local user's avatar to an mxc:// URI.
func (c *Client) SetAvatar(ctx context.Context, mxc string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	user := c.Session().UserID
	return c.api.SetProfileField(c.sessionCtx(ctx), string(user), "avatar_url", mxc)
}

func profileFromAPI(userID id.UserID, got *api.Profile) *Profile {
	if got == nil {
		return &Profile{UserID: userID}
	}
	return &Profile{
		UserID:      userID,
		DisplayName: got.DisplayName,
		AvatarURL:   got.AvatarURL,
		Timezone:    got.Timezone,
	}
}
