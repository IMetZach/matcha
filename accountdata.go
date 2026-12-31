package matcha

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/id"
)

// GetAccountData returns global account data of eventType. The store is
// consulted first; a miss fetches from the homeserver and is written back.
// Missing data returns nil, nil.
func (c *Client) GetAccountData(ctx context.Context, eventType string) (json.RawMessage, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	raw, err := c.store.AccountData(ctx, eventType)
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		return raw, nil
	}
	raw, err = c.api.GetAccountData(ctx, string(c.Session().UserID), eventType)
	if err != nil {
		if api.IsCode(err, api.CodeNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if len(raw) > 0 {
		_ = c.store.SetAccountData(ctx, eventType, raw)
	}
	return raw, nil
}

// SetAccountData writes global account data and updates the store.
func (c *Client) SetAccountData(ctx context.Context, eventType string, content any) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	if err := c.api.SetAccountData(ctx, string(c.Session().UserID), eventType, content); err != nil {
		return err
	}
	raw, err := json.Marshal(content)
	if err != nil {
		return fmt.Errorf("matcha: account data: %w", err)
	}
	return c.store.SetAccountData(ctx, eventType, raw)
}

// GetRoomAccountData returns per-room account data of eventType. The store
// is consulted first; a miss fetches from the homeserver. Missing data
// returns nil, nil.
func (c *Client) GetRoomAccountData(ctx context.Context, roomID id.RoomID, eventType string) (json.RawMessage, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	raw, err := c.store.RoomAccountData(ctx, roomID, eventType)
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		return raw, nil
	}
	raw, err = c.api.GetRoomAccountData(ctx, string(c.Session().UserID), string(roomID), eventType)
	if err != nil {
		if api.IsCode(err, api.CodeNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if len(raw) > 0 {
		_ = c.store.SetRoomAccountData(ctx, roomID, eventType, raw)
	}
	return raw, nil
}

// SetRoomAccountData writes per-room account data and updates the store.
func (c *Client) SetRoomAccountData(ctx context.Context, roomID id.RoomID, eventType string, content any) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	user := c.Session().UserID
	if err := c.api.SetRoomAccountData(ctx, string(user), string(roomID), eventType, content); err != nil {
		return err
	}
	raw, err := json.Marshal(content)
	if err != nil {
		return fmt.Errorf("matcha: room account data: %w", err)
	}
	return c.store.SetRoomAccountData(ctx, roomID, eventType, raw)
}
