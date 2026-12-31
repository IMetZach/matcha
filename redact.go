package matcha

import (
	"context"
	"fmt"

	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

// Redact redacts eventID in roomID. An empty txnID generates one.
func (c *Client) Redact(ctx context.Context, roomID id.RoomID, eventID id.EventID, reason, txnID string) (id.EventID, error) {
	if err := c.requireSession(); err != nil {
		return "", err
	}
	if txnID == "" {
		txnID = c.txn.Next()
	}
	resp, err := c.api.RedactEvent(c.sessionCtx(ctx), string(roomID), string(eventID), txnID, reason)
	if err != nil {
		return "", err
	}
	eid, err := id.ParseEventID(resp.EventID)
	if err != nil {
		return "", fmt.Errorf("matcha: redact event_id: %w", err)
	}
	return eid, nil
}

func (c *Client) applyRoomRedactions(ctx context.Context, roomID id.RoomID) error {
	version := c.roomVersionCached(ctx, roomID)
	timeline, err := c.store.RecentEvents(ctx, roomID, 0)
	if err != nil {
		return err
	}
	state, err := c.store.RoomState(ctx, roomID)
	if err != nil {
		return err
	}
	byID := map[string]event.Event{}
	redactions := map[string]event.Event{}
	consider := func(ev event.Event) {
		if ev.EventID != "" {
			byID[ev.EventID] = ev
		}
		if ev.Type == event.TypeRedaction {
			if target := ev.RedactsID(); target != "" {
				redactions[target] = ev
			}
		}
	}
	for _, ev := range timeline {
		consider(ev)
	}
	for _, ev := range state {
		consider(ev)
	}
	apply := func(ev event.Event) error {
		redaction, ok := redactions[ev.EventID]
		already := ev.Unsigned.RedactedBecause != nil
		if !ok && !already {
			return nil
		}
		redacted := event.Redact(ev, version)
		if ok {
			r := redaction.Clone()
			redacted.Unsigned.RedactedBecause = &r
		}
		return c.store.ReplaceEvent(ctx, roomID, redacted)
	}
	for _, ev := range byID {
		if err := apply(ev); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) roomVersionCached(ctx context.Context, roomID id.RoomID) string {
	ev, err := c.store.StateEvent(ctx, roomID, event.TypeCreate, "")
	if err != nil || ev == nil {
		return "1"
	}
	v := ev.ContentString("room_version")
	if v == "" {
		return "1"
	}
	return v
}
