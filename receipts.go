package matcha

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

const defaultTypingTimeout = 30 * time.Second

// SendReceipt sends m.read or m.read.private for eventID. Empty threadID
// sends an unthreaded receipt.
func (c *Client) SendReceipt(ctx context.Context, roomID id.RoomID, eventID id.EventID, receiptType, threadID string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	if receiptType == "" {
		receiptType = event.ReceiptRead
	}
	return c.api.SendReceipt(c.sessionCtx(ctx), string(roomID), receiptType, string(eventID), threadID)
}

// SetFullyRead sets the m.fully_read marker and optionally a public read receipt.
func (c *Client) SetFullyRead(ctx context.Context, roomID id.RoomID, eventID id.EventID) error {
	return c.SetReadMarkers(ctx, roomID, eventID, eventID, "")
}

// SetReadMarkers updates the fully-read marker and optional receipts.
func (c *Client) SetReadMarkers(ctx context.Context, roomID id.RoomID, fullyRead, read, readPrivate id.EventID) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	req := api.ReadMarkersRequest{
		FullyRead:   string(fullyRead),
		Read:        string(read),
		ReadPrivate: string(readPrivate),
	}
	if err := c.api.SetReadMarkers(c.sessionCtx(ctx), string(roomID), req); err != nil {
		return err
	}
	if fullyRead != "" {
		raw, _ := json.Marshal(map[string]string{"event_id": string(fullyRead)})
		_ = c.store.SetRoomAccountData(c.sessionCtx(ctx), roomID, event.TypeFullyRead, raw)
	}
	return nil
}

// FullyRead returns the stored m.fully_read event ID, or empty.
func (c *Client) FullyRead(ctx context.Context, roomID id.RoomID) (id.EventID, error) {
	raw, err := c.store.RoomAccountData(c.sessionCtx(ctx), roomID, event.TypeFullyRead)
	if err != nil {
		return "", err
	}
	if len(raw) == 0 {
		return "", nil
	}
	var body struct {
		EventID string `json:"event_id"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return "", fmt.Errorf("matcha: m.fully_read: %w", err)
	}
	if body.EventID == "" {
		return "", nil
	}
	return id.ParseEventID(body.EventID)
}

// SetMarkedUnread writes m.marked_unread room account data.
func (c *Client) SetMarkedUnread(ctx context.Context, roomID id.RoomID, unread bool) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	body := map[string]bool{"unread": unread}
	user := c.Session().UserID
	if err := c.api.SetRoomAccountData(c.sessionCtx(ctx), string(user), string(roomID), event.TypeMarkedUnread, body); err != nil {
		return err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.store.SetRoomAccountData(c.sessionCtx(ctx), roomID, event.TypeMarkedUnread, raw)
}

// MarkedUnread reports whether m.marked_unread is set.
func (c *Client) MarkedUnread(ctx context.Context, roomID id.RoomID) (bool, error) {
	raw, err := c.store.RoomAccountData(c.sessionCtx(ctx), roomID, event.TypeMarkedUnread)
	if err != nil {
		return false, err
	}
	if len(raw) == 0 {
		return false, nil
	}
	var body struct {
		Unread bool `json:"unread"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return false, fmt.Errorf("matcha: m.marked_unread: %w", err)
	}
	return body.Unread, nil
}

// Receipts returns the latest receipts known for a room after sync.
func (c *Client) Receipts(roomID id.RoomID) []Receipt {
	c.ephem.mu.Lock()
	defer c.ephem.mu.Unlock()
	var out []Receipt
	for _, byThread := range c.ephem.receipts[roomID] {
		for _, byUser := range byThread {
			for _, r := range byUser {
				out = append(out, r)
			}
		}
	}
	return out
}

// UnreadNotifications returns notification counts from the last sync.
func (c *Client) UnreadNotifications(roomID id.RoomID) api.UnreadNotifications {
	c.ephem.mu.Lock()
	defer c.ephem.mu.Unlock()
	return c.ephem.unread[roomID]
}

// ThreadUnreadNotifications returns per-thread unread counts from sync.
func (c *Client) ThreadUnreadNotifications(roomID id.RoomID) map[string]api.UnreadNotifications {
	c.ephem.mu.Lock()
	defer c.ephem.mu.Unlock()
	src := c.ephem.threadUnread[roomID]
	out := make(map[string]api.UnreadNotifications, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// SendTyping sets typing state. A non-positive timeout uses 30s when typing.
func (c *Client) SendTyping(ctx context.Context, roomID id.RoomID, typing bool, timeout time.Duration) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ms := 0
	if typing {
		if timeout <= 0 {
			timeout = defaultTypingTimeout
		}
		ms = int(timeout / time.Millisecond)
	}
	return c.api.SetTyping(c.sessionCtx(ctx), string(roomID), string(c.Session().UserID), typing, ms)
}

// TypingUsers returns users currently typing in the room after sync.
func (c *Client) TypingUsers(roomID id.RoomID) []id.UserID {
	c.ephem.mu.Lock()
	defer c.ephem.mu.Unlock()
	src := c.ephem.typing[roomID]
	out := make([]id.UserID, len(src))
	copy(out, src)
	return out
}

func (c *Client) applyEphemeral(roomID id.RoomID, events []event.Event, unread api.UnreadNotifications, threadUnread map[string]api.UnreadNotifications) {
	c.ephem.mu.Lock()
	defer c.ephem.mu.Unlock()
	c.ephem.unread[roomID] = unread
	if threadUnread != nil {
		cp := make(map[string]api.UnreadNotifications, len(threadUnread))
		for k, v := range threadUnread {
			cp[k] = v
		}
		c.ephem.threadUnread[roomID] = cp
	}
	for _, ev := range events {
		switch ev.Type {
		case event.TypeTyping:
			c.ephem.typing[roomID] = parseTyping(ev)
		case event.TypeReceipt:
			c.applyReceiptEventLocked(roomID, ev)
		}
	}
}

func parseTyping(ev event.Event) []id.UserID {
	m, err := ev.ContentMap()
	if err != nil {
		return nil
	}
	raw, _ := m["user_ids"].([]any)
	out := make([]id.UserID, 0, len(raw))
	for _, v := range raw {
		s, _ := v.(string)
		if s == "" {
			continue
		}
		uid, err := id.ParseUserID(s)
		if err != nil {
			continue
		}
		out = append(out, uid)
	}
	return out
}

func (c *Client) applyReceiptEventLocked(roomID id.RoomID, ev event.Event) {
	var content map[string]map[string]map[string]struct {
		TS       int64  `json:"ts"`
		ThreadID string `json:"thread_id"`
	}
	if err := json.Unmarshal(ev.Content, &content); err != nil {
		return
	}
	if c.ephem.receipts[roomID] == nil {
		c.ephem.receipts[roomID] = map[string]map[string]map[string]Receipt{}
	}
	for eventID, byType := range content {
		for receiptType, byUser := range byType {
			for user, rec := range byUser {
				thread := rec.ThreadID
				if c.ephem.receipts[roomID][receiptType] == nil {
					c.ephem.receipts[roomID][receiptType] = map[string]map[string]Receipt{}
				}
				if c.ephem.receipts[roomID][receiptType][thread] == nil {
					c.ephem.receipts[roomID][receiptType][thread] = map[string]Receipt{}
				}
				uid, err := id.ParseUserID(user)
				if err != nil {
					continue
				}
				eid, err := id.ParseEventID(eventID)
				if err != nil {
					continue
				}
				c.ephem.receipts[roomID][receiptType][thread][user] = Receipt{
					UserID:   uid,
					EventID:  eid,
					Type:     receiptType,
					ThreadID: thread,
					TS:       rec.TS,
				}
			}
		}
	}
}
