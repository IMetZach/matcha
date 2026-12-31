package matcha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

const (
	defaultSyncTimeout = 30 * time.Second
	defaultGapPages    = 20
	defaultGapLimit    = 50
)

// Filter is the public name for an api.Filter.
type Filter = api.Filter

// SyncOptions configures Client.Sync and Client.SyncOnce.
type SyncOptions struct {
	// Timeout is the long-poll wait. Zero uses 30s. Negative returns immediately.
	Timeout time.Duration
	// Filter is uploaded or sent inline. LazyLoadMembers is applied when
	// Filter is nil and LazyLoadMembers is true.
	Filter *Filter
	// FilterID reuses a previously uploaded filter. Wins over Filter.
	FilterID string
	// LazyLoadMembers requests lazy-loading member filters when Filter is nil.
	LazyLoadMembers bool
	// FullState asks for complete room state.
	FullState bool
	// SetPresence is offline, online, or unavailable. Empty uses the spec default.
	SetPresence string
	// SkipGapFill leaves limited-timeline gaps unfilled.
	SkipGapFill bool
	// MaxGapPages caps /messages pagination while filling a gap. Zero uses 20.
	MaxGapPages int
	// OnSync is called after each successful apply. It must not block the loop
	// for long. A returned error stops Sync.
	OnSync func(resp *api.SyncResponse) error
}

// Sync runs the /sync long-poll loop until ctx or the session context is
// cancelled. The stored next_batch token is reused as since.
func (c *Client) Sync(ctx context.Context, opts SyncOptions) error {
	ctx = c.syncContext(ctx)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := c.SyncOnce(ctx, opts); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if isSyncStop(err) {
				return err
			}
			c.log().Debug("sync retry after error", "err", err)
			if waitErr := sleepCtx(ctx, time.Second); waitErr != nil {
				return waitErr
			}
		}
	}
}

// SyncOnce performs one /sync, applies the result to the event store, fills
// limited timelines, and stores next_batch.
func (c *Client) SyncOnce(ctx context.Context, opts SyncOptions) (*api.SyncResponse, error) {
	ctx = c.sessionCtx(ctx)
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	since, err := c.store.SyncToken(ctx)
	if err != nil {
		return nil, err
	}
	filter, err := c.syncFilter(ctx, opts)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = defaultSyncTimeout
	}
	timeoutMS := int(timeout / time.Millisecond)
	if timeout < 0 {
		timeoutMS = 0
	}
	c.log().Debug("sync request", "since_set", since != "", "timeout_ms", timeoutMS)
	resp, err := c.api.Sync(ctx, api.SyncRequest{
		Filter:      filter,
		FullState:   opts.FullState,
		SetPresence: opts.SetPresence,
		Since:       since,
		TimeoutMS:   timeoutMS,
	})
	if err != nil {
		return nil, err
	}
	if err := c.applySync(ctx, since, resp, opts); err != nil {
		return nil, err
	}
	if err := c.store.SetSyncToken(ctx, resp.NextBatch); err != nil {
		return nil, err
	}
	c.log().Debug("sync token stored")
	if opts.OnSync != nil {
		if err := opts.OnSync(resp); err != nil {
			return resp, err
		}
	}
	return resp, nil
}

func (c *Client) syncFilter(ctx context.Context, opts SyncOptions) (string, error) {
	if opts.FilterID != "" {
		return opts.FilterID, nil
	}
	var f *Filter
	switch {
	case opts.Filter != nil:
		f = opts.Filter
	case opts.LazyLoadMembers:
		lf := api.LazyLoadMembersFilter()
		f = &lf
	}
	if f == nil {
		return "", nil
	}
	return api.EncodeFilter(*f)
}

func (c *Client) applySync(ctx context.Context, since string, resp *api.SyncResponse, opts SyncOptions) error {
	userID := c.Session().UserID
	for _, ev := range resp.AccountData.Events {
		if err := c.store.SetAccountData(ctx, ev.Type, ev.Content); err != nil {
			return err
		}
	}
	if err := c.catchUpDeviceLists(ctx, since, resp.NextBatch); err != nil {
		return err
	}
	if err := c.applyDeviceLists(ctx, resp.DeviceLists); err != nil {
		return err
	}
	if err := c.refreshTrackedKeys(ctx); err != nil {
		c.log().Debug("device list refresh failed", "err", err)
	}
	if err := c.processToDevice(ctx, resp.ToDevice.Events); err != nil {
		return err
	}
	if err := c.maintainKeys(ctx, resp); err != nil {
		c.log().Debug("one-time key maintenance failed", "err", err)
	}
	for roomID, room := range resp.Rooms.Join {
		if err := c.applyJoined(ctx, id.RoomID(roomID), room, since, userID, opts); err != nil {
			return err
		}
	}
	for roomID, room := range resp.Rooms.Leave {
		if err := c.applyLeft(ctx, id.RoomID(roomID), room, userID); err != nil {
			return err
		}
	}
	for roomID, room := range resp.Rooms.Invite {
		rid, err := id.ParseRoomID(roomID)
		if err != nil {
			return fmt.Errorf("matcha: invite room: %w", err)
		}
		if err := c.store.SetInviteState(ctx, rid, room.InviteState.Events); err != nil {
			return err
		}
		if err := c.store.SetMembership(ctx, rid, event.MembershipInvite); err != nil {
			return err
		}
	}
	for roomID, room := range resp.Rooms.Knock {
		rid, err := id.ParseRoomID(roomID)
		if err != nil {
			return fmt.Errorf("matcha: knock room: %w", err)
		}
		if err := c.store.SetInviteState(ctx, rid, room.KnockState.Events); err != nil {
			return err
		}
		if err := c.store.SetMembership(ctx, rid, event.MembershipKnock); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) applyJoined(ctx context.Context, roomID id.RoomID, room api.JoinedRoom, since string, userID id.UserID, opts SyncOptions) error {
	if room.StateAfter != nil {
		if err := c.upsertStateList(ctx, roomID, room.StateAfter.Events); err != nil {
			return err
		}
	} else {
		if err := c.upsertStateList(ctx, roomID, room.State.Events); err != nil {
			return err
		}
	}
	if room.Timeline.Limited && !opts.SkipGapFill {
		if err := c.fillGap(ctx, roomID, since, room.Timeline.PrevBatch, opts); err != nil {
			return err
		}
	}
	timeline := withRoomID(roomID, room.Timeline.Events)
	if err := c.store.AppendTimeline(ctx, roomID, timeline); err != nil {
		return err
	}
	if room.StateAfter == nil {
		if err := c.upsertStateList(ctx, roomID, timeline); err != nil {
			return err
		}
	}
	for _, ev := range room.AccountData.Events {
		if err := c.store.SetRoomAccountData(ctx, roomID, ev.Type, ev.Content); err != nil {
			return err
		}
	}
	if err := c.noteMembership(ctx, roomID, userID, room.State.Events, timeline); err != nil {
		return err
	}
	if err := c.applyRoomRedactions(ctx, roomID); err != nil {
		return err
	}
	if err := c.noteRoomCrypto(ctx, roomID, append(append([]event.Event{}, room.State.Events...), timeline...)); err != nil {
		return err
	}
	c.noteRoomVerification(ctx, roomID, timeline)
	c.applyEphemeral(roomID, room.Ephemeral.Events, room.UnreadNotifications, room.UnreadThreadNotifications)
	mem, err := c.store.RoomMembership(ctx, roomID)
	if err != nil {
		return err
	}
	if mem == "" {
		return c.store.SetMembership(ctx, roomID, event.MembershipJoin)
	}
	return nil
}

func (c *Client) applyLeft(ctx context.Context, roomID id.RoomID, room api.LeftRoom, userID id.UserID) error {
	if room.StateAfter != nil {
		if err := c.upsertStateList(ctx, roomID, room.StateAfter.Events); err != nil {
			return err
		}
	} else if err := c.upsertStateList(ctx, roomID, room.State.Events); err != nil {
		return err
	}
	timeline := withRoomID(roomID, room.Timeline.Events)
	if err := c.store.AppendTimeline(ctx, roomID, timeline); err != nil {
		return err
	}
	if room.StateAfter == nil {
		if err := c.upsertStateList(ctx, roomID, timeline); err != nil {
			return err
		}
	}
	for _, ev := range room.AccountData.Events {
		if err := c.store.SetRoomAccountData(ctx, roomID, ev.Type, ev.Content); err != nil {
			return err
		}
	}
	if err := c.noteMembership(ctx, roomID, userID, room.State.Events, timeline); err != nil {
		return err
	}
	if err := c.applyRoomRedactions(ctx, roomID); err != nil {
		return err
	}
	return c.store.SetMembership(ctx, roomID, event.MembershipLeave)
}

func (c *Client) upsertStateList(ctx context.Context, roomID id.RoomID, events []event.Event) error {
	for _, ev := range events {
		if !ev.IsState() {
			continue
		}
		ev = ev.WithRoomID(string(roomID))
		if err := c.store.UpsertState(ctx, roomID, ev); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) noteMembership(ctx context.Context, roomID id.RoomID, userID id.UserID, lists ...[]event.Event) error {
	if userID == "" {
		return nil
	}
	for _, list := range lists {
		for _, ev := range list {
			if ev.Type != event.TypeMember || ev.StateKeyValue() != string(userID) {
				continue
			}
			mem := ev.ContentString("membership")
			if mem != "" {
				if err := c.store.SetMembership(ctx, roomID, mem); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (c *Client) fillGap(ctx context.Context, roomID id.RoomID, since, prevBatch string, opts SyncOptions) error {
	if prevBatch == "" {
		return nil
	}
	maxPages := opts.MaxGapPages
	if maxPages <= 0 {
		maxPages = defaultGapPages
	}
	if since == "" {
		return c.fillGapBackward(ctx, roomID, prevBatch, maxPages)
	}
	return c.fillGapForward(ctx, roomID, since, prevBatch, maxPages)
}

func (c *Client) fillGapForward(ctx context.Context, roomID id.RoomID, from, to string, maxPages int) error {
	for page := 0; page < maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		resp, err := c.api.Messages(ctx, string(roomID), api.MessagesRequest{
			Dir:   "f",
			From:  from,
			To:    to,
			Limit: defaultGapLimit,
		})
		if err != nil {
			return err
		}
		chunk := withRoomID(roomID, resp.Chunk)
		if err := c.store.AppendTimeline(ctx, roomID, chunk); err != nil {
			return err
		}
		if err := c.upsertStateList(ctx, roomID, chunk); err != nil {
			return err
		}
		if err := c.applyRoomRedactions(ctx, roomID); err != nil {
			return err
		}
		if resp.End == "" || resp.End == to || len(resp.Chunk) == 0 {
			return nil
		}
		from = resp.End
	}
	return nil
}

func (c *Client) fillGapBackward(ctx context.Context, roomID id.RoomID, from string, maxPages int) error {
	for page := 0; page < maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		resp, err := c.api.Messages(ctx, string(roomID), api.MessagesRequest{
			Dir:   "b",
			From:  from,
			Limit: defaultGapLimit,
		})
		if err != nil {
			return err
		}
		chunk := withRoomID(roomID, resp.Chunk)
		reverseEvents(chunk)
		if err := c.store.PrependTimeline(ctx, roomID, chunk); err != nil {
			return err
		}
		if err := c.upsertStateList(ctx, roomID, chunk); err != nil {
			return err
		}
		if err := c.applyRoomRedactions(ctx, roomID); err != nil {
			return err
		}
		if resp.End == "" || len(resp.Chunk) == 0 {
			return nil
		}
		from = resp.End
	}
	return nil
}

// Messages fetches room history through /messages.
func (c *Client) Messages(ctx context.Context, roomID id.RoomID, req api.MessagesRequest) (*api.MessagesResponse, error) {
	return c.api.Messages(c.sessionCtx(ctx), string(roomID), req)
}

// RoomEvent fetches one event from a room.
func (c *Client) RoomEvent(ctx context.Context, roomID id.RoomID, eventID id.EventID) (*event.Event, error) {
	return c.api.RoomEvent(c.sessionCtx(ctx), string(roomID), string(eventID))
}

// CreateFilter uploads a filter for the current user.
func (c *Client) CreateFilter(ctx context.Context, filter Filter) (string, error) {
	user := c.Session().UserID
	if user == "" {
		return "", fmt.Errorf("matcha: not logged in")
	}
	return c.api.CreateFilter(c.sessionCtx(ctx), string(user), filter)
}

func withRoomID(roomID id.RoomID, events []event.Event) []event.Event {
	out := make([]event.Event, len(events))
	for i, ev := range events {
		out[i] = ev.WithRoomID(string(roomID))
	}
	return out
}

func reverseEvents(events []event.Event) {
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
}

func (c *Client) requireSession() error {
	if c.api.AccessToken() == "" || c.Session().UserID == "" {
		return fmt.Errorf("matcha: authenticated session required")
	}
	return nil
}

func (c *Client) syncContext(ctx context.Context) context.Context {
	if ctx == nil || ctx == context.Background() {
		return c.ctx
	}
	return ctx
}

func (c *Client) log() *slog.Logger {
	if c.opts.Logger != nil {
		return c.opts.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func isSyncStop(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if IsSoftLogout(err) {
		return true
	}
	if api.IsCode(err, api.CodeUnknownToken) || api.IsCode(err, api.CodeMissingToken) {
		return true
	}
	var ae *api.Error
	if api.AsError(err, &ae) {
		return true
	}
	return false
}
