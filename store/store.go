package store

import (
	"context"
	"encoding/json"

	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

// EventStore is the storage-agnostic contract for sync results. Phase 02
// ships Memory. A later persistent backend must satisfy this interface.
type EventStore interface {
	// SyncToken returns the last stored next_batch, or empty if none.
	SyncToken(ctx context.Context) (string, error)
	// SetSyncToken records the next_batch token after a successful apply.
	SetSyncToken(ctx context.Context, token string) error

	// UpsertState writes one room state event, keyed by type and state_key.
	UpsertState(ctx context.Context, roomID id.RoomID, ev event.Event) error
	// RoomState returns a snapshot of current state for roomID.
	RoomState(ctx context.Context, roomID id.RoomID) ([]event.Event, error)
	// StateEvent returns one state event, or nil if missing.
	StateEvent(ctx context.Context, roomID id.RoomID, eventType, stateKey string) (*event.Event, error)

	// AppendTimeline appends events in the given order, skipping event IDs
	// already stored for the room.
	AppendTimeline(ctx context.Context, roomID id.RoomID, events []event.Event) error
	// PrependTimeline inserts events at the front of the timeline, skipping
	// duplicates. Used when filling a limited-sync gap backwards.
	PrependTimeline(ctx context.Context, roomID id.RoomID, events []event.Event) error
	// RecentEvents returns up to limit of the newest timeline events.
	// A non-positive limit returns the whole timeline.
	RecentEvents(ctx context.Context, roomID id.RoomID, limit int) ([]event.Event, error)
	// Event looks up a stored timeline or state event by ID.
	Event(ctx context.Context, roomID id.RoomID, eventID id.EventID) (*event.Event, error)
	// ReplaceEvent overwrites a stored timeline or state event with the
	// same event ID. Missing events are ignored.
	ReplaceEvent(ctx context.Context, roomID id.RoomID, ev event.Event) error

	// SetAccountData stores global account data for eventType.
	SetAccountData(ctx context.Context, eventType string, content json.RawMessage) error
	// AccountData returns global account data, or nil if unset.
	AccountData(ctx context.Context, eventType string) (json.RawMessage, error)
	// SetRoomAccountData stores per-room account data.
	SetRoomAccountData(ctx context.Context, roomID id.RoomID, eventType string, content json.RawMessage) error
	// RoomAccountData returns per-room account data, or nil if unset.
	RoomAccountData(ctx context.Context, roomID id.RoomID, eventType string) (json.RawMessage, error)

	// SetInviteState replaces stripped invite or knock state for a room.
	SetInviteState(ctx context.Context, roomID id.RoomID, state []event.StrippedState) error
	// InviteState returns stripped invite state, or nil if none.
	InviteState(ctx context.Context, roomID id.RoomID) ([]event.StrippedState, error)

	// SetMembership records the local user's membership in the room.
	SetMembership(ctx context.Context, roomID id.RoomID, membership string) error
	// RoomMembership returns the local membership, or empty if unknown.
	RoomMembership(ctx context.Context, roomID id.RoomID) (string, error)

	// Rooms lists rooms the store currently knows.
	Rooms(ctx context.Context) ([]id.RoomID, error)
}
