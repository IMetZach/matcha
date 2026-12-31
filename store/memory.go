package store

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

// Memory is a process-local EventStore. It is safe for concurrent readers
// after a sync apply.
type Memory struct {
	mu sync.RWMutex

	token string
	rooms map[id.RoomID]*roomData
	data  map[string]json.RawMessage
}

type roomData struct {
	state      map[string]map[string]event.Event // type -> state_key -> event
	timeline   []event.Event
	seen       map[string]struct{}
	account    map[string]json.RawMessage
	invite     []event.StrippedState
	membership string
}

// NewMemory constructs an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		rooms: map[id.RoomID]*roomData{},
		data:  map[string]json.RawMessage{},
	}
}

func (m *Memory) roomLocked(id id.RoomID, create bool) *roomData {
	r, ok := m.rooms[id]
	if !ok && create {
		r = &roomData{
			state:   map[string]map[string]event.Event{},
			seen:    map[string]struct{}{},
			account: map[string]json.RawMessage{},
		}
		m.rooms[id] = r
	}
	return r
}

// SyncToken implements EventStore.
func (m *Memory) SyncToken(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.token, nil
}

// SetSyncToken implements EventStore.
func (m *Memory) SetSyncToken(ctx context.Context, token string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.token = token
	return nil
}

// UpsertState implements EventStore.
func (m *Memory) UpsertState(ctx context.Context, roomID id.RoomID, ev event.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ev.IsState() {
		ev.StateKey = event.StateKeyPtr("")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.roomLocked(roomID, true)
	byKey := r.state[ev.Type]
	if byKey == nil {
		byKey = map[string]event.Event{}
		r.state[ev.Type] = byKey
	}
	byKey[ev.StateKeyValue()] = ev.Clone()
	if ev.EventID != "" {
		r.seen[ev.EventID] = struct{}{}
	}
	return nil
}

// RoomState implements EventStore.
func (m *Memory) RoomState(ctx context.Context, roomID id.RoomID) ([]event.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.rooms[roomID]
	if r == nil {
		return nil, nil
	}
	var out []event.Event
	for _, byKey := range r.state {
		for _, ev := range byKey {
			out = append(out, ev.Clone())
		}
	}
	return out, nil
}

// StateEvent implements EventStore.
func (m *Memory) StateEvent(ctx context.Context, roomID id.RoomID, eventType, stateKey string) (*event.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.rooms[roomID]
	if r == nil {
		return nil, nil
	}
	byKey := r.state[eventType]
	if byKey == nil {
		return nil, nil
	}
	ev, ok := byKey[stateKey]
	if !ok {
		return nil, nil
	}
	cl := ev.Clone()
	return &cl, nil
}

func (r *roomData) appendUnique(events []event.Event, prepend bool) {
	var incoming []event.Event
	for _, ev := range events {
		if ev.EventID != "" {
			if _, ok := r.seen[ev.EventID]; ok {
				continue
			}
			r.seen[ev.EventID] = struct{}{}
		}
		incoming = append(incoming, ev.Clone())
	}
	if len(incoming) == 0 {
		return
	}
	if prepend {
		r.timeline = append(incoming, r.timeline...)
		return
	}
	r.timeline = append(r.timeline, incoming...)
}

// AppendTimeline implements EventStore.
func (m *Memory) AppendTimeline(ctx context.Context, roomID id.RoomID, events []event.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.roomLocked(roomID, true)
	r.appendUnique(events, false)
	return nil
}

// PrependTimeline implements EventStore.
func (m *Memory) PrependTimeline(ctx context.Context, roomID id.RoomID, events []event.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.roomLocked(roomID, true)
	r.appendUnique(events, true)
	return nil
}

// RecentEvents implements EventStore.
func (m *Memory) RecentEvents(ctx context.Context, roomID id.RoomID, limit int) ([]event.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.rooms[roomID]
	if r == nil {
		return nil, nil
	}
	src := r.timeline
	if limit > 0 && len(src) > limit {
		src = src[len(src)-limit:]
	}
	out := make([]event.Event, len(src))
	for i, ev := range src {
		out[i] = ev.Clone()
	}
	return out, nil
}

// Event implements EventStore.
func (m *Memory) Event(ctx context.Context, roomID id.RoomID, eventID id.EventID) (*event.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.rooms[roomID]
	if r == nil {
		return nil, nil
	}
	for i := range r.timeline {
		if r.timeline[i].EventID == string(eventID) {
			cl := r.timeline[i].Clone()
			return &cl, nil
		}
	}
	for _, byKey := range r.state {
		for _, ev := range byKey {
			if ev.EventID == string(eventID) {
				cl := ev.Clone()
				return &cl, nil
			}
		}
	}
	return nil, nil
}

// ReplaceEvent implements EventStore.
func (m *Memory) ReplaceEvent(ctx context.Context, roomID id.RoomID, ev event.Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ev.EventID == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.rooms[roomID]
	if r == nil {
		return nil
	}
	for i := range r.timeline {
		if r.timeline[i].EventID == ev.EventID {
			r.timeline[i] = ev.Clone()
		}
	}
	for typ, byKey := range r.state {
		for key, stored := range byKey {
			if stored.EventID == ev.EventID {
				r.state[typ][key] = ev.Clone()
			}
		}
	}
	return nil
}

func cloneRaw(b json.RawMessage) json.RawMessage {
	if b == nil {
		return nil
	}
	return append(json.RawMessage(nil), b...)
}

// SetAccountData implements EventStore.
func (m *Memory) SetAccountData(ctx context.Context, eventType string, content json.RawMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[eventType] = cloneRaw(content)
	return nil
}

// AccountData implements EventStore.
func (m *Memory) AccountData(ctx context.Context, eventType string) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneRaw(m.data[eventType]), nil
}

// SetRoomAccountData implements EventStore.
func (m *Memory) SetRoomAccountData(ctx context.Context, roomID id.RoomID, eventType string, content json.RawMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.roomLocked(roomID, true)
	r.account[eventType] = cloneRaw(content)
	return nil
}

// RoomAccountData implements EventStore.
func (m *Memory) RoomAccountData(ctx context.Context, roomID id.RoomID, eventType string) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.rooms[roomID]
	if r == nil {
		return nil, nil
	}
	return cloneRaw(r.account[eventType]), nil
}

// SetInviteState implements EventStore.
func (m *Memory) SetInviteState(ctx context.Context, roomID id.RoomID, state []event.StrippedState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.roomLocked(roomID, true)
	out := make([]event.StrippedState, len(state))
	for i, s := range state {
		out[i] = s.Clone()
	}
	r.invite = out
	return nil
}

// InviteState implements EventStore.
func (m *Memory) InviteState(ctx context.Context, roomID id.RoomID) ([]event.StrippedState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.rooms[roomID]
	if r == nil {
		return nil, nil
	}
	out := make([]event.StrippedState, len(r.invite))
	for i, s := range r.invite {
		out[i] = s.Clone()
	}
	return out, nil
}

// SetMembership implements EventStore.
func (m *Memory) SetMembership(ctx context.Context, roomID id.RoomID, membership string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.roomLocked(roomID, true)
	r.membership = membership
	return nil
}

// RoomMembership implements EventStore.
func (m *Memory) RoomMembership(ctx context.Context, roomID id.RoomID) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.rooms[roomID]
	if r == nil {
		return "", nil
	}
	return r.membership, nil
}

// Rooms implements EventStore.
func (m *Memory) Rooms(ctx context.Context) ([]id.RoomID, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]id.RoomID, 0, len(m.rooms))
	for id := range m.rooms {
		out = append(out, id)
	}
	return out, nil
}

var _ EventStore = (*Memory)(nil)
