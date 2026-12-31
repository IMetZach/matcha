package crypto

import (
	"context"
	"sync"

	"github.com/IMetZach/matcha/id"
)

// MemoryStore is a process-local Store.
type MemoryStore struct {
	mu       sync.RWMutex
	account  *Account
	devices  map[id.UserID]map[id.DeviceID]DeviceKeys
	outdated map[id.UserID]bool
	tracked  map[id.UserID]bool
	sessions map[string]map[string][]byte
	outbound map[id.RoomID][]byte
	inbound  map[id.RoomID]map[string][]byte
}

// NewMemoryStore constructs an empty in-memory crypto store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		devices:  map[id.UserID]map[id.DeviceID]DeviceKeys{},
		outdated: map[id.UserID]bool{},
		tracked:  map[id.UserID]bool{},
		sessions: map[string]map[string][]byte{},
		outbound: map[id.RoomID][]byte{},
		inbound:  map[id.RoomID]map[string][]byte{},
	}
}

func (m *MemoryStore) Account(ctx context.Context) (*Account, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.account, nil
}

func (m *MemoryStore) SaveAccount(ctx context.Context, account *Account) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.account = account
	return nil
}

func (m *MemoryStore) SaveDeviceKeys(ctx context.Context, userID id.UserID, devices map[id.DeviceID]DeviceKeys) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cp := make(map[id.DeviceID]DeviceKeys, len(devices))
	for k, v := range devices {
		cp[k] = v
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.devices[userID] = cp
	m.outdated[userID] = false
	m.tracked[userID] = true
	return nil
}

func (m *MemoryStore) DeviceKeys(ctx context.Context, userID id.UserID) (map[id.DeviceID]DeviceKeys, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	src := m.devices[userID]
	if src == nil {
		return nil, nil
	}
	cp := make(map[id.DeviceID]DeviceKeys, len(src))
	for k, v := range src {
		cp[k] = v
	}
	return cp, nil
}

func (m *MemoryStore) MarkDeviceListOutdated(ctx context.Context, userID id.UserID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tracked[userID] {
		m.outdated[userID] = true
	}
	return nil
}

func (m *MemoryStore) DeviceListOutdated(ctx context.Context, userID id.UserID) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.outdated[userID] || (m.tracked[userID] && m.devices[userID] == nil), nil
}

func (m *MemoryStore) TrackDeviceList(ctx context.Context, userID id.UserID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tracked[userID] = true
	if m.devices[userID] == nil {
		m.outdated[userID] = true
	}
	return nil
}

func (m *MemoryStore) UntrackDeviceList(ctx context.Context, userID id.UserID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.tracked, userID)
	delete(m.outdated, userID)
	delete(m.devices, userID)
	return nil
}

func (m *MemoryStore) SaveSession(ctx context.Context, senderKey, sessionID string, pickle []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cp := make([]byte, len(pickle))
	copy(cp, pickle)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions[senderKey] == nil {
		m.sessions[senderKey] = map[string][]byte{}
	}
	m.sessions[senderKey][sessionID] = cp
	return nil
}

func (m *MemoryStore) Sessions(ctx context.Context, senderKey string) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	src := m.sessions[senderKey]
	out := make([][]byte, 0, len(src))
	for _, p := range src {
		cp := make([]byte, len(p))
		copy(cp, p)
		out = append(out, cp)
	}
	return out, nil
}

func (m *MemoryStore) Clear(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.account = nil
	m.devices = map[id.UserID]map[id.DeviceID]DeviceKeys{}
	m.outdated = map[id.UserID]bool{}
	m.tracked = map[id.UserID]bool{}
	m.sessions = map[string]map[string][]byte{}
	m.outbound = map[id.RoomID][]byte{}
	m.inbound = map[id.RoomID]map[string][]byte{}
	return nil
}

func clonePickle(p []byte) []byte {
	if p == nil {
		return nil
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	return cp
}

func (m *MemoryStore) SaveOutboundGroupSession(ctx context.Context, roomID id.RoomID, pickle []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.outbound[roomID] = clonePickle(pickle)
	return nil
}

func (m *MemoryStore) OutboundGroupSession(ctx context.Context, roomID id.RoomID) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return clonePickle(m.outbound[roomID]), nil
}

func (m *MemoryStore) DeleteOutboundGroupSession(ctx context.Context, roomID id.RoomID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.outbound, roomID)
	return nil
}

func (m *MemoryStore) SaveInboundGroupSession(ctx context.Context, roomID id.RoomID, sessionID string, pickle []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inbound[roomID] == nil {
		m.inbound[roomID] = map[string][]byte{}
	}
	m.inbound[roomID][sessionID] = clonePickle(pickle)
	return nil
}

func (m *MemoryStore) InboundGroupSession(ctx context.Context, roomID id.RoomID, sessionID string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.inbound[roomID] == nil {
		return nil, nil
	}
	return clonePickle(m.inbound[roomID][sessionID]), nil
}

func (m *MemoryStore) InboundGroupSessions(ctx context.Context, roomID id.RoomID) (map[string][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	src := m.inbound[roomID]
	out := make(map[string][]byte, len(src))
	for k, v := range src {
		out[k] = clonePickle(v)
	}
	return out, nil
}
