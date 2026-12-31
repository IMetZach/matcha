package crypto

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/IMetZach/matcha/id"
)

// FileStore pickles the Olm account and sessions under dir. The pickle
// key must be non-empty. Device-key caches are stored as JSON.
type FileStore struct {
	mu  sync.Mutex
	dir string
	key []byte

	account  *Account
	devices  map[id.UserID]map[id.DeviceID]DeviceKeys
	outdated map[id.UserID]bool
	tracked  map[id.UserID]bool
	sessions map[string]map[string][]byte
	outbound map[id.RoomID][]byte
	inbound  map[id.RoomID]map[string][]byte
	loaded   bool
}

// NewFileStore opens or creates a crypto store in dir.
func NewFileStore(dir string, key []byte) (*FileStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("crypto: file store dir required")
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("crypto: file store pickle key required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	return &FileStore{
		dir:      dir,
		key:      cp,
		devices:  map[id.UserID]map[id.DeviceID]DeviceKeys{},
		outdated: map[id.UserID]bool{},
		tracked:  map[id.UserID]bool{},
		sessions: map[string]map[string][]byte{},
		outbound: map[id.RoomID][]byte{},
		inbound:  map[id.RoomID]map[string][]byte{},
	}, nil
}

// PickleKey returns a copy of the key used to pickle this store.
func (f *FileStore) PickleKey() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]byte, len(f.key))
	copy(out, f.key)
	return out
}

func (f *FileStore) loadLocked() error {
	if f.loaded {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(f.dir, "account.pickle"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		acct, err := UnpickleAccount(f.key, raw)
		if err != nil {
			return err
		}
		f.account = acct
	}
	devRaw, err := os.ReadFile(filepath.Join(f.dir, "devices.json"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		var snap fileDevices
		if err := json.Unmarshal(devRaw, &snap); err != nil {
			return err
		}
		f.devices = snap.Devices
		f.outdated = snap.Outdated
		f.tracked = snap.Tracked
		if f.devices == nil {
			f.devices = map[id.UserID]map[id.DeviceID]DeviceKeys{}
		}
		if f.outdated == nil {
			f.outdated = map[id.UserID]bool{}
		}
		if f.tracked == nil {
			f.tracked = map[id.UserID]bool{}
		}
	}
	entries, err := os.ReadDir(filepath.Join(f.dir, "sessions"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".pickle" {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(f.dir, "sessions", e.Name()))
		if err != nil {
			return err
		}
		pt, err := OpenPickle(f.key, blob)
		if err != nil {
			return err
		}
		var meta sessionMeta
		if err := json.Unmarshal(pt, &meta); err != nil {
			return err
		}
		if f.sessions[meta.SenderKey] == nil {
			f.sessions[meta.SenderKey] = map[string][]byte{}
		}
		inner, err := id.DecodeUnpadded(meta.Pickle)
		if err != nil {
			return err
		}
		f.sessions[meta.SenderKey][meta.SessionID] = inner
	}
	if err := f.loadMegolmLocked(); err != nil {
		return err
	}
	f.loaded = true
	return nil
}

func megolmOutboundName(roomID id.RoomID) string {
	return id.EncodeUnpadded([]byte(roomID)) + ".pickle"
}

func megolmInboundName(roomID id.RoomID, sessionID string) string {
	return id.EncodeUnpadded([]byte(string(roomID)+"\x00"+sessionID)) + ".pickle"
}

func (f *FileStore) loadMegolmLocked() error {
	outDir := filepath.Join(f.dir, "megolm-outbound")
	entries, err := os.ReadDir(outDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".pickle" {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(outDir, e.Name()))
		if err != nil {
			return err
		}
		pt, err := OpenPickle(f.key, blob)
		if err != nil {
			return err
		}
		var meta megolmOutMeta
		if err := json.Unmarshal(pt, &meta); err != nil {
			return err
		}
		inner, err := id.DecodeUnpadded(meta.Pickle)
		if err != nil {
			return err
		}
		f.outbound[id.RoomID(meta.RoomID)] = inner
	}
	inDir := filepath.Join(f.dir, "megolm-inbound")
	entries, err = os.ReadDir(inDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".pickle" {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(inDir, e.Name()))
		if err != nil {
			return err
		}
		pt, err := OpenPickle(f.key, blob)
		if err != nil {
			return err
		}
		var meta megolmInMeta
		if err := json.Unmarshal(pt, &meta); err != nil {
			return err
		}
		inner, err := id.DecodeUnpadded(meta.Pickle)
		if err != nil {
			return err
		}
		rid := id.RoomID(meta.RoomID)
		if f.inbound[rid] == nil {
			f.inbound[rid] = map[string][]byte{}
		}
		f.inbound[rid][meta.SessionID] = inner
	}
	return nil
}

type megolmOutMeta struct {
	RoomID string `json:"room_id"`
	Pickle string `json:"pickle"`
}

type megolmInMeta struct {
	RoomID    string `json:"room_id"`
	SessionID string `json:"session_id"`
	Pickle    string `json:"pickle"`
}

type fileDevices struct {
	Devices  map[id.UserID]map[id.DeviceID]DeviceKeys `json:"devices"`
	Outdated map[id.UserID]bool                       `json:"outdated"`
	Tracked  map[id.UserID]bool                       `json:"tracked"`
}

type sessionMeta struct {
	SenderKey string `json:"sender_key"`
	SessionID string `json:"session_id"`
	Pickle    string `json:"pickle"`
}

func (f *FileStore) writeFile(name string, data []byte) error {
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

func (f *FileStore) persistDevicesLocked() error {
	raw, err := json.Marshal(fileDevices{Devices: f.devices, Outdated: f.outdated, Tracked: f.tracked})
	if err != nil {
		return err
	}
	return f.writeFile(filepath.Join(f.dir, "devices.json"), raw)
}

func (f *FileStore) Account(ctx context.Context) (*Account, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return nil, err
	}
	return f.account, nil
}

func (f *FileStore) SaveAccount(ctx context.Context, account *Account) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return err
	}
	f.account = account
	if account == nil {
		_ = os.Remove(filepath.Join(f.dir, "account.pickle"))
		return nil
	}
	blob, err := account.Pickle(f.key)
	if err != nil {
		return err
	}
	return f.writeFile(filepath.Join(f.dir, "account.pickle"), blob)
}

func (f *FileStore) SaveDeviceKeys(ctx context.Context, userID id.UserID, devices map[id.DeviceID]DeviceKeys) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cp := make(map[id.DeviceID]DeviceKeys, len(devices))
	for k, v := range devices {
		cp[k] = v
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return err
	}
	f.devices[userID] = cp
	f.outdated[userID] = false
	f.tracked[userID] = true
	return f.persistDevicesLocked()
}

func (f *FileStore) DeviceKeys(ctx context.Context, userID id.UserID) (map[id.DeviceID]DeviceKeys, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return nil, err
	}
	src := f.devices[userID]
	if src == nil {
		return nil, nil
	}
	cp := make(map[id.DeviceID]DeviceKeys, len(src))
	for k, v := range src {
		cp[k] = v
	}
	return cp, nil
}

func (f *FileStore) MarkDeviceListOutdated(ctx context.Context, userID id.UserID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return err
	}
	if f.tracked[userID] {
		f.outdated[userID] = true
		return f.persistDevicesLocked()
	}
	return nil
}

func (f *FileStore) DeviceListOutdated(ctx context.Context, userID id.UserID) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return false, err
	}
	return f.outdated[userID] || (f.tracked[userID] && f.devices[userID] == nil), nil
}

func (f *FileStore) TrackDeviceList(ctx context.Context, userID id.UserID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return err
	}
	f.tracked[userID] = true
	if f.devices[userID] == nil {
		f.outdated[userID] = true
	}
	return f.persistDevicesLocked()
}

func (f *FileStore) UntrackDeviceList(ctx context.Context, userID id.UserID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return err
	}
	delete(f.tracked, userID)
	delete(f.outdated, userID)
	delete(f.devices, userID)
	return f.persistDevicesLocked()
}

func sessionFileName(senderKey, sessionID string) string {
	return id.EncodeUnpadded([]byte(senderKey+"\x00"+sessionID)) + ".pickle"
}

func (f *FileStore) SaveSession(ctx context.Context, senderKey, sessionID string, pickle []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cp := make([]byte, len(pickle))
	copy(cp, pickle)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return err
	}
	if f.sessions[senderKey] == nil {
		f.sessions[senderKey] = map[string][]byte{}
	}
	f.sessions[senderKey][sessionID] = cp
	if err := os.MkdirAll(filepath.Join(f.dir, "sessions"), 0o700); err != nil {
		return err
	}
	meta, err := json.Marshal(sessionMeta{
		SenderKey: senderKey,
		SessionID: sessionID,
		Pickle:    id.EncodeUnpadded(cp),
	})
	if err != nil {
		return err
	}
	sealed, err := SealPickle(f.key, meta)
	if err != nil {
		return err
	}
	return f.writeFile(filepath.Join(f.dir, "sessions", sessionFileName(senderKey, sessionID)), sealed)
}

func (f *FileStore) Sessions(ctx context.Context, senderKey string) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return nil, err
	}
	src := f.sessions[senderKey]
	out := make([][]byte, 0, len(src))
	for _, p := range src {
		cp := make([]byte, len(p))
		copy(cp, p)
		out = append(out, cp)
	}
	return out, nil
}

func (f *FileStore) Clear(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.account = nil
	f.devices = map[id.UserID]map[id.DeviceID]DeviceKeys{}
	f.outdated = map[id.UserID]bool{}
	f.tracked = map[id.UserID]bool{}
	f.sessions = map[string]map[string][]byte{}
	f.outbound = map[id.RoomID][]byte{}
	f.inbound = map[id.RoomID]map[string][]byte{}
	f.loaded = true
	_ = os.Remove(filepath.Join(f.dir, "account.pickle"))
	_ = os.Remove(filepath.Join(f.dir, "devices.json"))
	_ = os.RemoveAll(filepath.Join(f.dir, "sessions"))
	_ = os.RemoveAll(filepath.Join(f.dir, "megolm-outbound"))
	_ = os.RemoveAll(filepath.Join(f.dir, "megolm-inbound"))
	return nil
}

func cloneBytes(p []byte) []byte {
	if p == nil {
		return nil
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	return cp
}

func (f *FileStore) SaveOutboundGroupSession(ctx context.Context, roomID id.RoomID, pickle []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return err
	}
	f.outbound[roomID] = cloneBytes(pickle)
	if err := os.MkdirAll(filepath.Join(f.dir, "megolm-outbound"), 0o700); err != nil {
		return err
	}
	meta, err := json.Marshal(megolmOutMeta{RoomID: string(roomID), Pickle: id.EncodeUnpadded(pickle)})
	if err != nil {
		return err
	}
	sealed, err := SealPickle(f.key, meta)
	if err != nil {
		return err
	}
	return f.writeFile(filepath.Join(f.dir, "megolm-outbound", megolmOutboundName(roomID)), sealed)
}

func (f *FileStore) OutboundGroupSession(ctx context.Context, roomID id.RoomID) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return nil, err
	}
	return cloneBytes(f.outbound[roomID]), nil
}

func (f *FileStore) DeleteOutboundGroupSession(ctx context.Context, roomID id.RoomID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return err
	}
	delete(f.outbound, roomID)
	_ = os.Remove(filepath.Join(f.dir, "megolm-outbound", megolmOutboundName(roomID)))
	return nil
}

func (f *FileStore) SaveInboundGroupSession(ctx context.Context, roomID id.RoomID, sessionID string, pickle []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return err
	}
	if f.inbound[roomID] == nil {
		f.inbound[roomID] = map[string][]byte{}
	}
	f.inbound[roomID][sessionID] = cloneBytes(pickle)
	if err := os.MkdirAll(filepath.Join(f.dir, "megolm-inbound"), 0o700); err != nil {
		return err
	}
	meta, err := json.Marshal(megolmInMeta{
		RoomID:    string(roomID),
		SessionID: sessionID,
		Pickle:    id.EncodeUnpadded(pickle),
	})
	if err != nil {
		return err
	}
	sealed, err := SealPickle(f.key, meta)
	if err != nil {
		return err
	}
	return f.writeFile(filepath.Join(f.dir, "megolm-inbound", megolmInboundName(roomID, sessionID)), sealed)
}

func (f *FileStore) InboundGroupSession(ctx context.Context, roomID id.RoomID, sessionID string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return nil, err
	}
	if f.inbound[roomID] == nil {
		return nil, nil
	}
	return cloneBytes(f.inbound[roomID][sessionID]), nil
}

func (f *FileStore) InboundGroupSessions(ctx context.Context, roomID id.RoomID) (map[string][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.loadLocked(); err != nil {
		return nil, err
	}
	src := f.inbound[roomID]
	out := make(map[string][]byte, len(src))
	for k, v := range src {
		out[k] = cloneBytes(v)
	}
	return out, nil
}
