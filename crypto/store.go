package crypto

import (
	"context"

	"github.com/IMetZach/matcha/id"
)

// Store holds the local Olm account, Olm and Megolm session pickles, and
// cached device keys. MemoryStore is process-local. FileStore persists pickles.
type Store interface {
	// Account returns the local Olm account, or nil if none is stored.
	Account(ctx context.Context) (*Account, error)
	// SaveAccount records the local Olm account.
	SaveAccount(ctx context.Context, account *Account) error

	// SaveDeviceKeys caches a /keys/query result for userID.
	SaveDeviceKeys(ctx context.Context, userID id.UserID, devices map[id.DeviceID]DeviceKeys) error
	// DeviceKeys returns cached device keys for userID, or nil if unknown.
	DeviceKeys(ctx context.Context, userID id.UserID) (map[id.DeviceID]DeviceKeys, error)
	// MarkDeviceListOutdated records that userID's device list needs a query.
	MarkDeviceListOutdated(ctx context.Context, userID id.UserID) error
	// DeviceListOutdated reports whether userID needs a /keys/query.
	DeviceListOutdated(ctx context.Context, userID id.UserID) (bool, error)
	// TrackDeviceList starts tracking userID.
	TrackDeviceList(ctx context.Context, userID id.UserID) error
	// UntrackDeviceList stops tracking userID and drops cached keys.
	UntrackDeviceList(ctx context.Context, userID id.UserID) error

	// SaveSession stores a pickled Olm session keyed by the remote
	// Curve25519 identity and the session ID.
	SaveSession(ctx context.Context, senderKey, sessionID string, pickle []byte) error
	// Sessions returns pickled sessions for senderKey.
	Sessions(ctx context.Context, senderKey string) ([][]byte, error)

	// SaveOutboundGroupSession stores the pickled outbound Megolm session for roomID.
	SaveOutboundGroupSession(ctx context.Context, roomID id.RoomID, pickle []byte) error
	// OutboundGroupSession returns the pickled outbound Megolm session for roomID.
	OutboundGroupSession(ctx context.Context, roomID id.RoomID) ([]byte, error)
	// DeleteOutboundGroupSession drops the outbound Megolm session for roomID.
	DeleteOutboundGroupSession(ctx context.Context, roomID id.RoomID) error

	// SaveInboundGroupSession stores a pickled inbound Megolm session.
	SaveInboundGroupSession(ctx context.Context, roomID id.RoomID, sessionID string, pickle []byte) error
	// InboundGroupSession returns a pickled inbound Megolm session.
	InboundGroupSession(ctx context.Context, roomID id.RoomID, sessionID string) ([]byte, error)
	// InboundGroupSessions returns every pickled inbound session for roomID.
	InboundGroupSessions(ctx context.Context, roomID id.RoomID) (map[string][]byte, error)

	// SaveCrossSigningPrivate stores the local cross-signing private seeds.
	SaveCrossSigningPrivate(ctx context.Context, keys CrossSigningPrivate) error
	// CrossSigningPrivate returns the local cross-signing seeds, or a zero value.
	CrossSigningPrivate(ctx context.Context) (CrossSigningPrivate, error)
	// SaveCrossSigningPublic caches queried cross-signing public keys for userID.
	SaveCrossSigningPublic(ctx context.Context, userID id.UserID, keys CrossSigningSet) error
	// CrossSigningPublic returns cached cross-signing public keys for userID.
	CrossSigningPublic(ctx context.Context, userID id.UserID) (CrossSigningSet, error)
	// MarkVerified records a locally verified device ID or master public key.
	MarkVerified(ctx context.Context, userID id.UserID, keyID string) error
	// Verified reports whether keyID was locally verified for userID.
	Verified(ctx context.Context, userID id.UserID, keyID string) (bool, error)

	// Clear discards all crypto state. Hard logout uses this. Soft logout
	// must not call Clear.
	Clear(ctx context.Context) error
}

// DeviceKeys is a verified device_keys object from /keys/query or /keys/upload.
type DeviceKeys struct {
	UserID     id.UserID
	DeviceID   id.DeviceID
	Algorithms []string
	Curve25519 string
	Ed25519    string
	Signatures map[string]map[string]string
	Raw        map[string]any
}
