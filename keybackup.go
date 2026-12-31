package matcha

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/crypto/megolm"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

// KeyBackupInfo is one server-side key backup version.
type KeyBackupInfo struct {
	Algorithm string
	AuthData  crypto.KeyBackupAuthData
	Count     int
	ETag      string
	Version   string
	Trusted   bool
}

// CreateKeyBackup creates a new backup version and signs auth_data with this
// device and, when available, the cross-signing master key. The backup
// decryption key is stored in secret storage when that store is unlocked.
// The returned string is the backup key in the recovery-key encoding.
func (c *Client) CreateKeyBackup(ctx context.Context) (string, *KeyBackupInfo, error) {
	if err := c.requireSession(); err != nil {
		return "", nil, err
	}
	ctx = c.sessionCtx(ctx)
	key, err := crypto.GenerateKeyBackupKey()
	if err != nil {
		return "", nil, err
	}
	auth, err := c.signBackupAuth(ctx, crypto.KeyBackupAuthData{PublicKey: key.PublicBase64()})
	if err != nil {
		return "", nil, err
	}
	created, err := c.api.CreateKeyBackupVersion(ctx, api.KeyBackupVersionCreate{
		Algorithm: crypto.KeyBackupAlgorithm,
		AuthData:  auth,
	})
	if err != nil {
		return "", nil, err
	}
	c.setBackupKey(key.PrivateBytes(), created.Version, key.PublicBase64())
	if _, _, err := c.unlockedSecretKey(); err == nil {
		if err := c.StoreSecret(ctx, crypto.SecretMegolmBackup, encodeSecretSeed(key.PrivateBytes())); err != nil {
			return "", nil, err
		}
	}
	return crypto.EncodeRecoveryKey(key.PrivateBytes()), &KeyBackupInfo{
		Algorithm: crypto.KeyBackupAlgorithm,
		AuthData:  auth,
		Version:   created.Version,
		Trusted:   true,
	}, nil
}

// KeyBackup returns the latest backup and whether this client trusts it.
func (c *Client) KeyBackup(ctx context.Context) (*KeyBackupInfo, error) {
	if err := c.requireSession(); err != nil {
		return nil, err
	}
	ctx = c.sessionCtx(ctx)
	raw, err := c.api.GetKeyBackupVersion(ctx)
	if err != nil {
		return nil, err
	}
	return c.backupInfo(ctx, raw)
}

// UpdateKeyBackup re-signs auth_data for the current backup version.
func (c *Client) UpdateKeyBackup(ctx context.Context) error {
	info, err := c.KeyBackup(ctx)
	if err != nil {
		return err
	}
	auth, err := c.signBackupAuth(ctx, crypto.KeyBackupAuthData{PublicKey: info.AuthData.PublicKey})
	if err != nil {
		return err
	}
	return c.api.UpdateKeyBackupVersion(c.sessionCtx(ctx), info.Version, api.KeyBackupVersionCreate{
		Algorithm: info.Algorithm,
		AuthData:  auth,
	})
}

// DeleteKeyBackup deletes a backup version and its keys.
func (c *Client) DeleteKeyBackup(ctx context.Context, version string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	return c.api.DeleteKeyBackupVersion(c.sessionCtx(ctx), version)
}

// StoreKeyBackupSecret writes the current backup key to unlocked secret storage.
func (c *Client) StoreKeyBackupSecret(ctx context.Context) error {
	key := c.currentBackupKey()
	if len(key) != 32 {
		return fmt.Errorf("matcha: backup key is not available")
	}
	return c.StoreSecret(ctx, crypto.SecretMegolmBackup, encodeSecretSeed(key))
}

// UploadRoomKeys encrypts local inbound Megolm sessions into the current backup.
// Keys are uploaded only when the backup auth_data is trusted.
func (c *Client) UploadRoomKeys(ctx context.Context) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	info, err := c.KeyBackup(ctx)
	if err != nil {
		return err
	}
	if info.Algorithm != crypto.KeyBackupAlgorithm {
		return fmt.Errorf("matcha: unsupported key backup algorithm %s", info.Algorithm)
	}
	if !info.Trusted {
		return fmt.Errorf("matcha: key backup is not trusted")
	}
	pub, err := idDecode(info.AuthData.PublicKey)
	if err != nil {
		return err
	}
	rooms, err := c.store.Rooms(ctx)
	if err != nil {
		return err
	}
	payload := api.KeyBackupKeys{Rooms: map[string]api.RoomKeyBackup{}}
	for _, roomID := range rooms {
		if err := c.loadRoomMegolm(ctx, roomID); err != nil {
			return err
		}
		c.megolm.mu.Lock()
		sessions := c.megolm.inbound[roomID]
		copied := make(map[string]*inboundRoom, len(sessions))
		for sid, rec := range sessions {
			copied[sid] = rec
		}
		c.megolm.mu.Unlock()
		if len(copied) == 0 {
			continue
		}
		room := api.RoomKeyBackup{Sessions: map[string]api.KeyBackupData{}}
		for sid, rec := range copied {
			if rec == nil || rec.sess == nil {
				continue
			}
			exported, err := rec.sess.Export()
			if err != nil {
				return err
			}
			chain := rec.forwardingChain
			if chain == nil {
				chain = []string{}
			}
			claimed := map[string]string{}
			if rec.claimedEd25519 != "" {
				claimed["ed25519"] = rec.claimedEd25519
			}
			enc, err := crypto.EncryptKeyBackup(pub, crypto.BackedUpSessionData{
				Algorithm:                    crypto.AlgorithmMegolm,
				ForwardingCurve25519KeyChain: chain,
				SenderClaimedKeys:            claimed,
				SenderKey:                    rec.senderKey,
				SessionKey:                   exported,
			})
			if err != nil {
				return err
			}
			raw, err := json.Marshal(enc)
			if err != nil {
				return err
			}
			forwarded := 0
			if rec.forwarded {
				forwarded = 1
			}
			room.Sessions[sid] = api.KeyBackupData{
				FirstMessageIndex: int(rec.sess.FirstKnownIndex()),
				ForwardedCount:    forwarded,
				IsVerified:        c.senderVerified(ctx, rec.senderKey),
				SessionData:       raw,
			}
		}
		if len(room.Sessions) > 0 {
			payload.Rooms[string(roomID)] = room
		}
	}
	_, err = c.api.PutKeyBackupKeys(ctx, info.Version, payload)
	return err
}

// RestoreKeyBackup decrypts the current backup into the inbound Megolm store.
// backupKey may be a recovery-key encoding, unpadded base64, or empty to use
// the in-memory key or m.megolm_backup.v1 from secret storage.
func (c *Client) RestoreKeyBackup(ctx context.Context, backupKey string) (int, error) {
	if err := c.requireSession(); err != nil {
		return 0, err
	}
	ctx = c.sessionCtx(ctx)
	info, err := c.KeyBackup(ctx)
	if err != nil {
		return 0, err
	}
	if info.Algorithm != crypto.KeyBackupAlgorithm {
		return 0, fmt.Errorf("matcha: unsupported key backup algorithm %s", info.Algorithm)
	}
	priv, err := c.backupPrivateKey(ctx, backupKey)
	if err != nil {
		return 0, err
	}
	pub, err := crypto.KeyBackupPublicFromPrivate(priv)
	if err != nil {
		return 0, err
	}
	if pub != info.AuthData.PublicKey {
		return 0, fmt.Errorf("matcha: backup key does not match auth_data")
	}
	if !info.Trusted {
		// A private key from the user, secret storage, or a verified device
		// is a trusted source when it matches the published public key.
		info.Trusted = true
	}
	keys, err := c.api.GetKeyBackupKeys(ctx, info.Version)
	if err != nil {
		return 0, err
	}
	n := 0
	for roomID, room := range keys.Rooms {
		for sessionID, data := range room.Sessions {
			var sessionData crypto.KeyBackupSessionData
			if err := json.Unmarshal(data.SessionData, &sessionData); err != nil {
				return n, err
			}
			plain, err := crypto.DecryptKeyBackup(priv, sessionData)
			if err != nil {
				return n, err
			}
			in, err := megolm.ImportInboundSession(plain.SessionKey)
			if err != nil {
				return n, err
			}
			if in.ID() != sessionID {
				return n, fmt.Errorf("matcha: backup session_id mismatch")
			}
			rec := &inboundRoom{
				sess:            in,
				senderKey:       plain.SenderKey,
				forwardingChain: plain.ForwardingCurve25519KeyChain,
				forwarded:       data.ForwardedCount > 0,
			}
			if ed := plain.SenderClaimedKeys["ed25519"]; ed != "" {
				rec.claimedEd25519 = ed
			}
			if err := c.installInbound(ctx, id.RoomID(roomID), rec); err != nil {
				return n, err
			}
			n++
		}
	}
	c.setBackupKey(priv, info.Version, pub)
	return n, nil
}

func (c *Client) backupInfo(ctx context.Context, raw *api.KeyBackupVersion) (*KeyBackupInfo, error) {
	var auth crypto.KeyBackupAuthData
	if err := json.Unmarshal(raw.AuthData, &auth); err != nil {
		return nil, err
	}
	return &KeyBackupInfo{
		Algorithm: raw.Algorithm,
		AuthData:  auth,
		Count:     raw.Count,
		ETag:      raw.ETag,
		Version:   raw.Version,
		Trusted:   c.backupTrusted(ctx, auth),
	}, nil
}

func (c *Client) backupTrusted(ctx context.Context, auth crypto.KeyBackupAuthData) bool {
	if priv := c.currentBackupKey(); len(priv) == 32 {
		if pub, err := crypto.KeyBackupPublicFromPrivate(priv); err == nil && pub == auth.PublicKey {
			return true
		}
	}
	sess := c.Session()
	_ = c.ensureDeviceKeys(ctx, sess.UserID)
	_, _ = c.QueryKeys(ctx, map[id.UserID][]id.DeviceID{sess.UserID: nil})
	set, err := c.crypto.CrossSigningPublic(ctx, sess.UserID)
	if err == nil && set.Master != nil {
		if pub, err := crypto.DecodeEd25519Public(set.Master.PublicKey); err == nil {
			if crypto.VerifyKeyBackupAuthData(auth, sess.UserID, set.Master.PublicKey, pub) == nil {
				return true
			}
		}
	}
	devices, err := c.crypto.DeviceKeys(ctx, sess.UserID)
	if err != nil {
		return false
	}
	for deviceID, dk := range devices {
		trust, err := c.DeviceTrust(ctx, sess.UserID, deviceID)
		if err != nil || !trust.Trusted() {
			continue
		}
		pub, err := crypto.DecodeEd25519Public(dk.Ed25519)
		if err != nil {
			continue
		}
		if crypto.VerifyKeyBackupAuthData(auth, sess.UserID, string(deviceID), pub) == nil {
			return true
		}
	}
	return false
}

func (c *Client) signBackupAuth(ctx context.Context, auth crypto.KeyBackupAuthData) (crypto.KeyBackupAuthData, error) {
	acct, err := c.Account(ctx)
	if err != nil {
		return crypto.KeyBackupAuthData{}, err
	}
	sess := c.Session()
	auth, err = crypto.SignKeyBackupAuthData(auth, sess.UserID, string(sess.DeviceID), acct.SigningKey())
	if err != nil {
		return crypto.KeyBackupAuthData{}, err
	}
	keys, err := c.crossSigningKeys(ctx)
	if err != nil {
		return crypto.KeyBackupAuthData{}, err
	}
	if keys != nil && keys.Master != nil {
		auth, err = crypto.SignKeyBackupAuthData(auth, sess.UserID, keys.Master.PublicBase64(), keys.Master)
		if err != nil {
			return crypto.KeyBackupAuthData{}, err
		}
	}
	return auth, nil
}

func (c *Client) backupPrivateKey(ctx context.Context, backupKey string) ([]byte, error) {
	if backupKey != "" {
		if raw, err := crypto.DecodeRecoveryKey(backupKey); err == nil {
			return raw, nil
		}
		raw, err := idDecode(backupKey)
		if err != nil {
			return nil, err
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("matcha: backup key length %d", len(raw))
		}
		return raw, nil
	}
	if priv := c.currentBackupKey(); len(priv) == 32 {
		return priv, nil
	}
	secret, err := c.LoadSecret(ctx, crypto.SecretMegolmBackup)
	if err != nil {
		return nil, err
	}
	raw, err := decodeSecretSeed(secret)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("matcha: backup key length %d", len(raw))
	}
	return raw, nil
}

func (c *Client) setBackupKey(priv []byte, version, pub string) {
	c.secretMu.Lock()
	defer c.secretMu.Unlock()
	c.backupKey = append([]byte(nil), priv...)
	if version != "" {
		c.backupVersion = version
	}
	if pub != "" {
		c.backupPublic = pub
	}
	if c.secrets == nil {
		c.secrets = map[string]string{}
	}
	if len(priv) == 32 {
		c.secrets[crypto.SecretMegolmBackup] = encodeSecretSeed(priv)
	}
}

func (c *Client) currentBackupKey() []byte {
	c.secretMu.Lock()
	defer c.secretMu.Unlock()
	return append([]byte(nil), c.backupKey...)
}

func (c *Client) senderVerified(ctx context.Context, senderKey string) bool {
	if senderKey == "" {
		return false
	}
	users := map[id.UserID]struct{}{c.Session().UserID: {}}
	rooms, err := c.store.Rooms(ctx)
	if err == nil {
		for _, roomID := range rooms {
			state, err := c.store.RoomState(ctx, roomID)
			if err != nil {
				continue
			}
			for _, ev := range state {
				if ev.Type == event.TypeMember && ev.StateKeyValue() != "" {
					users[id.UserID(ev.StateKeyValue())] = struct{}{}
				}
			}
		}
	}
	for user := range users {
		devices, err := c.crypto.DeviceKeys(ctx, user)
		if err != nil {
			continue
		}
		for deviceID, dk := range devices {
			if dk.Curve25519 != senderKey {
				continue
			}
			trust, err := c.DeviceTrust(ctx, user, deviceID)
			return err == nil && trust.Trusted()
		}
	}
	return false
}
