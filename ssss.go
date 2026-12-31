package matcha

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

func idEncode(seed []byte) string { return id.EncodeUnpadded(seed) }

func idDecode(s string) ([]byte, error) { return id.DecodeUnpadded(s) }

const (
	accountSecretStorageDefault = "m.secret_storage.default_key"
	accountSecretStorageKeyPref = "m.secret_storage.key."
)

// CreateSecretStorage creates a default secret-storage key and returns the recovery key.
func (c *Client) CreateSecretStorage(ctx context.Context) (string, error) {
	key, err := crypto.GenerateSecretStorageKey()
	if err != nil {
		return "", err
	}
	if err := c.publishSecretStorageKey(ctx, key, nil); err != nil {
		return "", err
	}
	return crypto.EncodeRecoveryKey(key), nil
}

// CreateSecretStoragePassphrase creates a default key derived from passphrase.
func (c *Client) CreateSecretStoragePassphrase(ctx context.Context, passphrase string) error {
	if passphrase == "" {
		return fmt.Errorf("matcha: passphrase required")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	desc := crypto.SecretStoragePassphrase{
		Algorithm:  crypto.SecretStoragePassphraseAlgorithm,
		Salt:       hex.EncodeToString(salt),
		Iterations: crypto.DefaultPBKDF2Iterations,
		Bits:       256,
	}
	key, err := crypto.DeriveSecretStorageKey(passphrase, desc)
	if err != nil {
		return err
	}
	return c.publishSecretStorageKey(ctx, key, &desc)
}

func (c *Client) publishSecretStorageKey(ctx context.Context, key []byte, passphrase *crypto.SecretStoragePassphrase) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return err
	}
	keyID := hex.EncodeToString(idBytes)
	iv, mac, err := crypto.SecretStorageKeyCheck(key)
	if err != nil {
		return err
	}
	desc := crypto.SecretStorageKeyDescription{
		Name:       "Default key",
		Algorithm:  crypto.SecretStorageAlgorithm,
		IV:         iv,
		MAC:        mac,
		Passphrase: passphrase,
	}
	if err := c.SetAccountData(ctx, accountSecretStorageKeyPref+keyID, desc); err != nil {
		return err
	}
	if err := c.SetAccountData(ctx, accountSecretStorageDefault, map[string]string{"key": keyID}); err != nil {
		return err
	}
	c.secretMu.Lock()
	c.secretKey = append([]byte(nil), key...)
	c.secretKeyID = keyID
	c.secretMu.Unlock()
	return nil
}

// UnlockSecretStorage unlocks the default key with a recovery key.
func (c *Client) UnlockSecretStorage(ctx context.Context, recoveryKey string) error {
	key, err := crypto.DecodeRecoveryKey(recoveryKey)
	if err != nil {
		return err
	}
	return c.unlockSecretStorageKey(ctx, key, "")
}

// UnlockSecretStoragePassphrase unlocks the default key with a passphrase.
func (c *Client) UnlockSecretStoragePassphrase(ctx context.Context, passphrase string) error {
	return c.unlockSecretStorageKey(ctx, nil, passphrase)
}

func (c *Client) unlockSecretStorageKey(ctx context.Context, key []byte, passphrase string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	raw, err := c.GetAccountData(ctx, accountSecretStorageDefault)
	if err != nil {
		return err
	}
	var def struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(raw, &def); err != nil || def.Key == "" {
		return fmt.Errorf("matcha: no default secret storage key")
	}
	descRaw, err := c.GetAccountData(ctx, accountSecretStorageKeyPref+def.Key)
	if err != nil {
		return err
	}
	var desc crypto.SecretStorageKeyDescription
	if err := json.Unmarshal(descRaw, &desc); err != nil {
		return err
	}
	if desc.Algorithm != crypto.SecretStorageAlgorithm {
		return fmt.Errorf("matcha: unsupported secret storage algorithm %s", desc.Algorithm)
	}
	if passphrase != "" {
		if desc.Passphrase == nil {
			return fmt.Errorf("matcha: secret storage key has no passphrase")
		}
		key, err = crypto.DeriveSecretStorageKey(passphrase, *desc.Passphrase)
		if err != nil {
			return err
		}
	}
	if err := crypto.CheckSecretStorageKey(key, desc); err != nil {
		return err
	}
	c.secretMu.Lock()
	c.secretKey = append([]byte(nil), key...)
	c.secretKeyID = def.Key
	c.secretMu.Unlock()
	return nil
}

func (c *Client) unlockedSecretKey() ([]byte, string, error) {
	c.secretMu.Lock()
	defer c.secretMu.Unlock()
	if len(c.secretKey) == 0 || c.secretKeyID == "" {
		return nil, "", fmt.Errorf("matcha: secret storage is locked")
	}
	return append([]byte(nil), c.secretKey...), c.secretKeyID, nil
}

// StoreSecret encrypts secret under the unlocked default key and writes account data.
func (c *Client) StoreSecret(ctx context.Context, name, secret string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	key, keyID, err := c.unlockedSecretKey()
	if err != nil {
		return err
	}
	enc, err := crypto.EncryptSecretStorage(key, name, []byte(secret))
	if err != nil {
		return err
	}
	content := map[string]any{"encrypted": map[string]crypto.SecretStorageEncrypted{keyID: enc}}
	if err := c.SetAccountData(ctx, name, content); err != nil {
		return err
	}
	c.secretMu.Lock()
	c.secrets[name] = secret
	c.secretMu.Unlock()
	return nil
}

// LoadSecret decrypts a secret from account data with the unlocked key.
func (c *Client) LoadSecret(ctx context.Context, name string) (string, error) {
	if err := c.requireSession(); err != nil {
		return "", err
	}
	ctx = c.sessionCtx(ctx)
	c.secretMu.Lock()
	if s, ok := c.secrets[name]; ok {
		c.secretMu.Unlock()
		return s, nil
	}
	c.secretMu.Unlock()
	key, keyID, err := c.unlockedSecretKey()
	if err != nil {
		return "", err
	}
	raw, err := c.GetAccountData(ctx, name)
	if err != nil {
		return "", err
	}
	var stored struct {
		Encrypted map[string]crypto.SecretStorageEncrypted `json:"encrypted"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		return "", err
	}
	enc, ok := stored.Encrypted[keyID]
	if !ok {
		return "", fmt.Errorf("matcha: secret %s is not encrypted with the default key", name)
	}
	plain, err := crypto.DecryptSecretStorage(key, name, enc)
	if err != nil {
		return "", err
	}
	c.secretMu.Lock()
	c.secrets[name] = string(plain)
	c.secretMu.Unlock()
	return string(plain), nil
}

// StoreCrossSigningSecrets writes the local cross-signing private keys to secret storage.
// Private keys are stored as unpadded base64, matching the secrets module.
func (c *Client) StoreCrossSigningSecrets(ctx context.Context) error {
	priv, err := c.crypto.CrossSigningPrivate(ctx)
	if err != nil {
		return err
	}
	if priv.Empty() {
		return fmt.Errorf("matcha: cross-signing keys are not available")
	}
	pairs := []struct {
		name string
		seed []byte
	}{
		{crypto.SecretCrossSigningMaster, priv.Master},
		{crypto.SecretCrossSigningSelfSigning, priv.SelfSigning},
		{crypto.SecretCrossSigningUserSigning, priv.UserSigning},
	}
	for _, p := range pairs {
		if err := c.StoreSecret(ctx, p.name, encodeSecretSeed(p.seed)); err != nil {
			return err
		}
	}
	return nil
}

// RestoreCrossSigningSecrets loads cross-signing private keys from secret storage.
func (c *Client) RestoreCrossSigningSecrets(ctx context.Context) error {
	var priv crypto.CrossSigningPrivate
	master, err := c.LoadSecret(ctx, crypto.SecretCrossSigningMaster)
	if err != nil {
		return err
	}
	self, err := c.LoadSecret(ctx, crypto.SecretCrossSigningSelfSigning)
	if err != nil {
		return err
	}
	user, err := c.LoadSecret(ctx, crypto.SecretCrossSigningUserSigning)
	if err != nil {
		return err
	}
	priv.Master, err = decodeSecretSeed(master)
	if err != nil {
		return err
	}
	priv.SelfSigning, err = decodeSecretSeed(self)
	if err != nil {
		return err
	}
	priv.UserSigning, err = decodeSecretSeed(user)
	if err != nil {
		return err
	}
	return c.crypto.SaveCrossSigningPrivate(ctx, priv)
}

func encodeSecretSeed(seed []byte) string {
	return idEncode(seed)
}

func decodeSecretSeed(s string) ([]byte, error) {
	return idDecode(s)
}

// RequestSecret asks this user's other devices for a secret.
func (c *Client) RequestSecret(ctx context.Context, name string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	sess := c.Session()
	if err := c.ensureDeviceKeys(ctx, sess.UserID); err != nil {
		return err
	}
	cached, err := c.crypto.DeviceKeys(ctx, sess.UserID)
	if err != nil {
		return err
	}
	reqID, err := randomSecretID()
	if err != nil {
		return err
	}
	messages := map[id.UserID]map[id.DeviceID]any{sess.UserID: {}}
	var devices []id.DeviceID
	for device := range cached {
		if device == sess.DeviceID {
			continue
		}
		devices = append(devices, device)
		messages[sess.UserID][device] = map[string]any{
			"action":               "request",
			"name":                 name,
			"request_id":           reqID,
			"requesting_device_id": string(sess.DeviceID),
		}
	}
	if len(devices) == 0 {
		return fmt.Errorf("matcha: no other devices to request %s from", name)
	}
	c.secretMu.Lock()
	c.secretRequests[reqID] = secretRequest{Name: name, Devices: devices}
	c.secretMu.Unlock()
	return c.SendToDevice(ctx, event.TypeSecretRequest, "", messages)
}

func (c *Client) handleSecretToDevice(ctx context.Context, ev ToDeviceEvent) error {
	switch ev.Type {
	case event.TypeSecretRequest:
		return c.handleSecretRequest(ctx, ev)
	case event.TypeSecretSend:
		return c.handleSecretSend(ctx, ev)
	default:
		return nil
	}
}

func (c *Client) handleSecretRequest(ctx context.Context, ev ToDeviceEvent) error {
	if ev.Sender != c.Session().UserID {
		return nil
	}
	var content struct {
		Action             string `json:"action"`
		Name               string `json:"name"`
		RequestID          string `json:"request_id"`
		RequestingDeviceID string `json:"requesting_device_id"`
	}
	if err := json.Unmarshal(ev.Content, &content); err != nil {
		return err
	}
	if content.Action != "request" || content.Name == "" || content.RequestID == "" {
		return nil
	}
	trust, err := c.DeviceTrust(ctx, ev.Sender, id.DeviceID(content.RequestingDeviceID))
	if err != nil || !trust.Trusted() {
		return nil
	}
	secret, err := c.localSecret(ctx, content.Name)
	if err != nil || secret == "" {
		return nil
	}
	return c.SendEncryptedToDevice(ctx, event.TypeSecretSend, "", map[id.UserID]map[id.DeviceID]any{
		ev.Sender: {
			id.DeviceID(content.RequestingDeviceID): map[string]any{
				"request_id": content.RequestID,
				"secret":     secret,
			},
		},
	})
}

func (c *Client) localSecret(ctx context.Context, name string) (string, error) {
	c.secretMu.Lock()
	if s, ok := c.secrets[name]; ok {
		c.secretMu.Unlock()
		return s, nil
	}
	c.secretMu.Unlock()
	if _, _, err := c.unlockedSecretKey(); err == nil {
		if s, err := c.LoadSecret(ctx, name); err == nil {
			return s, nil
		}
	}
	priv, err := c.crypto.CrossSigningPrivate(ctx)
	if err != nil {
		return "", err
	}
	switch name {
	case crypto.SecretCrossSigningMaster:
		if len(priv.Master) > 0 {
			return encodeSecretSeed(priv.Master), nil
		}
	case crypto.SecretCrossSigningSelfSigning:
		if len(priv.SelfSigning) > 0 {
			return encodeSecretSeed(priv.SelfSigning), nil
		}
	case crypto.SecretCrossSigningUserSigning:
		if len(priv.UserSigning) > 0 {
			return encodeSecretSeed(priv.UserSigning), nil
		}
	case crypto.SecretMegolmBackup:
		if key := c.currentBackupKey(); len(key) == 32 {
			return encodeSecretSeed(key), nil
		}
	}
	return "", fmt.Errorf("matcha: secret %s is not available", name)
}

func (c *Client) handleSecretSend(ctx context.Context, ev ToDeviceEvent) error {
	if !ev.Encrypted || ev.Sender != c.Session().UserID {
		return nil
	}
	var content struct {
		RequestID string `json:"request_id"`
		Secret    string `json:"secret"`
	}
	if err := json.Unmarshal(ev.Content, &content); err != nil {
		return err
	}
	c.secretMu.Lock()
	req, ok := c.secretRequests[content.RequestID]
	c.secretMu.Unlock()
	if !ok || content.Secret == "" {
		return nil
	}
	c.secretMu.Lock()
	c.secrets[req.Name] = content.Secret
	delete(c.secretRequests, content.RequestID)
	c.secretMu.Unlock()
	if req.Name == crypto.SecretCrossSigningMaster || req.Name == crypto.SecretCrossSigningSelfSigning || req.Name == crypto.SecretCrossSigningUserSigning {
		if err := c.restoreSecretIfComplete(ctx); err != nil {
			return err
		}
	}
	if req.Name == crypto.SecretMegolmBackup {
		if raw, err := decodeSecretSeed(content.Secret); err == nil && len(raw) == 32 {
			c.setBackupKey(raw, "", "")
		}
	}
	sess := c.Session()
	cancel := map[id.UserID]map[id.DeviceID]any{sess.UserID: {}}
	for _, device := range req.Devices {
		cancel[sess.UserID][device] = map[string]any{
			"action":               "request_cancellation",
			"request_id":           content.RequestID,
			"requesting_device_id": string(sess.DeviceID),
		}
	}
	if len(cancel[sess.UserID]) == 0 {
		return nil
	}
	return c.SendToDevice(ctx, event.TypeSecretRequest, "", cancel)
}

func (c *Client) restoreSecretIfComplete(ctx context.Context) error {
	c.secretMu.Lock()
	_, m := c.secrets[crypto.SecretCrossSigningMaster]
	_, s := c.secrets[crypto.SecretCrossSigningSelfSigning]
	_, u := c.secrets[crypto.SecretCrossSigningUserSigning]
	c.secretMu.Unlock()
	if m && s && u {
		return c.RestoreCrossSigningSecretsFromCache(ctx)
	}
	return nil
}

// RestoreCrossSigningSecretsFromCache saves cross-signing private keys already received.
func (c *Client) RestoreCrossSigningSecretsFromCache(ctx context.Context) error {
	c.secretMu.Lock()
	master := c.secrets[crypto.SecretCrossSigningMaster]
	self := c.secrets[crypto.SecretCrossSigningSelfSigning]
	user := c.secrets[crypto.SecretCrossSigningUserSigning]
	c.secretMu.Unlock()
	var priv crypto.CrossSigningPrivate
	var err error
	priv.Master, err = decodeSecretSeed(master)
	if err != nil {
		return err
	}
	priv.SelfSigning, err = decodeSecretSeed(self)
	if err != nil {
		return err
	}
	priv.UserSigning, err = decodeSecretSeed(user)
	if err != nil {
		return err
	}
	return c.crypto.SaveCrossSigningPrivate(ctx, priv)
}

func randomSecretID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
