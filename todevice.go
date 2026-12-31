package matcha

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/crypto/olm"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

const (
	otkReplenishBelow = 25
	otkTarget         = 50
)

// ToDeviceEvent is a decrypted or plaintext to-device event.
type ToDeviceEvent struct {
	Type      string
	Sender    id.UserID
	SenderKey string
	Content   json.RawMessage
	Encrypted bool
}

type toDeviceState struct {
	mu     sync.Mutex
	events []ToDeviceEvent
	errs   []error
}

// ToDeviceEvents returns to-device events processed from the last syncs.
func (c *Client) ToDeviceEvents() []ToDeviceEvent {
	c.toDevice.mu.Lock()
	defer c.toDevice.mu.Unlock()
	out := make([]ToDeviceEvent, len(c.toDevice.events))
	copy(out, c.toDevice.events)
	return out
}

// ToDeviceErrors returns typed decrypt failures from to-device processing.
func (c *Client) ToDeviceErrors() []error {
	c.toDevice.mu.Lock()
	defer c.toDevice.mu.Unlock()
	out := make([]error, len(c.toDevice.errs))
	copy(out, c.toDevice.errs)
	return out
}

// SendToDevice sends a plaintext to-device event.
func (c *Client) SendToDevice(ctx context.Context, eventType, txnID string, messages map[id.UserID]map[id.DeviceID]any) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	if txnID == "" {
		txnID = c.NextTxnID()
	}
	body := map[string]map[string]any{}
	for user, devices := range messages {
		m := map[string]any{}
		for dev, content := range devices {
			m[string(dev)] = content
		}
		body[string(user)] = m
	}
	return c.api.SendToDevice(c.sessionCtx(ctx), eventType, txnID, body)
}

// SendEncryptedToDevice encrypts content with Olm and sends m.room.encrypted
// to each listed device.
func (c *Client) SendEncryptedToDevice(ctx context.Context, eventType, txnID string, messages map[id.UserID]map[id.DeviceID]any) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	if txnID == "" {
		txnID = c.NextTxnID()
	}
	if err := c.ensureKeys(ctx); err != nil {
		return err
	}
	acct, err := c.Account(ctx)
	if err != nil {
		return err
	}
	sess := c.Session()
	out := map[string]map[string]any{}
	for user, devices := range messages {
		if err := c.ensureDeviceKeys(ctx, user); err != nil {
			return err
		}
		cached, err := c.crypto.DeviceKeys(ctx, user)
		if err != nil {
			return err
		}
		perDev := map[string]any{}
		for device, content := range devices {
			dk, ok := cached[device]
			if !ok || !dk.SupportsOlm() {
				return fmt.Errorf("matcha: no Olm device keys for %s/%s", user, device)
			}
			enc, err := c.encryptOlm(ctx, acct, sess, user, dk, eventType, content)
			if err != nil {
				return err
			}
			perDev[string(device)] = enc
		}
		out[string(user)] = perDev
	}
	return c.api.SendToDevice(ctx, event.TypeRoomEncrypted, txnID, out)
}

func (c *Client) encryptOlm(ctx context.Context, acct *crypto.Account, sess Session, recipient id.UserID, dk crypto.DeviceKeys, eventType string, content any) (map[string]any, error) {
	session, err := c.sessionForSend(ctx, acct, dk)
	if err != nil {
		return nil, err
	}
	plain := map[string]any{
		"type":      eventType,
		"content":   content,
		"sender":    string(sess.UserID),
		"recipient": string(recipient),
		"keys":      map[string]string{"ed25519": acct.IdentityKeys().Ed25519},
		"recipient_keys": map[string]string{
			"ed25519": dk.Ed25519,
		},
	}
	raw, err := json.Marshal(plain)
	if err != nil {
		return nil, err
	}
	msg, err := session.Encrypt(raw)
	if err != nil {
		return nil, err
	}
	if err := c.saveSession(ctx, dk.Curve25519, session); err != nil {
		return nil, err
	}
	return map[string]any{
		"algorithm":  crypto.AlgorithmOlm,
		"sender_key": acct.IdentityKeys().Curve25519,
		"ciphertext": map[string]any{
			dk.Curve25519: map[string]any{
				"type": msg.Type,
				"body": msg.Encode(),
			},
		},
	}, nil
}

func (c *Client) sessionForSend(ctx context.Context, acct *crypto.Account, dk crypto.DeviceKeys) (*olm.Session, error) {
	sessions, err := c.sessionsFor(ctx, dk.Curve25519)
	if err != nil {
		return nil, err
	}
	if len(sessions) > 0 {
		return sessions[len(sessions)-1], nil
	}
	claimed, err := c.ClaimKeys(ctx, map[id.UserID][]id.DeviceID{dk.UserID: {dk.DeviceID}})
	if err != nil {
		return nil, err
	}
	if len(claimed) == 0 {
		return nil, fmt.Errorf("matcha: no one-time key for %s/%s", dk.UserID, dk.DeviceID)
	}
	theirID, err := crypto.DecodeCurve25519Public(dk.Curve25519)
	if err != nil {
		return nil, err
	}
	return olm.NewOutboundSession(acct, theirID, claimed[0].Public)
}

func (c *Client) ensureDeviceKeys(ctx context.Context, user id.UserID) error {
	_ = c.crypto.TrackDeviceList(ctx, user)
	outdated, err := c.crypto.DeviceListOutdated(ctx, user)
	if err != nil {
		return err
	}
	cached, err := c.crypto.DeviceKeys(ctx, user)
	if err != nil {
		return err
	}
	if cached != nil && !outdated {
		return nil
	}
	_, err = c.QueryKeys(ctx, map[id.UserID][]id.DeviceID{user: nil})
	return err
}

func (c *Client) processToDevice(ctx context.Context, events []event.Event) error {
	acct, err := c.crypto.Account(ctx)
	if err != nil {
		return err
	}
	for _, ev := range events {
		if ev.Type != event.TypeRoomEncrypted {
			plain := ToDeviceEvent{Type: ev.Type, Sender: id.UserID(ev.Sender), Content: ev.Content}
			if err := c.handleMegolmToDevice(ctx, plain); err != nil {
				c.noteToDeviceErr(err)
			}
			if err := c.handleToDeviceVerification(ctx, plain); err != nil {
				c.noteToDeviceErr(err)
			}
			if err := c.handleSecretToDevice(ctx, plain); err != nil {
				c.noteToDeviceErr(err)
			}
			c.noteToDevice(plain)
			continue
		}
		if acct == nil {
			c.noteToDeviceErr(&crypto.DecryptError{Sender: ev.Sender, Reason: "no Olm account"})
			continue
		}
		plain, err := c.decryptOlmToDevice(ctx, acct, ev)
		if err != nil {
			c.noteToDeviceErr(err)
			continue
		}
		if err := c.handleMegolmToDevice(ctx, plain); err != nil {
			c.noteToDeviceErr(err)
		}
		if err := c.handleToDeviceVerification(ctx, plain); err != nil {
			c.noteToDeviceErr(err)
		}
		if err := c.handleSecretToDevice(ctx, plain); err != nil {
			c.noteToDeviceErr(err)
		}
		c.noteToDevice(plain)
	}
	return nil
}

func (c *Client) handleMegolmToDevice(ctx context.Context, ev ToDeviceEvent) error {
	switch ev.Type {
	case event.TypeRoomKey:
		return c.handleRoomKey(ctx, ev.Sender, ev.SenderKey, ev.Content, ev.Encrypted)
	case event.TypeForwardedRoomKey:
		return c.handleForwardedRoomKey(ctx, ev.Sender, ev.SenderKey, ev.Content, ev.Encrypted)
	case event.TypeRoomKeyRequest:
		return c.handleRoomKeyRequest(ctx, ev.Sender, ev.Content)
	case event.TypeRoomKeyWithheld:
		return c.handleWithheldKey(ctx, ev.Sender, ev.Content)
	default:
		return nil
	}
}

func (c *Client) decryptOlmToDevice(ctx context.Context, acct *crypto.Account, ev event.Event) (ToDeviceEvent, error) {
	var content struct {
		Algorithm  string `json:"algorithm"`
		SenderKey  string `json:"sender_key"`
		Ciphertext map[string]struct {
			Type int    `json:"type"`
			Body string `json:"body"`
		} `json:"ciphertext"`
	}
	if err := json.Unmarshal(ev.Content, &content); err != nil {
		return ToDeviceEvent{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "bad content", Err: err}
	}
	if content.Algorithm != crypto.AlgorithmOlm {
		return ToDeviceEvent{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "unsupported algorithm"}
	}
	ourKey := acct.IdentityKeys().Curve25519
	ct, ok := content.Ciphertext[ourKey]
	if !ok {
		return ToDeviceEvent{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "not encrypted for this device"}
	}
	msg, err := olm.DecodeMessage(ct.Type, ct.Body)
	if err != nil {
		return ToDeviceEvent{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "bad olm message", Err: err}
	}
	pt, session, err := c.decryptOlm(ctx, acct, content.SenderKey, msg)
	if err != nil {
		return ToDeviceEvent{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "olm decrypt", Err: err}
	}
	var payload struct {
		Type          string            `json:"type"`
		Content       json.RawMessage   `json:"content"`
		Sender        string            `json:"sender"`
		Recipient     string            `json:"recipient"`
		Keys          map[string]string `json:"keys"`
		RecipientKeys map[string]string `json:"recipient_keys"`
	}
	if err := json.Unmarshal(pt, &payload); err != nil {
		return ToDeviceEvent{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "bad plaintext", Err: err}
	}
	if payload.Sender != ev.Sender {
		return ToDeviceEvent{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "sender mismatch"}
	}
	if payload.Recipient != string(c.Session().UserID) {
		return ToDeviceEvent{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "recipient mismatch"}
	}
	if payload.RecipientKeys["ed25519"] != acct.IdentityKeys().Ed25519 {
		return ToDeviceEvent{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "recipient key mismatch"}
	}
	if session != nil {
		if err := c.saveSession(ctx, content.SenderKey, session); err != nil {
			return ToDeviceEvent{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "save session", Err: err}
		}
	}
	return ToDeviceEvent{
		Type:      payload.Type,
		Sender:    id.UserID(payload.Sender),
		SenderKey: content.SenderKey,
		Content:   payload.Content,
		Encrypted: true,
	}, nil
}

func (c *Client) decryptOlm(ctx context.Context, acct *crypto.Account, senderKey string, msg olm.Message) ([]byte, *olm.Session, error) {
	sessions, err := c.sessionsFor(ctx, senderKey)
	if err != nil {
		return nil, nil, err
	}
	if msg.Type == olm.MessageTypePreKey {
		for _, s := range sessions {
			if s.MatchesInbound(msg) {
				pt, err := s.Decrypt(msg)
				return pt, s, err
			}
		}
		s, pt, err := olm.NewInboundSession(acct, msg)
		if err != nil {
			return nil, nil, err
		}
		acct.RemoveOneTimeKey(s.TheirOneTimeKey())
		if err := c.persistAccount(ctx, acct); err != nil {
			return nil, nil, err
		}
		return pt, s, nil
	}
	for i := len(sessions) - 1; i >= 0; i-- {
		pt, err := sessions[i].Decrypt(msg)
		if err == nil {
			return pt, sessions[i], nil
		}
	}
	return nil, nil, fmt.Errorf("olm: no session for normal message")
}

func (c *Client) sessionsFor(ctx context.Context, senderKey string) ([]*olm.Session, error) {
	if err := c.loadSessions(ctx, senderKey); err != nil {
		return nil, err
	}
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	src := c.sessions[senderKey]
	out := make([]*olm.Session, len(src))
	copy(out, src)
	return out, nil
}

func (c *Client) loadSessions(ctx context.Context, senderKey string) error {
	c.sessionMu.Lock()
	loaded := c.sessionsLoaded[senderKey]
	c.sessionMu.Unlock()
	if loaded {
		return nil
	}
	blobs, err := c.crypto.Sessions(ctx, senderKey)
	if err != nil {
		return err
	}
	var loadedSess []*olm.Session
	for _, blob := range blobs {
		s, err := olm.UnpickleSession(c.pickleKey, blob)
		if err != nil {
			return err
		}
		loadedSess = append(loadedSess, s)
	}
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.sessionsLoaded[senderKey] {
		return nil
	}
	have := map[string]bool{}
	for _, s := range c.sessions[senderKey] {
		have[s.ID()] = true
	}
	for _, s := range loadedSess {
		if have[s.ID()] {
			continue
		}
		c.sessions[senderKey] = append(c.sessions[senderKey], s)
	}
	c.sessionsLoaded[senderKey] = true
	return nil
}

func (c *Client) saveSession(ctx context.Context, senderKey string, session *olm.Session) error {
	if session == nil {
		return nil
	}
	c.sessionMu.Lock()
	list := c.sessions[senderKey]
	replaced := false
	for i, s := range list {
		if s.ID() == session.ID() {
			list[i] = session
			c.sessions[senderKey] = list
			replaced = true
			break
		}
	}
	if !replaced {
		c.sessions[senderKey] = append(list, session)
	}
	c.sessionMu.Unlock()
	blob, err := session.Pickle(c.pickleKey)
	if err != nil {
		return err
	}
	return c.crypto.SaveSession(ctx, senderKey, session.ID(), blob)
}

func (c *Client) noteToDevice(ev ToDeviceEvent) {
	c.toDevice.mu.Lock()
	defer c.toDevice.mu.Unlock()
	c.toDevice.events = append(c.toDevice.events, ev)
}

func (c *Client) noteToDeviceErr(err error) {
	c.toDevice.mu.Lock()
	defer c.toDevice.mu.Unlock()
	c.toDevice.errs = append(c.toDevice.errs, err)
}

func (c *Client) ensureKeys(ctx context.Context) error {
	acct, err := c.Account(ctx)
	if err != nil {
		return err
	}
	_, hasFallback := acct.FallbackKey()
	if len(acct.OneTimeKeys()) == 0 && !hasFallback {
		_, err := c.UploadKeys(ctx)
		return err
	}
	return nil
}

func (c *Client) maintainKeys(ctx context.Context, resp *api.SyncResponse) error {
	if c.api.AccessToken() == "" {
		return nil
	}
	acct, err := c.crypto.Account(ctx)
	if err != nil || acct == nil {
		return err
	}
	count := resp.DeviceOneTimeKeysCount[crypto.KeyAlgSignedCurve25519]
	needOTK := count < otkReplenishBelow
	needFallback := true
	for _, alg := range resp.DeviceUnusedFallbackKeyTypes {
		if alg == crypto.KeyAlgSignedCurve25519 {
			needFallback = false
			break
		}
	}
	if resp.DeviceUnusedFallbackKeyTypes == nil {
		needFallback = false
	}
	if !needOTK && !needFallback {
		return nil
	}
	if needOTK {
		have := len(acct.OneTimeKeys())
		if have < otkTarget-count {
			if err := acct.GenerateOneTimeKeys(otkTarget - count - have); err != nil {
				return err
			}
		}
	}
	if needFallback {
		if err := acct.GenerateFallbackKey(); err != nil {
			return err
		}
	}
	_, err = c.uploadGenerated(ctx, acct)
	return err
}

func (c *Client) uploadGenerated(ctx context.Context, acct *crypto.Account) (*api.KeysUploadResponse, error) {
	sess := c.Session()
	req := api.KeysUploadRequest{}
	otks := acct.OneTimeKeys()
	if len(otks) > 0 {
		req.OneTimeKeys = map[string]any{}
		for _, k := range otks {
			obj, err := acct.SignedOneTimeKeyJSON(string(sess.UserID), string(sess.DeviceID), k)
			if err != nil {
				return nil, err
			}
			req.OneTimeKeys[crypto.KeyAlgSignedCurve25519+":"+k.ID] = obj
		}
	}
	if fb, ok := acct.FallbackKey(); ok {
		obj, err := acct.SignedOneTimeKeyJSON(string(sess.UserID), string(sess.DeviceID), fb)
		if err != nil {
			return nil, err
		}
		req.FallbackKeys = map[string]any{
			crypto.KeyAlgSignedCurve25519 + ":" + fb.ID: obj,
		}
	}
	if req.OneTimeKeys == nil && req.FallbackKeys == nil {
		return &api.KeysUploadResponse{}, nil
	}
	resp, err := c.api.UploadKeys(ctx, req)
	if err != nil {
		return nil, err
	}
	acct.MarkKeysAsPublished()
	if err := c.persistAccount(ctx, acct); err != nil {
		return nil, err
	}
	return resp, nil
}
