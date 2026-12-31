package matcha

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

// Verification is a snapshot of one key-verification transaction.
type Verification = crypto.VerificationState

func (c *Client) verifications() *crypto.VerificationManager {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.verify == nil {
		c.verify = crypto.NewVerificationManager()
	}
	return c.verify
}

// Verifications returns snapshots of known verification transactions.
func (c *Client) Verifications() []crypto.VerificationState {
	return c.verifications().List()
}

// VerificationByID returns a snapshot of one transaction, or a zero value.
func (c *Client) VerificationByID(id string) crypto.VerificationState {
	v := c.verifications().Get(id)
	if v == nil {
		return crypto.VerificationState{}
	}
	return v.Snapshot()
}

// RequestVerificationToDevice asks otherDevice (or every device of userID
// when otherDevice is empty) to verify keys over to-device messages.
func (c *Client) RequestVerificationToDevice(ctx context.Context, userID id.UserID, otherDevice id.DeviceID) (crypto.VerificationState, error) {
	if err := c.requireSession(); err != nil {
		return crypto.VerificationState{}, err
	}
	ctx = c.sessionCtx(ctx)
	sess := c.Session()
	if err := c.ensureDeviceKeys(ctx, userID); err != nil {
		return crypto.VerificationState{}, err
	}
	devices := []id.DeviceID{otherDevice}
	if otherDevice == "" {
		cached, err := c.crypto.DeviceKeys(ctx, userID)
		if err != nil {
			return crypto.VerificationState{}, err
		}
		devices = devices[:0]
		for d := range cached {
			if userID == sess.UserID && d == sess.DeviceID {
				continue
			}
			devices = append(devices, d)
		}
	}
	if len(devices) == 0 {
		return crypto.VerificationState{}, fmt.Errorf("matcha: no devices to verify for %s", userID)
	}
	txn, err := crypto.NewTransactionID()
	if err != nil {
		return crypto.VerificationState{}, err
	}
	v, msg, err := c.verifications().BeginToDeviceRequest(sess.UserID, sess.DeviceID, userID, devices[0], txn)
	if err != nil {
		return crypto.VerificationState{}, err
	}
	c.verifications().SetTargetDevices(txn, devices)
	for _, dev := range devices {
		if err := c.sendVerification(ctx, userID, dev, msg); err != nil {
			return crypto.VerificationState{}, err
		}
	}
	return v.Snapshot(), nil
}

// RequestVerificationInRoom sends an in-room m.key.verification.request.
func (c *Client) RequestVerificationInRoom(ctx context.Context, roomID id.RoomID, userID id.UserID) (crypto.VerificationState, error) {
	if err := c.requireSession(); err != nil {
		return crypto.VerificationState{}, err
	}
	ctx = c.sessionCtx(ctx)
	sess := c.Session()
	v, msg, err := c.verifications().BeginInRoomRequest(sess.UserID, sess.DeviceID, userID, roomID)
	if err != nil {
		return crypto.VerificationState{}, err
	}
	eid, err := c.SendEvent(ctx, roomID, msg.Type, "", msg.Content)
	if err != nil {
		return crypto.VerificationState{}, err
	}
	c.markVerificationSeen(string(eid))
	c.reshareRoomKeyForVerification(ctx, roomID)
	if err := c.verifications().BindInRoomRequestID(v.ID, string(eid)); err != nil {
		return crypto.VerificationState{}, err
	}
	got := c.verifications().Get(string(eid))
	if got == nil {
		return crypto.VerificationState{}, fmt.Errorf("matcha: verification request was not recorded")
	}
	return got.Snapshot(), nil
}

// AcceptVerification sends m.key.verification.ready.
func (c *Client) AcceptVerification(ctx context.Context, verificationID string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	msg, err := c.verifications().Accept(verificationID)
	if err != nil {
		return err
	}
	return c.dispatchVerification(c.sessionCtx(ctx), verificationID, msg)
}

// StartVerification sends m.key.verification.start. An empty method uses SAS.
func (c *Client) StartVerification(ctx context.Context, verificationID, method string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	msgs, err := c.verifications().Start(verificationID, method)
	if err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	for _, msg := range msgs {
		if err := c.dispatchVerification(ctx, verificationID, msg); err != nil {
			return err
		}
	}
	return nil
}

// CancelVerification sends m.key.verification.cancel.
func (c *Client) CancelVerification(ctx context.Context, verificationID, code, reason string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	msg, err := c.verifications().Cancel(verificationID, code, reason)
	if err != nil {
		return err
	}
	return c.dispatchVerification(c.sessionCtx(ctx), verificationID, msg)
}

// ConfirmSAS records that the local user accepted the SAS and sends the MAC.
func (c *Client) ConfirmSAS(ctx context.Context, verificationID string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	if err := c.ensureSASKeys(ctx, verificationID); err != nil {
		return err
	}
	msgs, err := c.verifications().ConfirmSAS(verificationID)
	if err != nil {
		return err
	}
	for _, msg := range msgs {
		if err := c.dispatchVerification(ctx, verificationID, msg); err != nil {
			return err
		}
	}
	return nil
}

// MismatchSAS cancels the verification because the SAS did not match.
func (c *Client) MismatchSAS(ctx context.Context, verificationID string) error {
	return c.CancelVerification(ctx, verificationID, crypto.CancelMismatchedSAS, "SAS did not match")
}

func (c *Client) ensureSASKeys(ctx context.Context, verificationID string) error {
	v := c.verifications().Get(verificationID)
	if v == nil {
		return fmt.Errorf("matcha: unknown verification %s", verificationID)
	}
	snap := v.Snapshot()
	sess := c.Session()
	acct, err := c.Account(ctx)
	if err != nil {
		return err
	}
	ours := map[string]string{
		"ed25519:" + string(sess.DeviceID): acct.IdentityKeys().Ed25519,
	}
	if own, err := c.crypto.CrossSigningPublic(ctx, sess.UserID); err != nil {
		return err
	} else if own.Master != nil {
		ours["ed25519:"+own.Master.PublicKey] = own.Master.PublicKey
	}
	if err := c.ensureDeviceKeys(ctx, snap.OtherUser); err != nil {
		return err
	}
	if snap.OtherUser != sess.UserID {
		if _, err := c.QueryKeys(ctx, map[id.UserID][]id.DeviceID{snap.OtherUser: nil}); err != nil {
			return err
		}
	}
	cached, err := c.crypto.DeviceKeys(ctx, snap.OtherUser)
	if err != nil {
		return err
	}
	theirs := map[string]string{}
	if dk, ok := cached[snap.OtherDevice]; ok {
		theirs["ed25519:"+string(snap.OtherDevice)] = dk.Ed25519
	}
	if set, err := c.crypto.CrossSigningPublic(ctx, snap.OtherUser); err != nil {
		return err
	} else if set.Master != nil {
		theirs["ed25519:"+set.Master.PublicKey] = set.Master.PublicKey
	}
	if len(theirs) == 0 {
		return fmt.Errorf("matcha: missing device keys for %s/%s", snap.OtherUser, snap.OtherDevice)
	}
	c.verifications().SetSASKeys(verificationID, ours, theirs)
	return nil
}

// FinishVerification sends m.key.verification.done.
func (c *Client) FinishVerification(ctx context.Context, verificationID string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	msg, err := c.verifications().Done(verificationID)
	if err != nil {
		return err
	}
	return c.dispatchVerification(c.sessionCtx(ctx), verificationID, msg)
}

func (c *Client) dispatchVerification(ctx context.Context, verificationID string, msg crypto.VerificationMessage) error {
	v := c.verifications().Get(verificationID)
	if v == nil {
		return fmt.Errorf("matcha: unknown verification %s", verificationID)
	}
	snap := v.Snapshot()
	if snap.Transport == crypto.TransportInRoom {
		eid, err := c.SendEvent(ctx, snap.RoomID, msg.Type, "", msg.Content)
		if err != nil {
			return err
		}
		c.markVerificationSeen(string(eid))
		return nil
	}
	dev := snap.OtherDevice
	return c.sendVerification(ctx, snap.OtherUser, dev, msg)
}

func (c *Client) sendVerification(ctx context.Context, user id.UserID, device id.DeviceID, msg crypto.VerificationMessage) error {
	if device == "" {
		return fmt.Errorf("matcha: verification target device is empty")
	}
	return c.SendToDevice(ctx, msg.Type, "", map[id.UserID]map[id.DeviceID]any{
		user: {device: msg.Content},
	})
}

func (c *Client) handleVerificationMessage(ctx context.Context, msg crypto.VerificationMessage) error {
	sess := c.Session()
	if msg.Type == event.TypeKeyVerificationMAC {
		if txn := cryptoTxn(msg); txn != "" {
			if err := c.ensureSASKeys(ctx, txn); err != nil {
				return err
			}
		}
	}
	out, err := c.verifications().Handle(sess.UserID, sess.DeviceID, msg)
	if err != nil {
		return err
	}
	if msg.Type == event.TypeKeyVerificationReady {
		if err := c.cancelOtherVerificationDevices(ctx, msg); err != nil {
			return err
		}
	}
	if txn := cryptoTxn(msg); txn != "" {
		_ = c.ensureSASKeys(ctx, txn)
	}
	for _, reply := range out {
		txn := ""
		if reply.Content != nil {
			if s, ok := reply.Content["transaction_id"].(string); ok {
				txn = s
			}
			if rel, ok := reply.Content["m.relates_to"].(map[string]any); ok {
				if s, ok := rel["event_id"].(string); ok {
					txn = s
				}
			}
		}
		if txn == "" {
			txn = cryptoTxn(msg)
		}
		if err := c.dispatchVerification(ctx, txn, reply); err != nil {
			return err
		}
	}
	if txn := cryptoTxn(msg); txn != "" {
		if err := c.noteSASVerified(ctx, txn); err != nil {
			c.log().Debug("cross-signing after SAS", "err", err)
		}
	}
	return nil
}

func (c *Client) cancelOtherVerificationDevices(ctx context.Context, msg crypto.VerificationMessage) error {
	txn := cryptoTxn(msg)
	v := c.verifications().Get(txn)
	if v == nil {
		return nil
	}
	snap := v.Snapshot()
	if !snap.InitiatedByUs || snap.Transport != crypto.TransportToDevice {
		return nil
	}
	accepted := snap.OtherDevice
	for _, dev := range c.verifications().TargetDevices(txn) {
		if dev == accepted || dev == "" {
			continue
		}
		content := map[string]any{
			"code":           crypto.CancelAccepted,
			"reason":         "Verification accepted by another device",
			"transaction_id": txn,
		}
		if err := c.sendVerification(ctx, snap.OtherUser, dev, crypto.VerificationMessage{
			Type: event.TypeKeyVerificationCancel, Content: content,
		}); err != nil {
			return err
		}
	}
	return nil
}

func cryptoTxn(msg crypto.VerificationMessage) string {
	if msg.Content != nil {
		if s, ok := msg.Content["transaction_id"].(string); ok && s != "" {
			return s
		}
		if rel, ok := msg.Content["m.relates_to"].(map[string]any); ok {
			if s, ok := rel["event_id"].(string); ok {
				return s
			}
		}
	}
	return msg.EventID
}

func (c *Client) handleToDeviceVerification(ctx context.Context, ev ToDeviceEvent) error {
	switch ev.Type {
	case event.TypeKeyVerificationRequest, event.TypeKeyVerificationReady, event.TypeKeyVerificationStart,
		event.TypeKeyVerificationCancel, event.TypeKeyVerificationDone, event.TypeKeyVerificationAccept,
		event.TypeKeyVerificationKey, event.TypeKeyVerificationMAC:
	default:
		return nil
	}
	var content map[string]any
	if len(ev.Content) > 0 {
		if err := json.Unmarshal(ev.Content, &content); err != nil {
			return err
		}
	}
	dev := id.DeviceID("")
	if content != nil {
		if s, ok := content["from_device"].(string); ok {
			dev = id.DeviceID(s)
		}
	}
	return c.handleVerificationMessage(ctx, crypto.VerificationMessage{
		Type:    ev.Type,
		Sender:  ev.Sender,
		Device:  dev,
		Content: content,
	})
}

func (c *Client) handleRoomVerification(ctx context.Context, roomID id.RoomID, ev event.Event) error {
	msgType := ev.Type
	content, err := ev.ContentMap()
	if err != nil {
		return nil
	}
	if ev.Type == event.TypeMessage && ev.ContentString("msgtype") == event.MsgKeyVerificationRequest {
		msgType = event.TypeMessage
	} else {
		switch ev.Type {
		case event.TypeKeyVerificationReady, event.TypeKeyVerificationStart, event.TypeKeyVerificationCancel,
			event.TypeKeyVerificationDone, event.TypeKeyVerificationAccept, event.TypeKeyVerificationKey,
			event.TypeKeyVerificationMAC:
		default:
			return nil
		}
	}
	dev := id.DeviceID("")
	if s, ok := content["from_device"].(string); ok {
		dev = id.DeviceID(s)
	}
	if msgType == event.TypeMessage {
		c.reshareRoomKeyForVerification(ctx, roomID)
	}
	return c.handleVerificationMessage(ctx, crypto.VerificationMessage{
		Type:    msgType,
		Sender:  id.UserID(ev.Sender),
		Device:  dev,
		Content: content,
		EventID: ev.EventID,
		RoomID:  roomID,
		TS:      ev.OriginServerTS,
	})
}

func (c *Client) reshareRoomKeyForVerification(ctx context.Context, roomID id.RoomID) {
	enc, err := c.roomEncrypted(ctx, roomID)
	if err != nil || !enc {
		return
	}
	c.megolm.mu.Lock()
	out := c.megolm.outbound[roomID]
	c.megolm.mu.Unlock()
	if out == nil {
		return
	}
	_ = c.shareRoomKey(ctx, roomID, out)
}

func (c *Client) markVerificationSeen(eventID string) {
	if eventID == "" {
		return
	}
	c.verifySeenMu.Lock()
	if c.verifySeen == nil {
		c.verifySeen = map[string]bool{}
	}
	c.verifySeen[eventID] = true
	c.verifySeenMu.Unlock()
}

func (c *Client) noteRoomVerification(ctx context.Context, roomID id.RoomID, events []event.Event) {
	for _, ev := range events {
		if ev.EventID != "" {
			c.verifySeenMu.Lock()
			seen := c.verifySeen[ev.EventID]
			if !seen {
				c.verifySeen[ev.EventID] = true
			}
			c.verifySeenMu.Unlock()
			if seen {
				continue
			}
		}
		plain := ev
		if ev.Type == event.TypeRoomEncrypted {
			dec, err := c.decryptRoomEvent(ctx, ev.WithRoomID(string(roomID)))
			if err != nil {
				continue
			}
			plain = dec
		}
		if err := c.handleRoomVerification(ctx, roomID, plain); err != nil {
			c.log().Debug("verification event", "event", ev.EventID, "err", err)
		}
	}
}
