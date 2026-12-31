package matcha

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/crypto/megolm"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

const (
	withheldUnavailable  = "m.unavailable"
	withheldUnauthorised = "m.unauthorised"
)

// RequestRoomKey asks this user's other devices for a missing Megolm session.
// The request is an unencrypted m.room_key_request to-device event.
func (c *Client) RequestRoomKey(ctx context.Context, roomID id.RoomID, sessionID, senderKey string) error {
	if err := c.requireSession(); err != nil {
		return err
	}
	ctx = c.sessionCtx(ctx)
	self := c.Session()
	if err := c.ensureDeviceKeys(ctx, self.UserID); err != nil {
		return err
	}
	cached, err := c.crypto.DeviceKeys(ctx, self.UserID)
	if err != nil {
		return err
	}
	reqID, err := randomRequestID()
	if err != nil {
		return err
	}
	messages := map[id.UserID]map[id.DeviceID]any{self.UserID: {}}
	for device := range cached {
		if device == self.DeviceID {
			continue
		}
		messages[self.UserID][device] = map[string]any{
			"action":               "request",
			"request_id":           reqID,
			"requesting_device_id": string(self.DeviceID),
			"body": map[string]any{
				"algorithm":  crypto.AlgorithmMegolm,
				"room_id":    string(roomID),
				"session_id": sessionID,
				"sender_key": senderKey,
			},
		}
	}
	if len(messages[self.UserID]) == 0 {
		return nil
	}
	return c.SendToDevice(ctx, event.TypeRoomKeyRequest, "", messages)
}

func (c *Client) handleRoomKeyRequest(ctx context.Context, sender id.UserID, content json.RawMessage) error {
	var body struct {
		Action             string `json:"action"`
		RequestID          string `json:"request_id"`
		RequestingDeviceID string `json:"requesting_device_id"`
		Body               struct {
			Algorithm string `json:"algorithm"`
			RoomID    string `json:"room_id"`
			SessionID string `json:"session_id"`
			SenderKey string `json:"sender_key"`
		} `json:"body"`
	}
	if err := json.Unmarshal(content, &body); err != nil {
		return err
	}
	if body.Action == "request_cancellation" {
		return nil
	}
	if body.Action != "request" || body.Body.SessionID == "" {
		return nil
	}
	self := c.Session()
	_ = c.crypto.MarkDeviceListOutdated(ctx, sender)
	if err := c.ensureDeviceKeys(ctx, sender); err != nil {
		return err
	}
	if sender != self.UserID {
		return c.sendWithheld(ctx, sender, id.DeviceID(body.RequestingDeviceID), crypto.WithheldInfo{
			Code:      withheldUnauthorised,
			Reason:    "room keys are forwarded only to this user's devices",
			RoomID:    body.Body.RoomID,
			SessionID: body.Body.SessionID,
		})
	}
	ok, err := c.mayShareRoomKey(ctx, sender, id.DeviceID(body.RequestingDeviceID), id.RoomID(body.Body.RoomID))
	if err != nil {
		return err
	}
	if !ok {
		return c.sendWithheld(ctx, sender, id.DeviceID(body.RequestingDeviceID), crypto.WithheldInfo{
			Code:      "m.unverified",
			Reason:    "device is not cross-signed or verified",
			RoomID:    body.Body.RoomID,
			SessionID: body.Body.SessionID,
		})
	}
	roomID := id.RoomID(body.Body.RoomID)
	rec, err := c.inboundRecord(ctx, roomID, body.Body.SessionID)
	if err != nil {
		return err
	}
	if rec == nil || rec.sess == nil {
		return c.sendWithheld(ctx, sender, id.DeviceID(body.RequestingDeviceID), crypto.WithheldInfo{
			Code:      withheldUnavailable,
			Reason:    "session key is not available",
			RoomID:    body.Body.RoomID,
			SessionID: body.Body.SessionID,
		})
	}
	exported, err := rec.sess.Export()
	if err != nil {
		return err
	}
	acct, err := c.Account(ctx)
	if err != nil {
		return err
	}
	chain := append([]string{}, rec.forwardingChain...)
	if rec.forwarded {
		chain = append(chain, acct.IdentityKeys().Curve25519)
	}
	payload := map[string]any{
		"algorithm":                       crypto.AlgorithmMegolm,
		"room_id":                         body.Body.RoomID,
		"session_id":                      rec.sess.ID(),
		"session_key":                     exported,
		"sender_key":                      rec.senderKey,
		"sender_claimed_ed25519_key":      rec.claimedEd25519,
		"forwarding_curve25519_key_chain": chain,
	}
	if rec.senderKey == "" {
		payload["sender_key"] = acct.IdentityKeys().Curve25519
		payload["sender_claimed_ed25519_key"] = acct.IdentityKeys().Ed25519
	}
	return c.SendEncryptedToDevice(ctx, event.TypeForwardedRoomKey, "", map[id.UserID]map[id.DeviceID]any{
		sender: {id.DeviceID(body.RequestingDeviceID): payload},
	})
}

func (c *Client) handleForwardedRoomKey(ctx context.Context, sender id.UserID, senderKey string, content json.RawMessage, encrypted bool) error {
	if !encrypted {
		return &crypto.DecryptError{Sender: string(sender), Reason: "forwarded room key not received over Olm"}
	}
	if sender != c.Session().UserID {
		return &crypto.DecryptError{Sender: string(sender), Reason: "forwarded room key from another user"}
	}
	var body struct {
		Algorithm      string   `json:"algorithm"`
		RoomID         string   `json:"room_id"`
		SessionID      string   `json:"session_id"`
		SessionKey     string   `json:"session_key"`
		SenderKey      string   `json:"sender_key"`
		ClaimedEd25519 string   `json:"sender_claimed_ed25519_key"`
		Chain          []string `json:"forwarding_curve25519_key_chain"`
	}
	if err := json.Unmarshal(content, &body); err != nil {
		return err
	}
	if body.Algorithm != crypto.AlgorithmMegolm || body.SessionKey == "" || body.RoomID == "" {
		return fmt.Errorf("matcha: incomplete m.forwarded_room_key")
	}
	in, err := megolm.ImportInboundSession(body.SessionKey)
	if err != nil {
		return err
	}
	if body.SessionID != "" && in.ID() != body.SessionID {
		return fmt.Errorf("matcha: forwarded session_id mismatch")
	}
	_ = senderKey
	return c.installInbound(ctx, id.RoomID(body.RoomID), &inboundRoom{
		sess:            in,
		senderKey:       body.SenderKey,
		claimedEd25519:  body.ClaimedEd25519,
		forwardingChain: body.Chain,
		forwarded:       true,
	})
}

func (c *Client) handleWithheldKey(ctx context.Context, sender id.UserID, content json.RawMessage) error {
	var body struct {
		Algorithm string `json:"algorithm"`
		Code      string `json:"code"`
		Reason    string `json:"reason"`
		RoomID    string `json:"room_id"`
		SessionID string `json:"session_id"`
		SenderKey string `json:"sender_key"`
	}
	if err := json.Unmarshal(content, &body); err != nil {
		return err
	}
	if body.Code == "" {
		return nil
	}
	info := crypto.WithheldInfo{
		Code:      body.Code,
		Reason:    body.Reason,
		RoomID:    body.RoomID,
		SessionID: body.SessionID,
		SenderKey: body.SenderKey,
	}
	key := body.SessionID
	if key == "" {
		key = "olm:" + string(sender)
	}
	c.megolm.mu.Lock()
	c.megolm.withheld[key] = info
	c.megolm.mu.Unlock()
	return nil
}

func (c *Client) sendWithheld(ctx context.Context, user id.UserID, device id.DeviceID, info crypto.WithheldInfo) error {
	if device == "" {
		return nil
	}
	acct, err := c.Account(ctx)
	if err != nil {
		return err
	}
	content := map[string]any{
		"algorithm":  crypto.AlgorithmMegolm,
		"code":       info.Code,
		"reason":     info.Reason,
		"sender_key": acct.IdentityKeys().Curve25519,
	}
	if info.Code != "m.no_olm" {
		content["room_id"] = info.RoomID
		content["session_id"] = info.SessionID
	}
	return c.SendToDevice(ctx, event.TypeRoomKeyWithheld, "", map[id.UserID]map[id.DeviceID]any{
		user: {device: content},
	})
}

func (c *Client) inboundRecord(ctx context.Context, roomID id.RoomID, sessionID string) (*inboundRoom, error) {
	if roomID != "" {
		if err := c.loadRoomMegolm(ctx, roomID); err != nil {
			return nil, err
		}
		c.megolm.mu.Lock()
		defer c.megolm.mu.Unlock()
		if room := c.megolm.inbound[roomID]; room != nil {
			return room[sessionID], nil
		}
		return nil, nil
	}
	c.megolm.mu.Lock()
	rid := c.megolm.bySession[sessionID]
	c.megolm.mu.Unlock()
	if rid == "" {
		return nil, nil
	}
	return c.inboundRecord(ctx, rid, sessionID)
}

func randomRequestID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
