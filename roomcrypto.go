package matcha

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/IMetZach/matcha/api"
	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/crypto/megolm"
	"github.com/IMetZach/matcha/event"
	"github.com/IMetZach/matcha/id"
)

const (
	defaultRotationPeriodMS   = 604800000
	defaultRotationPeriodMsgs = 100
)

type megolmState struct {
	mu           sync.Mutex
	outbound     map[id.RoomID]*outboundRoom
	inbound      map[id.RoomID]map[string]*inboundRoom
	bySession    map[string]id.RoomID
	decrypted    map[string]event.Event
	withheld     map[string]crypto.WithheldInfo
	keysCaughtUp bool
	loadedRooms  map[id.RoomID]bool
}

type outboundRoom struct {
	sess    *megolm.OutboundSession
	created time.Time
	shared  map[string]map[string]string
	members map[string]struct{}
	rotate  bool
}

type inboundRoom struct {
	sess            *megolm.InboundSession
	senderKey       string
	claimedEd25519  string
	forwardingChain []string
	forwarded       bool
}

type outboundPickle struct {
	Session string                       `json:"session"`
	Created int64                        `json:"created_ms"`
	Shared  map[string]map[string]string `json:"shared,omitempty"`
	Members []string                     `json:"members,omitempty"`
	Rotate  bool                         `json:"rotate,omitempty"`
}

type inboundPickle struct {
	Session         string   `json:"session"`
	SenderKey       string   `json:"sender_key,omitempty"`
	ClaimedEd25519  string   `json:"claimed_ed25519,omitempty"`
	ForwardingChain []string `json:"forwarding_chain,omitempty"`
	Forwarded       bool     `json:"forwarded,omitempty"`
}

func newMegolmState() megolmState {
	return megolmState{
		outbound:    map[id.RoomID]*outboundRoom{},
		inbound:     map[id.RoomID]map[string]*inboundRoom{},
		bySession:   map[string]id.RoomID{},
		decrypted:   map[string]event.Event{},
		withheld:    map[string]crypto.WithheldInfo{},
		loadedRooms: map[id.RoomID]bool{},
	}
}

func (c *Client) clearMegolm() {
	c.megolm.mu.Lock()
	defer c.megolm.mu.Unlock()
	c.megolm.outbound = map[id.RoomID]*outboundRoom{}
	c.megolm.inbound = map[id.RoomID]map[string]*inboundRoom{}
	c.megolm.bySession = map[string]id.RoomID{}
	c.megolm.decrypted = map[string]event.Event{}
	c.megolm.withheld = map[string]crypto.WithheldInfo{}
	c.megolm.loadedRooms = map[id.RoomID]bool{}
	c.megolm.keysCaughtUp = false
}

// DecryptEvent decrypts an m.room.encrypted Megolm event. A repeated
// event ID returns the cached plaintext so a resync is not treated as a
// replay. Missing keys and withheld keys are typed crypto.DecryptError.
func (c *Client) DecryptEvent(ctx context.Context, ev event.Event) (event.Event, error) {
	if err := c.requireSession(); err != nil {
		return event.Event{}, err
	}
	return c.decryptRoomEvent(c.sessionCtx(ctx), ev)
}

func (c *Client) roomEncrypted(ctx context.Context, roomID id.RoomID) (bool, error) {
	ev, err := c.store.StateEvent(ctx, roomID, event.TypeEncryption, "")
	if err != nil {
		return false, err
	}
	if ev == nil {
		return false, nil
	}
	return ev.ContentString("algorithm") == crypto.AlgorithmMegolm, nil
}

func (c *Client) maybeEncryptSend(ctx context.Context, roomID id.RoomID, eventType string, content any) (string, any, error) {
	if eventType == event.TypeRoomEncrypted {
		return eventType, content, nil
	}
	enc, err := c.roomEncrypted(ctx, roomID)
	if err != nil || !enc {
		return eventType, content, err
	}
	wrapped, err := c.encryptRoomEvent(ctx, roomID, eventType, content)
	if err != nil {
		return "", nil, err
	}
	return event.TypeRoomEncrypted, wrapped, nil
}

func (c *Client) encryptRoomEvent(ctx context.Context, roomID id.RoomID, eventType string, content any) (map[string]any, error) {
	if err := c.ensureKeys(ctx); err != nil {
		return nil, err
	}
	if err := c.trackRoomDevices(ctx, roomID); err != nil {
		return nil, err
	}
	out, err := c.outboundForSend(ctx, roomID)
	if err != nil {
		return nil, err
	}
	if err := c.shareRoomKey(ctx, roomID, out); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(map[string]any{
		"type":    eventType,
		"content": content,
		"room_id": string(roomID),
	})
	if err != nil {
		return nil, err
	}
	ct, err := out.sess.Encrypt(plain)
	if err != nil {
		return nil, err
	}
	if err := c.saveOutbound(ctx, roomID, out); err != nil {
		return nil, err
	}
	acct, err := c.Account(ctx)
	if err != nil {
		return nil, err
	}
	sess := c.Session()
	return map[string]any{
		"algorithm":  crypto.AlgorithmMegolm,
		"ciphertext": megolm.Encode(ct),
		"sender_key": acct.IdentityKeys().Curve25519,
		"device_id":  string(sess.DeviceID),
		"session_id": out.sess.ID(),
	}, nil
}

func (c *Client) outboundForSend(ctx context.Context, roomID id.RoomID) (*outboundRoom, error) {
	if err := c.loadRoomMegolm(ctx, roomID); err != nil {
		return nil, err
	}
	c.megolm.mu.Lock()
	out := c.megolm.outbound[roomID]
	c.megolm.mu.Unlock()
	periodMS, periodMsgs := c.rotationLimits(ctx, roomID)
	members, err := c.roomParticipants(ctx, roomID)
	if err != nil {
		return nil, err
	}
	needNew := out == nil || out.sess == nil
	if out != nil && out.sess != nil {
		if out.rotate {
			needNew = true
		}
		if int(out.sess.MessageIndex()) >= periodMsgs {
			needNew = true
		}
		if time.Since(out.created) >= time.Duration(periodMS)*time.Millisecond {
			needNew = true
		}
		for user := range out.members {
			if _, ok := members[user]; !ok {
				needNew = true
				break
			}
		}
		if c.sharedDeviceGone(ctx, out) {
			needNew = true
		}
	}
	if !needNew {
		return out, nil
	}
	if out != nil {
		_ = c.crypto.DeleteOutboundGroupSession(ctx, roomID)
	}
	sess, err := megolm.NewOutboundSession()
	if err != nil {
		return nil, err
	}
	share, err := sess.SessionKey()
	if err != nil {
		return nil, err
	}
	in, err := megolm.NewInboundSession(share)
	if err != nil {
		return nil, err
	}
	acct, err := c.Account(ctx)
	if err != nil {
		return nil, err
	}
	rec := &inboundRoom{
		sess:           in,
		senderKey:      acct.IdentityKeys().Curve25519,
		claimedEd25519: acct.IdentityKeys().Ed25519,
	}
	if err := c.saveInbound(ctx, roomID, rec); err != nil {
		return nil, err
	}
	out = &outboundRoom{
		sess:    sess,
		created: time.Now(),
		shared:  map[string]map[string]string{},
		members: members,
	}
	c.megolm.mu.Lock()
	c.megolm.outbound[roomID] = out
	c.megolm.mu.Unlock()
	if err := c.saveOutbound(ctx, roomID, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) rotationLimits(ctx context.Context, roomID id.RoomID) (int, int) {
	ms, msgs := defaultRotationPeriodMS, defaultRotationPeriodMsgs
	ev, err := c.store.StateEvent(ctx, roomID, event.TypeEncryption, "")
	if err != nil || ev == nil {
		return ms, msgs
	}
	m, err := ev.ContentMap()
	if err != nil {
		return ms, msgs
	}
	if v, ok := asInt(m["rotation_period_ms"]); ok && v > 0 {
		ms = v
	}
	if v, ok := asInt(m["rotation_period_msgs"]); ok && v > 0 {
		msgs = v
	}
	return ms, msgs
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

func (c *Client) roomParticipants(ctx context.Context, roomID id.RoomID) (map[string]struct{}, error) {
	state, err := c.store.RoomState(ctx, roomID)
	if err != nil {
		return nil, err
	}
	out := map[string]struct{}{}
	for _, ev := range state {
		if ev.Type != event.TypeMember {
			continue
		}
		mem := ev.ContentString("membership")
		if mem == event.MembershipJoin || mem == event.MembershipInvite {
			out[ev.StateKeyValue()] = struct{}{}
		}
	}
	if self := string(c.Session().UserID); self != "" {
		out[self] = struct{}{}
	}
	return out, nil
}

func (c *Client) sharedDeviceGone(ctx context.Context, out *outboundRoom) bool {
	if out == nil {
		return false
	}
	for user, devices := range out.shared {
		cached, err := c.crypto.DeviceKeys(ctx, id.UserID(user))
		if err != nil || cached == nil {
			continue
		}
		for device := range devices {
			if _, ok := cached[id.DeviceID(device)]; !ok {
				return true
			}
		}
	}
	return false
}

func (c *Client) mayShareRoomKey(ctx context.Context, user id.UserID, device id.DeviceID, roomID id.RoomID) (bool, error) {
	if c.opts.ShareKeysWithUnverifiedDevices {
		return true, nil
	}
	if c.verificationSharesRoom(user, roomID) {
		return true, nil
	}
	trust, err := c.DeviceTrust(ctx, user, device)
	if err != nil {
		return false, err
	}
	return trust.Trusted(), nil
}

func (c *Client) verificationSharesRoom(user id.UserID, roomID id.RoomID) bool {
	for _, v := range c.verifications().List() {
		if v.Transport != crypto.TransportInRoom || v.RoomID != roomID || v.OtherUser != user {
			continue
		}
		if v.Phase == crypto.PhaseCancelled || v.Phase == crypto.PhaseDone {
			continue
		}
		return true
	}
	return false
}

func (c *Client) shareRoomKey(ctx context.Context, roomID id.RoomID, out *outboundRoom) error {
	members, err := c.roomParticipants(ctx, roomID)
	if err != nil {
		return err
	}
	out.members = members
	share, err := out.sess.SessionKey()
	if err != nil {
		return err
	}
	self := c.Session()
	messages := map[id.UserID]map[id.DeviceID]any{}
	for user := range members {
		uid := id.UserID(user)
		if err := c.ensureDeviceKeys(ctx, uid); err != nil {
			return err
		}
		cached, err := c.crypto.DeviceKeys(ctx, uid)
		if err != nil {
			return err
		}
		for device, dk := range cached {
			if uid == self.UserID && device == self.DeviceID {
				continue
			}
			if !dk.SupportsOlm() || !dk.SupportsMegolm() {
				continue
			}
			if out.shared[user][string(device)] == dk.Curve25519 {
				continue
			}
			ok, err := c.mayShareRoomKey(ctx, uid, device, roomID)
			if err != nil {
				return err
			}
			if !ok {
				_ = c.sendWithheld(ctx, uid, device, crypto.WithheldInfo{
					Code:      "m.unverified",
					Reason:    "device is not cross-signed or verified",
					RoomID:    string(roomID),
					SessionID: out.sess.ID(),
				})
				continue
			}
			if messages[uid] == nil {
				messages[uid] = map[id.DeviceID]any{}
			}
			messages[uid][device] = map[string]any{
				"algorithm":   crypto.AlgorithmMegolm,
				"room_id":     string(roomID),
				"session_id":  out.sess.ID(),
				"session_key": share,
			}
		}
	}
	if len(messages) == 0 {
		return c.saveOutbound(ctx, roomID, out)
	}
	if err := c.SendEncryptedToDevice(ctx, event.TypeRoomKey, "", messages); err != nil {
		return err
	}
	for user, devices := range messages {
		if out.shared[string(user)] == nil {
			out.shared[string(user)] = map[string]string{}
		}
		cached, _ := c.crypto.DeviceKeys(ctx, user)
		for device := range devices {
			out.shared[string(user)][string(device)] = cached[device].Curve25519
		}
	}
	return c.saveOutbound(ctx, roomID, out)
}

func (c *Client) handleRoomKey(ctx context.Context, sender id.UserID, senderKey string, content json.RawMessage, encrypted bool) error {
	if !encrypted {
		return &crypto.DecryptError{Sender: string(sender), Reason: "room key not received over Olm"}
	}
	var body struct {
		Algorithm  string `json:"algorithm"`
		RoomID     string `json:"room_id"`
		SessionID  string `json:"session_id"`
		SessionKey string `json:"session_key"`
	}
	if err := json.Unmarshal(content, &body); err != nil {
		return err
	}
	if body.Algorithm != crypto.AlgorithmMegolm || body.RoomID == "" || body.SessionKey == "" {
		return fmt.Errorf("matcha: incomplete m.room_key")
	}
	in, err := megolm.NewInboundSession(body.SessionKey)
	if err != nil {
		return err
	}
	if body.SessionID != "" && in.ID() != body.SessionID {
		return fmt.Errorf("matcha: room key session_id mismatch")
	}
	roomID := id.RoomID(body.RoomID)
	rec := &inboundRoom{sess: in, senderKey: senderKey}
	if cached, err := c.crypto.DeviceKeys(ctx, sender); err == nil {
		for _, dk := range cached {
			if senderKey != "" && dk.Curve25519 == senderKey {
				rec.claimedEd25519 = dk.Ed25519
				break
			}
		}
	}
	return c.installInbound(ctx, roomID, rec)
}

func (c *Client) installInbound(ctx context.Context, roomID id.RoomID, rec *inboundRoom) error {
	if rec == nil || rec.sess == nil {
		return fmt.Errorf("matcha: nil inbound session")
	}
	if err := c.loadRoomMegolm(ctx, roomID); err != nil {
		return err
	}
	c.megolm.mu.Lock()
	existing := c.megolm.inbound[roomID][rec.sess.ID()]
	c.megolm.mu.Unlock()
	if existing != nil && existing.sess.FirstKnownIndex() <= rec.sess.FirstKnownIndex() {
		return nil
	}
	return c.saveInbound(ctx, roomID, rec)
}

func (c *Client) decryptRoomEvent(ctx context.Context, ev event.Event) (event.Event, error) {
	if ev.Type != event.TypeRoomEncrypted {
		return ev, nil
	}
	if ev.EventID != "" {
		c.megolm.mu.Lock()
		if cached, ok := c.megolm.decrypted[ev.EventID]; ok {
			c.megolm.mu.Unlock()
			return cached, nil
		}
		c.megolm.mu.Unlock()
	}
	var content struct {
		Algorithm  string `json:"algorithm"`
		Ciphertext string `json:"ciphertext"`
		SessionID  string `json:"session_id"`
	}
	if err := json.Unmarshal(ev.Content, &content); err != nil {
		return event.Event{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "bad content", Err: err, EventID: ev.EventID, RoomID: ev.RoomID}
	}
	if content.Algorithm != crypto.AlgorithmMegolm {
		return event.Event{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "unsupported algorithm", EventID: ev.EventID, RoomID: ev.RoomID}
	}
	roomID := id.RoomID(ev.RoomID)
	if err := c.loadRoomMegolm(ctx, roomID); err != nil {
		return event.Event{}, err
	}
	c.megolm.mu.Lock()
	withheld, hasWithheld := c.megolm.withheld[content.SessionID]
	rec := (*inboundRoom)(nil)
	if room := c.megolm.inbound[roomID]; room != nil {
		rec = room[content.SessionID]
	}
	c.megolm.mu.Unlock()
	if rec == nil || rec.sess == nil {
		derr := &crypto.DecryptError{
			Sender:    ev.Sender,
			Reason:    "unknown megolm session",
			RoomID:    ev.RoomID,
			SessionID: content.SessionID,
			EventID:   ev.EventID,
		}
		if hasWithheld {
			w := withheld
			derr.Withheld = &w
			derr.Reason = "withheld megolm session"
		} else if content.SessionID != "" {
			_ = c.RequestRoomKey(ctx, roomID, content.SessionID, "")
		}
		return event.Event{}, derr
	}
	raw, err := megolm.Decode(content.Ciphertext)
	if err != nil {
		return event.Event{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "bad ciphertext", Err: err, EventID: ev.EventID, RoomID: ev.RoomID, SessionID: content.SessionID}
	}
	pt, _, err := rec.sess.Decrypt(raw)
	if err != nil {
		return event.Event{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "megolm decrypt", Err: err, EventID: ev.EventID, RoomID: ev.RoomID, SessionID: content.SessionID}
	}
	if err := c.saveInbound(ctx, roomID, rec); err != nil {
		return event.Event{}, err
	}
	var payload struct {
		Type    string          `json:"type"`
		Content json.RawMessage `json:"content"`
		RoomID  string          `json:"room_id"`
	}
	if err := json.Unmarshal(pt, &payload); err != nil {
		return event.Event{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "bad plaintext", Err: err, EventID: ev.EventID}
	}
	if payload.RoomID != "" && ev.RoomID != "" && payload.RoomID != ev.RoomID {
		return event.Event{}, &crypto.DecryptError{Sender: ev.Sender, Reason: "room_id mismatch", EventID: ev.EventID, RoomID: ev.RoomID}
	}
	out := ev.Clone()
	out.Type = payload.Type
	out.Content = payload.Content
	if ev.EventID != "" {
		c.megolm.mu.Lock()
		c.megolm.decrypted[ev.EventID] = out
		c.megolm.mu.Unlock()
	}
	return out, nil
}

func (c *Client) trackRoomDevices(ctx context.Context, roomID id.RoomID) error {
	members, err := c.roomParticipants(ctx, roomID)
	if err != nil {
		return err
	}
	for user := range members {
		if err := c.ensureDeviceKeys(ctx, id.UserID(user)); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) noteRoomCrypto(ctx context.Context, roomID id.RoomID, events []event.Event) error {
	enc, err := c.roomEncrypted(ctx, roomID)
	if err != nil || !enc {
		return err
	}
	if err := c.trackRoomDevices(ctx, roomID); err != nil {
		c.log().Debug("device tracking failed", "room", roomID, "err", err)
	}
	if err := c.loadRoomMegolm(ctx, roomID); err != nil {
		return err
	}
	left := false
	for _, ev := range events {
		if ev.Type != event.TypeMember {
			continue
		}
		mem := ev.ContentString("membership")
		if mem != event.MembershipJoin {
			left = true
		}
	}
	if left {
		c.megolm.mu.Lock()
		if out := c.megolm.outbound[roomID]; out != nil {
			out.rotate = true
		}
		c.megolm.mu.Unlock()
		if out := c.outboundCached(roomID); out != nil {
			_ = c.saveOutbound(ctx, roomID, out)
		}
	}
	for _, ev := range events {
		if ev.Type != event.TypeRoomEncrypted {
			continue
		}
		if _, err := c.decryptRoomEvent(ctx, ev.WithRoomID(string(roomID))); err != nil {
			c.log().Debug("megolm decrypt", "event", ev.EventID, "err", err)
		}
	}
	return nil
}

func (c *Client) outboundCached(roomID id.RoomID) *outboundRoom {
	c.megolm.mu.Lock()
	defer c.megolm.mu.Unlock()
	return c.megolm.outbound[roomID]
}

func (c *Client) catchUpDeviceLists(ctx context.Context, since, next string) error {
	c.megolm.mu.Lock()
	done := c.megolm.keysCaughtUp
	c.megolm.mu.Unlock()
	if done || since == "" || next == "" {
		return nil
	}
	changes, err := c.KeyChanges(ctx, since, next)
	if err != nil {
		c.log().Debug("keys/changes failed", "err", err)
	} else if changes != nil {
		if err := c.applyDeviceLists(ctx, api.DeviceLists{Changed: changes.Changed, Left: changes.Left}); err != nil {
			return err
		}
	}
	c.megolm.mu.Lock()
	c.megolm.keysCaughtUp = true
	c.megolm.mu.Unlock()
	return nil
}

func (c *Client) refreshTrackedKeys(ctx context.Context) error {
	rooms, err := c.store.Rooms(ctx)
	if err != nil {
		return err
	}
	for _, roomID := range rooms {
		enc, err := c.roomEncrypted(ctx, roomID)
		if err != nil || !enc {
			continue
		}
		_ = c.trackRoomDevices(ctx, roomID)
	}
	return nil
}

func (c *Client) loadRoomMegolm(ctx context.Context, roomID id.RoomID) error {
	c.megolm.mu.Lock()
	loaded := c.megolm.loadedRooms[roomID]
	c.megolm.mu.Unlock()
	if loaded {
		return nil
	}
	if blob, err := c.crypto.OutboundGroupSession(ctx, roomID); err != nil {
		return err
	} else if len(blob) > 0 {
		out, err := c.unpickleOutbound(blob)
		if err != nil {
			return err
		}
		c.megolm.mu.Lock()
		c.megolm.outbound[roomID] = out
		c.megolm.mu.Unlock()
	}
	blobs, err := c.crypto.InboundGroupSessions(ctx, roomID)
	if err != nil {
		return err
	}
	for sessionID, blob := range blobs {
		rec, err := c.unpickleInbound(blob)
		if err != nil {
			return err
		}
		c.megolm.mu.Lock()
		if c.megolm.inbound[roomID] == nil {
			c.megolm.inbound[roomID] = map[string]*inboundRoom{}
		}
		c.megolm.inbound[roomID][sessionID] = rec
		c.megolm.bySession[sessionID] = roomID
		c.megolm.mu.Unlock()
	}
	c.megolm.mu.Lock()
	c.megolm.loadedRooms[roomID] = true
	c.megolm.mu.Unlock()
	return nil
}

func (c *Client) saveOutbound(ctx context.Context, roomID id.RoomID, out *outboundRoom) error {
	if out == nil || out.sess == nil {
		return nil
	}
	inner, err := out.sess.Pickle(c.pickleKey)
	if err != nil {
		return err
	}
	members := make([]string, 0, len(out.members))
	for user := range out.members {
		members = append(members, user)
	}
	raw, err := json.Marshal(outboundPickle{
		Session: megolm.Encode(inner),
		Created: out.created.UnixMilli(),
		Shared:  out.shared,
		Members: members,
		Rotate:  out.rotate,
	})
	if err != nil {
		return err
	}
	sealed, err := crypto.SealPickle(c.pickleKey, raw)
	if err != nil {
		return err
	}
	c.megolm.mu.Lock()
	c.megolm.outbound[roomID] = out
	c.megolm.mu.Unlock()
	return c.crypto.SaveOutboundGroupSession(ctx, roomID, sealed)
}

func (c *Client) unpickleOutbound(blob []byte) (*outboundRoom, error) {
	if sess, err := megolm.UnpickleOutbound(c.pickleKey, blob); err == nil {
		return &outboundRoom{sess: sess, created: time.Now(), shared: map[string]map[string]string{}, members: map[string]struct{}{}}, nil
	}
	raw, err := crypto.OpenPickle(c.pickleKey, blob)
	if err != nil {
		return nil, err
	}
	var snap outboundPickle
	if err := json.Unmarshal(raw, &snap); err != nil || snap.Session == "" {
		return nil, crypto.ErrBadPickle
	}
	inner, err := megolm.Decode(snap.Session)
	if err != nil {
		return nil, err
	}
	sess, err := megolm.UnpickleOutbound(c.pickleKey, inner)
	if err != nil {
		return nil, err
	}
	members := map[string]struct{}{}
	for _, user := range snap.Members {
		members[user] = struct{}{}
	}
	shared := snap.Shared
	if shared == nil {
		shared = map[string]map[string]string{}
	}
	created := time.UnixMilli(snap.Created)
	if snap.Created == 0 {
		created = time.Now()
	}
	return &outboundRoom{sess: sess, created: created, shared: shared, members: members, rotate: snap.Rotate}, nil
}

func (c *Client) saveInbound(ctx context.Context, roomID id.RoomID, rec *inboundRoom) error {
	if rec == nil || rec.sess == nil {
		return nil
	}
	inner, err := rec.sess.Pickle(c.pickleKey)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(inboundPickle{
		Session:         megolm.Encode(inner),
		SenderKey:       rec.senderKey,
		ClaimedEd25519:  rec.claimedEd25519,
		ForwardingChain: rec.forwardingChain,
		Forwarded:       rec.forwarded,
	})
	if err != nil {
		return err
	}
	sealed, err := crypto.SealPickle(c.pickleKey, raw)
	if err != nil {
		return err
	}
	c.megolm.mu.Lock()
	if c.megolm.inbound[roomID] == nil {
		c.megolm.inbound[roomID] = map[string]*inboundRoom{}
	}
	c.megolm.inbound[roomID][rec.sess.ID()] = rec
	c.megolm.bySession[rec.sess.ID()] = roomID
	c.megolm.mu.Unlock()
	return c.crypto.SaveInboundGroupSession(ctx, roomID, rec.sess.ID(), sealed)
}

func (c *Client) unpickleInbound(blob []byte) (*inboundRoom, error) {
	if sess, err := megolm.UnpickleInbound(c.pickleKey, blob); err == nil {
		return &inboundRoom{sess: sess}, nil
	}
	raw, err := crypto.OpenPickle(c.pickleKey, blob)
	if err != nil {
		return nil, err
	}
	var snap inboundPickle
	if err := json.Unmarshal(raw, &snap); err != nil || snap.Session == "" {
		return nil, crypto.ErrBadPickle
	}
	inner, err := megolm.Decode(snap.Session)
	if err != nil {
		return nil, err
	}
	sess, err := megolm.UnpickleInbound(c.pickleKey, inner)
	if err != nil {
		return nil, err
	}
	return &inboundRoom{
		sess:            sess,
		senderKey:       snap.SenderKey,
		claimedEd25519:  snap.ClaimedEd25519,
		forwardingChain: snap.ForwardingChain,
		forwarded:       snap.Forwarded,
	}, nil
}
