package crypto

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/IMetZach/matcha/id"
)

// Verification methods advertised by Matcha. QR methods stay out of Phase 06.
const (
	MethodSAS = "m.sas.v1"
)

// Verification phases.
const (
	PhaseRequested = "requested"
	PhaseReady     = "ready"
	PhaseStarted   = "started"
	PhaseCancelled = "cancelled"
	PhaseDone      = "done"
)

// Verification transports.
const (
	TransportToDevice = "to_device"
	TransportInRoom   = "in_room"
)

// Cancel codes from the key verification framework.
const (
	CancelUser               = "m.user"
	CancelTimeout            = "m.timeout"
	CancelUnknownTransaction = "m.unknown_transaction"
	CancelUnknownMethod      = "m.unknown_method"
	CancelUnexpectedMessage  = "m.unexpected_message"
	CancelKeyMismatch        = "m.key_mismatch"
	CancelUserMismatch       = "m.user_mismatch"
	CancelInvalidMessage     = "m.invalid_message"
	CancelAccepted           = "m.accepted"
	CancelMismatchedCommit   = "m.mismatched_commitment"
	CancelMismatchedSAS      = "m.mismatched_sas"
)

const (
	verificationTimeout      = 10 * time.Minute
	requestFutureSkew        = 5 * time.Minute
	requestPastSkew          = 10 * time.Minute
	verificationFallbackBody = " is requesting to verify keys with you. However, your client does not support this method, so you will need to use the legacy method of key verification."
)

// VerificationMessage is one inbound or outbound verification event.
type VerificationMessage struct {
	Type    string
	Sender  id.UserID
	Device  id.DeviceID
	Content map[string]any
	EventID string
	RoomID  id.RoomID
	TS      int64
}

// Verification is one in-room or to-device verification transaction.
type Verification struct {
	mu sync.Mutex

	ID            string
	Transport     string
	RoomID        id.RoomID
	OurUser       id.UserID
	OurDevice     id.DeviceID
	OtherUser     id.UserID
	OtherDevice   id.DeviceID
	InitiatedByUs bool
	Phase         string
	Methods       []string
	TheirMethods  []string
	ChosenMethod  string
	CancelCode    string
	CancelReason  string
	StartContent  map[string]any
	StartSender   id.UserID
	StartDevice   id.DeviceID
	SAS           *SAS
	Created       time.Time
	Updated       time.Time

	ourMethods    []string
	sentDone      bool
	gotDone       bool
	requestTS     int64
	targetDevices []id.DeviceID
}

// VerificationState is a lock-free snapshot of a verification transaction.
type VerificationState struct {
	ID            string
	Transport     string
	RoomID        id.RoomID
	OurUser       id.UserID
	OurDevice     id.DeviceID
	OtherUser     id.UserID
	OtherDevice   id.DeviceID
	InitiatedByUs bool
	Phase         string
	Methods       []string
	TheirMethods  []string
	ChosenMethod  string
	CancelCode    string
	CancelReason  string
	SAS           *SAS
	Created       time.Time
	Updated       time.Time
}

// Snapshot returns a copy of public fields safe for callers.
func (v *Verification) Snapshot() VerificationState {
	if v == nil {
		return VerificationState{}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	out := VerificationState{
		ID:            v.ID,
		Transport:     v.Transport,
		RoomID:        v.RoomID,
		OurUser:       v.OurUser,
		OurDevice:     v.OurDevice,
		OtherUser:     v.OtherUser,
		OtherDevice:   v.OtherDevice,
		InitiatedByUs: v.InitiatedByUs,
		Phase:         v.Phase,
		Methods:       append([]string(nil), v.Methods...),
		TheirMethods:  append([]string(nil), v.TheirMethods...),
		ChosenMethod:  v.ChosenMethod,
		CancelCode:    v.CancelCode,
		CancelReason:  v.CancelReason,
		Created:       v.Created,
		Updated:       v.Updated,
	}
	if v.SAS != nil {
		out.SAS = v.SAS.snapshotLocked()
	}
	return out
}

func (v *Verification) touch() {
	v.Updated = time.Now()
}

func (v *Verification) cancelLocked(code, reason string) {
	if v.Phase == PhaseCancelled || v.Phase == PhaseDone {
		return
	}
	v.Phase = PhaseCancelled
	v.CancelCode = code
	v.CancelReason = reason
	v.touch()
}

func (v *Verification) relates() map[string]any {
	return map[string]any{
		"rel_type": "m.reference",
		"event_id": v.ID,
	}
}

func (v *Verification) withTxn(content map[string]any) map[string]any {
	if content == nil {
		content = map[string]any{}
	}
	if v.Transport == TransportToDevice {
		content["transaction_id"] = v.ID
	} else if v.Phase != PhaseRequested || content["msgtype"] != "m.key.verification.request" {
		if _, isRequest := content["msgtype"]; !isRequest {
			content["m.relates_to"] = v.relates()
		}
	}
	return content
}

// VerificationManager tracks live verification transactions.
type VerificationManager struct {
	mu   sync.Mutex
	txns map[string]*Verification
	now  func() time.Time
}

// NewVerificationManager constructs an empty manager.
func NewVerificationManager() *VerificationManager {
	return &VerificationManager{
		txns: map[string]*Verification{},
		now:  time.Now,
	}
}

// SetTargetDevices records every device that received a to-device request.
func (m *VerificationManager) SetTargetDevices(txnID string, devices []id.DeviceID) {
	v := m.Get(txnID)
	if v == nil {
		return
	}
	v.mu.Lock()
	v.targetDevices = append([]id.DeviceID(nil), devices...)
	v.mu.Unlock()
}

// TargetDevices returns the devices that were asked to verify.
func (m *VerificationManager) TargetDevices(txnID string) []id.DeviceID {
	v := m.Get(txnID)
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]id.DeviceID(nil), v.targetDevices...)
}

// Get returns the transaction with id, or nil.
func (m *VerificationManager) Get(txnID string) *Verification {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.txns[txnID]
}

// List returns snapshots of every known transaction.
func (m *VerificationManager) List() []VerificationState {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]VerificationState, 0, len(m.txns))
	for _, v := range m.txns {
		out = append(out, v.Snapshot())
	}
	return out
}

func (m *VerificationManager) put(v *Verification) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.txns[v.ID] = v
}

func (m *VerificationManager) rekey(oldID, newID string, v *Verification) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.txns, oldID)
	v.ID = newID
	m.txns[newID] = v
}

// SupportedMethods is the method list Matcha advertises.
func SupportedMethods() []string {
	return []string{MethodSAS}
}

// NewTransactionID returns an opaque verification transaction ID.
func NewTransactionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func stringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		if ss, ok := v.([]string); ok {
			return append([]string(nil), ss...)
		}
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func contentString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func intersect(a, b []string) []string {
	have := map[string]bool{}
	for _, s := range b {
		have[s] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, s := range a {
		if have[s] && !seen[s] {
			out = append(out, s)
			seen[s] = true
		}
	}
	return out
}

func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		out := map[string]any{}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func cancelContent(v *Verification, code, reason string) map[string]any {
	c := map[string]any{
		"code":   code,
		"reason": reason,
	}
	if v.Transport == TransportToDevice {
		c["transaction_id"] = v.ID
	} else {
		c["m.relates_to"] = v.relates()
	}
	return c
}

func doneContent(v *Verification) map[string]any {
	c := map[string]any{}
	if v.Transport == TransportToDevice {
		c["transaction_id"] = v.ID
	} else {
		c["m.relates_to"] = v.relates()
	}
	return c
}

// BeginToDeviceRequest starts an outgoing to-device verification request.
func (m *VerificationManager) BeginToDeviceRequest(ourUser id.UserID, ourDevice id.DeviceID, otherUser id.UserID, otherDevice id.DeviceID, txnID string) (*Verification, VerificationMessage, error) {
	if txnID == "" {
		var err error
		txnID, err = NewTransactionID()
		if err != nil {
			return nil, VerificationMessage{}, err
		}
	}
	now := m.now()
	v := &Verification{
		ID:            txnID,
		Transport:     TransportToDevice,
		OurUser:       ourUser,
		OurDevice:     ourDevice,
		OtherUser:     otherUser,
		OtherDevice:   otherDevice,
		InitiatedByUs: true,
		Phase:         PhaseRequested,
		ourMethods:    SupportedMethods(),
		Methods:       SupportedMethods(),
		Created:       now,
		Updated:       now,
		requestTS:     now.UnixMilli(),
	}
	m.put(v)
	content := map[string]any{
		"from_device":    string(ourDevice),
		"methods":        SupportedMethods(),
		"timestamp":      now.UnixMilli(),
		"transaction_id": txnID,
	}
	return v, VerificationMessage{
		Type:    "m.key.verification.request",
		Sender:  ourUser,
		Device:  ourDevice,
		Content: content,
	}, nil
}

// BeginInRoomRequest starts an outgoing in-room verification request.
// The returned message is an m.room.message. The caller must later set the
// transaction ID to the event ID returned by the homeserver.
func (m *VerificationManager) BeginInRoomRequest(ourUser id.UserID, ourDevice id.DeviceID, otherUser id.UserID, roomID id.RoomID) (*Verification, VerificationMessage, error) {
	pending, err := NewTransactionID()
	if err != nil {
		return nil, VerificationMessage{}, err
	}
	now := m.now()
	v := &Verification{
		ID:            "pending:" + pending,
		Transport:     TransportInRoom,
		RoomID:        roomID,
		OurUser:       ourUser,
		OurDevice:     ourDevice,
		OtherUser:     otherUser,
		InitiatedByUs: true,
		Phase:         PhaseRequested,
		ourMethods:    SupportedMethods(),
		Methods:       SupportedMethods(),
		Created:       now,
		Updated:       now,
	}
	m.put(v)
	body := string(ourUser) + verificationFallbackBody
	content := map[string]any{
		"msgtype":     "m.key.verification.request",
		"body":        body,
		"from_device": string(ourDevice),
		"methods":     SupportedMethods(),
		"to":          string(otherUser),
	}
	return v, VerificationMessage{
		Type:    "m.room.message",
		Sender:  ourUser,
		Device:  ourDevice,
		Content: content,
		RoomID:  roomID,
	}, nil
}

// BindInRoomRequestID replaces the pending in-room ID with the request event ID.
func (m *VerificationManager) BindInRoomRequestID(pendingID, eventID string) error {
	v := m.Get(pendingID)
	if v == nil {
		return fmt.Errorf("crypto: unknown verification %s", pendingID)
	}
	m.rekey(pendingID, eventID, v)
	return nil
}

func txnIDFrom(msg VerificationMessage) string {
	if id := contentString(msg.Content, "transaction_id"); id != "" {
		return id
	}
	rel, _ := msg.Content["m.relates_to"].(map[string]any)
	if rel != nil {
		if s, ok := rel["event_id"].(string); ok {
			return s
		}
	}
	if msg.Type == "m.room.message" && contentString(msg.Content, "msgtype") == "m.key.verification.request" {
		return msg.EventID
	}
	return ""
}

func isVerificationType(msg VerificationMessage) bool {
	switch msg.Type {
	case "m.key.verification.request", "m.key.verification.ready", "m.key.verification.start",
		"m.key.verification.cancel", "m.key.verification.done", "m.key.verification.accept",
		"m.key.verification.key", "m.key.verification.mac":
		return true
	case "m.room.message":
		return contentString(msg.Content, "msgtype") == "m.key.verification.request"
	}
	return false
}

// Handle processes an inbound verification message and returns outbound
// messages the local client should send. Unknown or ignored messages
// return a nil slice.
func (m *VerificationManager) Handle(ourUser id.UserID, ourDevice id.DeviceID, msg VerificationMessage) ([]VerificationMessage, error) {
	if !isVerificationType(msg) {
		return nil, nil
	}
	if msg.Sender == ourUser && msg.Device == ourDevice {
		return nil, nil
	}
	now := m.now()
	txn := txnIDFrom(msg)
	if msg.Type == "m.key.verification.request" || (msg.Type == "m.room.message" && contentString(msg.Content, "msgtype") == "m.key.verification.request") {
		return m.handleRequest(ourUser, ourDevice, msg, now)
	}
	if txn == "" {
		return nil, nil
	}
	v := m.Get(txn)
	if v == nil {
		if msg.Type == "m.key.verification.start" {
			return m.handleBareStart(ourUser, ourDevice, msg, now)
		}
		if msg.Type == "m.key.verification.cancel" {
			return nil, nil
		}
		// Unknown transaction: tell the other device, except start/cancel.
		out := VerificationMessage{
			Type:   "m.key.verification.cancel",
			Sender: ourUser,
			Device: ourDevice,
			RoomID: msg.RoomID,
			Content: map[string]any{
				"code":   CancelUnknownTransaction,
				"reason": "Unknown verification transaction",
			},
		}
		if msg.RoomID != "" {
			out.Content["m.relates_to"] = map[string]any{"rel_type": "m.reference", "event_id": txn}
		} else {
			out.Content["transaction_id"] = txn
		}
		return []VerificationMessage{out}, nil
	}
	return m.handleKnown(v, ourUser, ourDevice, msg, now)
}

func (m *VerificationManager) handleRequest(ourUser id.UserID, ourDevice id.DeviceID, msg VerificationMessage, now time.Time) ([]VerificationMessage, error) {
	inRoom := msg.RoomID != "" || msg.Type == "m.room.message"
	if inRoom {
		to := contentString(msg.Content, "to")
		if to != "" && to != string(ourUser) && msg.Sender != ourUser {
			return nil, nil
		}
		if msg.Sender == ourUser {
			// Echo of our own request.
			if v := m.Get(msg.EventID); v != nil {
				return nil, nil
			}
			return nil, nil
		}
	}
	if !inRoom {
		ts := int64(0)
		switch n := msg.Content["timestamp"].(type) {
		case float64:
			ts = int64(n)
		case int64:
			ts = n
		case json.Number:
			ts, _ = n.Int64()
		}
		if ts == 0 {
			ts = msg.TS
		}
		if ts != 0 {
			t := time.UnixMilli(ts)
			if t.After(now.Add(requestFutureSkew)) || t.Before(now.Add(-requestPastSkew)) {
				return nil, nil
			}
		}
	}
	txn := txnIDFrom(msg)
	if txn == "" {
		txn = msg.EventID
	}
	if txn == "" {
		return nil, nil
	}
	if existing := m.Get(txn); existing != nil {
		return nil, nil
	}
	fromDev := id.DeviceID(contentString(msg.Content, "from_device"))
	if fromDev == "" {
		fromDev = msg.Device
	}
	methods := stringSlice(msg.Content["methods"])
	v := &Verification{
		ID:           txn,
		Transport:    TransportToDevice,
		OurUser:      ourUser,
		OurDevice:    ourDevice,
		OtherUser:    msg.Sender,
		OtherDevice:  fromDev,
		Phase:        PhaseRequested,
		ourMethods:   SupportedMethods(),
		TheirMethods: methods,
		Methods:      intersect(SupportedMethods(), methods),
		Created:      now,
		Updated:      now,
		requestTS:    now.UnixMilli(),
	}
	if inRoom {
		v.Transport = TransportInRoom
		v.RoomID = msg.RoomID
	}
	if msg.TS != 0 {
		v.requestTS = msg.TS
	}
	m.put(v)
	return nil, nil
}

func (m *VerificationManager) handleBareStart(ourUser id.UserID, ourDevice id.DeviceID, msg VerificationMessage, now time.Time) ([]VerificationMessage, error) {
	txn := contentString(msg.Content, "transaction_id")
	if txn == "" {
		return nil, nil
	}
	method := contentString(msg.Content, "method")
	fromDev := id.DeviceID(contentString(msg.Content, "from_device"))
	if fromDev == "" {
		fromDev = msg.Device
	}
	v := &Verification{
		ID:           txn,
		Transport:    TransportToDevice,
		OurUser:      ourUser,
		OurDevice:    ourDevice,
		OtherUser:    msg.Sender,
		OtherDevice:  fromDev,
		Phase:        PhaseStarted,
		ChosenMethod: method,
		ourMethods:   SupportedMethods(),
		StartContent: cloneMap(msg.Content),
		StartSender:  msg.Sender,
		StartDevice:  fromDev,
		Created:      now,
		Updated:      now,
	}
	if msg.RoomID != "" {
		v.Transport = TransportInRoom
		v.RoomID = msg.RoomID
		v.ID = txnIDFrom(msg)
	}
	m.put(v)
	if method != MethodSAS {
		v.mu.Lock()
		v.cancelLocked(CancelUnknownMethod, "Unknown verification method")
		v.mu.Unlock()
		return []VerificationMessage{{
			Type:    "m.key.verification.cancel",
			Sender:  ourUser,
			Device:  ourDevice,
			RoomID:  v.RoomID,
			Content: cancelContent(v, CancelUnknownMethod, "Unknown verification method"),
		}}, nil
	}
	return m.maybeStartSAS(v, false)
}

func (m *VerificationManager) handleKnown(v *Verification, ourUser id.UserID, ourDevice id.DeviceID, msg VerificationMessage, now time.Time) ([]VerificationMessage, error) {
	v.mu.Lock()
	if v.Phase == PhaseCancelled {
		v.mu.Unlock()
		return nil, nil
	}
	if !v.Updated.IsZero() && now.Sub(v.Updated) > verificationTimeout && v.Phase != PhaseDone {
		v.cancelLocked(CancelTimeout, "Verification timed out")
		out := []VerificationMessage{{
			Type:    "m.key.verification.cancel",
			Sender:  ourUser,
			Device:  ourDevice,
			RoomID:  v.RoomID,
			Content: cancelContent(v, CancelTimeout, "Verification timed out"),
		}}
		v.mu.Unlock()
		return out, nil
	}
	phase := v.Phase
	v.mu.Unlock()

	switch msg.Type {
	case "m.key.verification.cancel":
		v.mu.Lock()
		v.cancelLocked(contentString(msg.Content, "code"), contentString(msg.Content, "reason"))
		v.mu.Unlock()
		return nil, nil
	case "m.key.verification.ready":
		return m.handleReady(v, msg)
	case "m.key.verification.start":
		return m.handleStart(v, ourUser, ourDevice, msg)
	case "m.key.verification.done":
		v.mu.Lock()
		v.gotDone = true
		if v.sentDone && v.gotDone {
			v.Phase = PhaseDone
			v.touch()
		} else if phase == PhaseStarted || phase == PhaseReady {
			// Peer finished; we still send our own done if the method completed.
			if v.SAS != nil && v.SAS.Verified {
				v.Phase = PhaseDone
			}
			v.touch()
		}
		v.mu.Unlock()
		return nil, nil
	case "m.key.verification.accept", "m.key.verification.key", "m.key.verification.mac":
		return m.handleSAS(v, ourUser, ourDevice, msg)
	default:
		if phase == PhaseStarted {
			v.mu.Lock()
			v.cancelLocked(CancelUnexpectedMessage, "Unexpected verification message")
			v.mu.Unlock()
			return []VerificationMessage{{
				Type:    "m.key.verification.cancel",
				Sender:  ourUser,
				Device:  ourDevice,
				RoomID:  v.RoomID,
				Content: cancelContent(v, CancelUnexpectedMessage, "Unexpected verification message"),
			}}, nil
		}
	}
	return nil, nil
}

func (m *VerificationManager) handleReady(v *Verification, msg VerificationMessage) ([]VerificationMessage, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.Phase != PhaseRequested {
		return nil, nil
	}
	fromDev := id.DeviceID(contentString(msg.Content, "from_device"))
	if fromDev != "" {
		v.OtherDevice = fromDev
	} else if msg.Device != "" {
		v.OtherDevice = msg.Device
	}
	v.TheirMethods = stringSlice(msg.Content["methods"])
	v.Methods = intersect(v.ourMethods, v.TheirMethods)
	v.Phase = PhaseReady
	v.touch()
	return nil, nil
}

func (m *VerificationManager) handleStart(v *Verification, ourUser id.UserID, ourDevice id.DeviceID, msg VerificationMessage) ([]VerificationMessage, error) {
	method := contentString(msg.Content, "method")
	fromDev := id.DeviceID(contentString(msg.Content, "from_device"))
	if fromDev == "" {
		fromDev = msg.Device
	}
	v.mu.Lock()
	if v.Phase != PhaseRequested && v.Phase != PhaseReady && v.Phase != PhaseStarted {
		v.mu.Unlock()
		return nil, nil
	}
	if v.OtherDevice == "" {
		v.OtherDevice = fromDev
	}
	if v.Phase == PhaseStarted && v.StartContent != nil && v.InitiatedByUs {
		// Both sides sent start. Keep the start from the lexicographically
		// smaller user ID, or smaller device ID when the users match.
		keepOurs := startWins(v.OurUser, v.OurDevice, msg.Sender, fromDev)
		sameMethod := v.ChosenMethod == method
		if !sameMethod {
			v.cancelLocked(CancelUnexpectedMessage, "Conflicting verification methods")
			v.mu.Unlock()
			return []VerificationMessage{{
				Type:    "m.key.verification.cancel",
				Sender:  ourUser,
				Device:  ourDevice,
				RoomID:  v.RoomID,
				Content: cancelContent(v, CancelUnexpectedMessage, "Conflicting verification methods"),
			}}, nil
		}
		if keepOurs {
			v.mu.Unlock()
			return nil, nil
		}
	}
	v.Phase = PhaseStarted
	v.ChosenMethod = method
	v.StartContent = cloneMap(msg.Content)
	v.StartSender = msg.Sender
	v.StartDevice = fromDev
	v.touch()
	v.mu.Unlock()
	if method != MethodSAS {
		v.mu.Lock()
		v.cancelLocked(CancelUnknownMethod, "Unknown verification method")
		v.mu.Unlock()
		return []VerificationMessage{{
			Type:    "m.key.verification.cancel",
			Sender:  ourUser,
			Device:  ourDevice,
			RoomID:  v.RoomID,
			Content: cancelContent(v, CancelUnknownMethod, "Unknown verification method"),
		}}, nil
	}
	return m.maybeStartSAS(v, false)
}

func startWins(ourUser id.UserID, ourDevice id.DeviceID, theirUser id.UserID, theirDevice id.DeviceID) bool {
	if string(ourUser) != string(theirUser) {
		return string(ourUser) < string(theirUser)
	}
	return string(ourDevice) < string(theirDevice)
}

// Accept sends m.key.verification.ready for a requested transaction.
func (m *VerificationManager) Accept(id string) (VerificationMessage, error) {
	v := m.Get(id)
	if v == nil {
		return VerificationMessage{}, fmt.Errorf("crypto: unknown verification %s", id)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.Phase != PhaseRequested {
		return VerificationMessage{}, fmt.Errorf("crypto: verification %s is %s", id, v.Phase)
	}
	if v.InitiatedByUs {
		return VerificationMessage{}, fmt.Errorf("crypto: cannot accept our own request")
	}
	methods := v.Methods
	if len(methods) == 0 {
		methods = intersect(v.ourMethods, v.TheirMethods)
	}
	v.Methods = methods
	v.Phase = PhaseReady
	v.touch()
	content := map[string]any{
		"from_device": string(v.OurDevice),
		"methods":     methods,
	}
	if v.Transport == TransportToDevice {
		content["transaction_id"] = v.ID
	} else {
		content["m.relates_to"] = v.relates()
	}
	return VerificationMessage{
		Type:    "m.key.verification.ready",
		Sender:  v.OurUser,
		Device:  v.OurDevice,
		RoomID:  v.RoomID,
		Content: content,
	}, nil
}

// Start sends m.key.verification.start for the chosen method.
func (m *VerificationManager) Start(id, method string) ([]VerificationMessage, error) {
	v := m.Get(id)
	if v == nil {
		return nil, fmt.Errorf("crypto: unknown verification %s", id)
	}
	if method == "" {
		method = MethodSAS
	}
	v.mu.Lock()
	if v.Phase != PhaseReady && v.Phase != PhaseRequested {
		phase := v.Phase
		v.mu.Unlock()
		return nil, fmt.Errorf("crypto: verification %s is %s", id, phase)
	}
	if len(v.Methods) > 0 {
		ok := false
		for _, mth := range v.Methods {
			if mth == method {
				ok = true
				break
			}
		}
		if !ok && v.Phase == PhaseReady {
			v.mu.Unlock()
			return nil, fmt.Errorf("crypto: method %s is not in the common set", method)
		}
	}
	v.Phase = PhaseStarted
	v.ChosenMethod = method
	v.touch()
	content := map[string]any{
		"from_device": string(v.OurDevice),
		"method":      method,
	}
	if method == MethodSAS {
		content["hashes"] = []string{"sha256"}
		content["key_agreement_protocols"] = []string{SASKeyAgreement, SASKeyAgreementLegacy}
		content["message_authentication_codes"] = []string{SASMACV2, SASMACLegacy}
		content["short_authentication_string"] = []string{SASMethodDecimal, SASMethodEmoji}
	}
	if v.Transport == TransportToDevice {
		content["transaction_id"] = v.ID
	} else {
		content["m.relates_to"] = v.relates()
	}
	v.StartContent = cloneMap(content)
	v.StartSender = v.OurUser
	v.StartDevice = v.OurDevice
	v.mu.Unlock()
	out := []VerificationMessage{{
		Type:    "m.key.verification.start",
		Sender:  v.OurUser,
		Device:  v.OurDevice,
		RoomID:  v.RoomID,
		Content: content,
	}}
	if method == MethodSAS {
		extra, err := m.maybeStartSAS(v, true)
		if err != nil {
			return out, err
		}
		out = append(out, extra...)
	}
	return out, nil
}

// Cancel marks the transaction cancelled and returns the cancel event.
func (m *VerificationManager) Cancel(id, code, reason string) (VerificationMessage, error) {
	v := m.Get(id)
	if v == nil {
		return VerificationMessage{}, fmt.Errorf("crypto: unknown verification %s", id)
	}
	if code == "" {
		code = CancelUser
	}
	if reason == "" {
		reason = "User cancelled the verification"
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.cancelLocked(code, reason)
	return VerificationMessage{
		Type:    "m.key.verification.cancel",
		Sender:  v.OurUser,
		Device:  v.OurDevice,
		RoomID:  v.RoomID,
		Content: cancelContent(v, code, reason),
	}, nil
}

// Done sends m.key.verification.done after the method succeeded.
func (m *VerificationManager) Done(id string) (VerificationMessage, error) {
	v := m.Get(id)
	if v == nil {
		return VerificationMessage{}, fmt.Errorf("crypto: unknown verification %s", id)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.Phase == PhaseCancelled {
		return VerificationMessage{}, fmt.Errorf("crypto: verification %s is cancelled", id)
	}
	v.sentDone = true
	if v.gotDone {
		v.Phase = PhaseDone
	}
	v.touch()
	return VerificationMessage{
		Type:    "m.key.verification.done",
		Sender:  v.OurUser,
		Device:  v.OurDevice,
		RoomID:  v.RoomID,
		Content: doneContent(v),
	}, nil
}

// MarkDone records that both sides completed when the method finished locally
// and the peer already sent done.
func (m *VerificationManager) MarkDone(id string) {
	v := m.Get(id)
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.gotDone {
		v.Phase = PhaseDone
		v.touch()
	}
}

func sortedKeys(ids []string) string {
	cp := append([]string(nil), ids...)
	sort.Strings(cp)
	return strings.Join(cp, ",")
}
