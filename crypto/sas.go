package crypto

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sort"

	"github.com/IMetZach/matcha/id"
)

// SAS algorithm identifiers.
const (
	SASKeyAgreement       = "curve25519-hkdf-sha256"
	SASKeyAgreementLegacy = "curve25519"
	SASMACV2              = "hkdf-hmac-sha256.v2"
	SASMACLegacy          = "hkdf-hmac-sha256"
	SASMethodDecimal      = "decimal"
	SASMethodEmoji        = "emoji"
)

// SASEmoji is one emoji in a SAS display string.
type SASEmoji struct {
	Emoji       string
	Description string
}

// SAS holds the Short Authentication String state for one verification.
type SAS struct {
	Verified     bool
	Decimal      [3]int
	Emoji        []SASEmoji
	HaveSAS      bool
	KeyAgreement string
	Hash         string
	MAC          string
	Methods      []string
	ephemeral    *Curve25519Key
	ourPub       string
	theirPub     string
	commitment   string
	shared       []byte
	startedByUs  bool
	accepted     bool
	ourKeySent   bool
	theirKeySeen bool
	macSent      bool
	theirMACOK   bool
	ourKeys      map[string]string
	theirKeys    map[string]string
}

func (s *SAS) snapshotLocked() *SAS {
	if s == nil {
		return nil
	}
	cp := *s
	cp.ephemeral = nil
	cp.shared = nil
	cp.Emoji = append([]SASEmoji(nil), s.Emoji...)
	cp.Methods = append([]string(nil), s.Methods...)
	return &cp
}

func (m *VerificationManager) maybeStartSAS(v *Verification, startedByUs bool) ([]VerificationMessage, error) {
	if v == nil {
		return nil, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.SAS == nil {
		v.SAS = &SAS{}
	}
	v.SAS.startedByUs = startedByUs
	if startedByUs {
		return nil, nil
	}
	return v.acceptSASLocked()
}

func (v *Verification) sasMsg(typ string, content map[string]any) VerificationMessage {
	if content == nil {
		content = map[string]any{}
	}
	if v.Transport == TransportToDevice {
		content["transaction_id"] = v.ID
	} else {
		content["m.relates_to"] = v.relates()
	}
	return VerificationMessage{
		Type:    typ,
		Sender:  v.OurUser,
		Device:  v.OurDevice,
		RoomID:  v.RoomID,
		Content: content,
	}
}

func (v *Verification) cancelSASLocked(code, reason string) []VerificationMessage {
	v.cancelLocked(code, reason)
	return []VerificationMessage{v.sasMsg("m.key.verification.cancel", map[string]any{
		"code":   code,
		"reason": reason,
	})}
}

func chooseFirst(offered []string, prefer ...string) string {
	have := map[string]bool{}
	for _, s := range offered {
		have[s] = true
	}
	for _, p := range prefer {
		if have[p] {
			return p
		}
	}
	return ""
}

func (v *Verification) acceptSASLocked() ([]VerificationMessage, error) {
	start := v.StartContent
	if start == nil {
		return v.cancelSASLocked(CancelInvalidMessage, "Missing SAS start"), nil
	}
	hashes := stringSlice(start["hashes"])
	kas := stringSlice(start["key_agreement_protocols"])
	macs := stringSlice(start["message_authentication_codes"])
	sasMethods := stringSlice(start["short_authentication_string"])
	hash := chooseFirst(hashes, "sha256")
	ka := chooseFirst(kas, SASKeyAgreement, SASKeyAgreementLegacy)
	mac := chooseFirst(macs, SASMACV2, SASMACLegacy)
	methods := intersect([]string{SASMethodDecimal, SASMethodEmoji}, sasMethods)
	if hash == "" || ka == "" || mac == "" || len(methods) == 0 {
		return v.cancelSASLocked(CancelUnknownMethod, "No shared SAS algorithms"), nil
	}
	eph, err := GenerateCurve25519()
	if err != nil {
		return nil, err
	}
	v.SAS.ephemeral = eph
	v.SAS.ourPub = eph.PublicBase64()
	v.SAS.Hash = hash
	v.SAS.KeyAgreement = ka
	v.SAS.MAC = mac
	v.SAS.Methods = methods
	v.SAS.accepted = true
	commit, err := sasCommitment(v.SAS.ourPub, start)
	if err != nil {
		return nil, err
	}
	v.SAS.commitment = commit
	v.touch()
	return []VerificationMessage{v.sasMsg("m.key.verification.accept", map[string]any{
		"commitment":                  commit,
		"hash":                        hash,
		"key_agreement_protocol":      ka,
		"message_authentication_code": mac,
		"short_authentication_string": methods,
	})}, nil
}

func sasCommitment(pub string, start map[string]any) (string, error) {
	canon, err := CanonicalJSON(start)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(pub), canon...))
	return id.EncodeUnpadded(sum[:]), nil
}

func (m *VerificationManager) handleSAS(v *Verification, ourUser id.UserID, ourDevice id.DeviceID, msg VerificationMessage) ([]VerificationMessage, error) {
	_ = ourUser
	_ = ourDevice
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.Phase != PhaseStarted || v.ChosenMethod != MethodSAS {
		return v.cancelSASLocked(CancelUnexpectedMessage, "Unexpected SAS message"), nil
	}
	if v.SAS == nil {
		v.SAS = &SAS{}
	}
	switch msg.Type {
	case "m.key.verification.accept":
		return v.handleSASAcceptLocked(msg)
	case "m.key.verification.key":
		return v.handleSASKeyLocked(msg)
	case "m.key.verification.mac":
		return v.handleSASMACLocked(msg)
	}
	return nil, nil
}

func (v *Verification) handleSASAcceptLocked(msg VerificationMessage) ([]VerificationMessage, error) {
	if !v.SAS.startedByUs || v.SAS.accepted {
		return v.cancelSASLocked(CancelUnexpectedMessage, "Unexpected SAS accept"), nil
	}
	ka := contentString(msg.Content, "key_agreement_protocol")
	hash := contentString(msg.Content, "hash")
	mac := contentString(msg.Content, "message_authentication_code")
	methods := stringSlice(msg.Content["short_authentication_string"])
	commit := contentString(msg.Content, "commitment")
	if ka == "" || hash != "sha256" || mac == "" || commit == "" || len(methods) == 0 {
		return v.cancelSASLocked(CancelInvalidMessage, "Invalid SAS accept"), nil
	}
	if ka != SASKeyAgreement && ka != SASKeyAgreementLegacy {
		return v.cancelSASLocked(CancelUnknownMethod, "Unsupported key agreement"), nil
	}
	if mac != SASMACV2 && mac != SASMACLegacy {
		return v.cancelSASLocked(CancelUnknownMethod, "Unsupported MAC"), nil
	}
	eph, err := GenerateCurve25519()
	if err != nil {
		return nil, err
	}
	v.SAS.ephemeral = eph
	v.SAS.ourPub = eph.PublicBase64()
	v.SAS.KeyAgreement = ka
	v.SAS.Hash = hash
	v.SAS.MAC = mac
	v.SAS.Methods = methods
	v.SAS.commitment = commit
	v.SAS.accepted = true
	v.SAS.ourKeySent = true
	v.touch()
	return []VerificationMessage{v.sasMsg("m.key.verification.key", map[string]any{
		"key": v.SAS.ourPub,
	})}, nil
}

func (v *Verification) handleSASKeyLocked(msg VerificationMessage) ([]VerificationMessage, error) {
	their := contentString(msg.Content, "key")
	if their == "" {
		return v.cancelSASLocked(CancelInvalidMessage, "Missing SAS key"), nil
	}
	if _, err := DecodeCurve25519Public(their); err != nil {
		return v.cancelSASLocked(CancelInvalidMessage, "Invalid SAS key"), nil
	}
	var out []VerificationMessage
	if !v.SAS.startedByUs {
		if !v.SAS.accepted {
			return v.cancelSASLocked(CancelUnexpectedMessage, "SAS key before accept"), nil
		}
		v.SAS.theirPub = their
		v.SAS.theirKeySeen = true
		if !v.SAS.ourKeySent {
			v.SAS.ourKeySent = true
			out = append(out, v.sasMsg("m.key.verification.key", map[string]any{"key": v.SAS.ourPub}))
		}
	} else {
		if !v.SAS.ourKeySent {
			return v.cancelSASLocked(CancelUnexpectedMessage, "SAS key before our key"), nil
		}
		want, err := sasCommitment(their, v.StartContent)
		if err != nil {
			return nil, err
		}
		if want != v.SAS.commitment {
			return v.cancelSASLocked(CancelMismatchedCommit, "SAS commitment did not match"), nil
		}
		v.SAS.theirPub = their
		v.SAS.theirKeySeen = true
	}
	if err := v.deriveSASLocked(); err != nil {
		return v.cancelSASLocked(CancelInvalidMessage, "SAS key agreement failed"), nil
	}
	v.touch()
	return out, nil
}

func (v *Verification) deriveSASLocked() error {
	if v.SAS.ephemeral == nil || v.SAS.theirPub == "" || v.SAS.ourPub == "" {
		return fmt.Errorf("crypto: SAS keys incomplete")
	}
	their, err := DecodeCurve25519Public(v.SAS.theirPub)
	if err != nil {
		return err
	}
	secret, err := v.SAS.ephemeral.ECDH(their)
	if err != nil {
		return err
	}
	info := sasInfo(v)
	n := 6
	if contains(v.SAS.Methods, SASMethodDecimal) {
		n = 5
		if contains(v.SAS.Methods, SASMethodEmoji) {
			n = 6
		}
	}
	// Decimal needs 5 bytes; emoji needs 6. Generate 6 and use prefixes.
	bytes, err := HKDFSHA256(secret, nil, []byte(info), 6)
	if err != nil {
		return err
	}
	_ = n
	v.SAS.shared = secret
	if contains(v.SAS.Methods, SASMethodDecimal) {
		v.SAS.Decimal = sasDecimal(bytes[:5])
	}
	if contains(v.SAS.Methods, SASMethodEmoji) {
		v.SAS.Emoji = sasEmoji(bytes[:6])
	}
	v.SAS.HaveSAS = true
	return nil
}

func sasInfo(v *Verification) string {
	startUser, startDev, startKey := string(v.StartSender), string(v.StartDevice), ""
	acceptUser, acceptDev, acceptKey := "", "", ""
	if v.SAS.startedByUs {
		startKey = v.SAS.ourPub
		acceptUser, acceptDev, acceptKey = string(v.OtherUser), string(v.OtherDevice), v.SAS.theirPub
	} else {
		startKey = v.SAS.theirPub
		acceptUser, acceptDev, acceptKey = string(v.OurUser), string(v.OurDevice), v.SAS.ourPub
		startUser, startDev = string(v.OtherUser), string(v.OtherDevice)
	}
	if v.SAS.KeyAgreement == SASKeyAgreement {
		return "MATRIX_KEY_VERIFICATION_SAS|" +
			startUser + "|" + startDev + "|" + startKey + "|" +
			acceptUser + "|" + acceptDev + "|" + acceptKey + "|" +
			v.ID
	}
	return "MATRIX_KEY_VERIFICATION_SAS" +
		startUser + startDev + acceptUser + acceptDev + v.ID
}

func sasDecimal(b []byte) [3]int {
	return [3]int{
		(int(b[0])<<5 | int(b[1])>>3) + 1000,
		((int(b[1])&0x7)<<10 | int(b[2])<<2 | int(b[3])>>6) + 1000,
		((int(b[3])&0x3F)<<7 | int(b[4])>>1) + 1000,
	}
}

func sasEmoji(b []byte) []SASEmoji {
	bits := uint64(b[0])<<40 | uint64(b[1])<<32 | uint64(b[2])<<24 | uint64(b[3])<<16 | uint64(b[4])<<8 | uint64(b[5])
	out := make([]SASEmoji, 7)
	for i := 0; i < 7; i++ {
		shift := 42 - 6*(i+1)
		idx := int((bits >> shift) & 0x3f)
		out[i] = sasEmojiTable[idx]
	}
	return out
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// SetSASKeys records the keys each side will MAC.
func (m *VerificationManager) SetSASKeys(txnID string, ours, theirs map[string]string) {
	v := m.Get(txnID)
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.SAS == nil {
		v.SAS = &SAS{}
	}
	v.SAS.ourKeys = cloneStringMap(ours)
	v.SAS.theirKeys = cloneStringMap(theirs)
}

func cloneStringMap(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		out[k] = v
	}
	return out
}

// ConfirmSAS sends our MAC after the user accepts the SAS.
func (m *VerificationManager) ConfirmSAS(txnID string) ([]VerificationMessage, error) {
	v := m.Get(txnID)
	if v == nil {
		return nil, fmt.Errorf("crypto: unknown verification %s", txnID)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.SAS == nil || !v.SAS.HaveSAS {
		return nil, fmt.Errorf("crypto: SAS is not ready")
	}
	if len(v.SAS.ourKeys) == 0 {
		return nil, fmt.Errorf("crypto: SAS keys are not set")
	}
	macs, keysMAC, err := v.computeMACLocked(v.OurUser, v.OurDevice, v.OtherUser, v.OtherDevice, v.SAS.ourKeys)
	if err != nil {
		return nil, err
	}
	v.SAS.macSent = true
	v.touch()
	out := []VerificationMessage{v.sasMsg("m.key.verification.mac", map[string]any{
		"mac":  macs,
		"keys": keysMAC,
	})}
	if v.SAS.theirMACOK {
		v.SAS.Verified = true
		v.sentDone = true
		if v.gotDone {
			v.Phase = PhaseDone
		}
		out = append(out, v.sasMsg("m.key.verification.done", map[string]any{}))
	}
	return out, nil
}

func (v *Verification) handleSASMACLocked(msg VerificationMessage) ([]VerificationMessage, error) {
	if v.SAS == nil || !v.SAS.HaveSAS {
		return v.cancelSASLocked(CancelUnexpectedMessage, "MAC before SAS"), nil
	}
	rawMAC := macMap(msg.Content["mac"])
	if rawMAC == nil {
		return v.cancelSASLocked(CancelInvalidMessage, "Missing MAC map"), nil
	}
	theirKeys := map[string]string{}
	for kid := range rawMAC {
		if v.SAS.theirKeys[kid] == "" {
			return v.cancelSASLocked(CancelKeyMismatch, "Unknown SAS key "+kid), nil
		}
		theirKeys[kid] = v.SAS.theirKeys[kid]
	}
	want, keysMAC, err := v.computeMACLocked(v.OtherUser, v.OtherDevice, v.OurUser, v.OurDevice, theirKeys)
	if err != nil {
		return nil, err
	}
	gotKeys := contentString(msg.Content, "keys")
	if gotKeys != keysMAC {
		return v.cancelSASLocked(CancelKeyMismatch, "SAS key list MAC mismatch"), nil
	}
	for kid, got := range rawMAC {
		if got != want[kid] {
			return v.cancelSASLocked(CancelKeyMismatch, "SAS key MAC mismatch"), nil
		}
	}
	v.SAS.theirMACOK = true
	v.touch()
	if v.SAS.macSent {
		v.SAS.Verified = true
		var out []VerificationMessage
		if !v.sentDone {
			v.sentDone = true
			if v.gotDone {
				v.Phase = PhaseDone
			}
			out = append(out, v.sasMsg("m.key.verification.done", map[string]any{}))
		}
		return out, nil
	}
	return nil, nil
}

func (v *Verification) computeMACLocked(senderUser id.UserID, senderDev id.DeviceID, recvUser id.UserID, recvDev id.DeviceID, keys map[string]string) (map[string]string, string, error) {
	out := map[string]string{}
	ids := make([]string, 0, len(keys))
	for kid, pub := range keys {
		mac, err := sasMAC(v.SAS.shared, v.SAS.MAC, string(senderUser), string(senderDev), string(recvUser), string(recvDev), v.ID, kid, pub)
		if err != nil {
			return nil, "", err
		}
		out[kid] = mac
		ids = append(ids, kid)
	}
	sort.Strings(ids)
	list := ""
	for i, kid := range ids {
		if i > 0 {
			list += ","
		}
		list += kid
	}
	keysMAC, err := sasMAC(v.SAS.shared, v.SAS.MAC, string(senderUser), string(senderDev), string(recvUser), string(recvDev), v.ID, "KEY_IDS", list)
	if err != nil {
		return nil, "", err
	}
	return out, keysMAC, nil
}

func macMap(v any) map[string]string {
	switch m := v.(type) {
	case map[string]string:
		return m
	case map[string]any:
		out := make(map[string]string, len(m))
		for k, val := range m {
			s, _ := val.(string)
			out[k] = s
		}
		return out
	default:
		return nil
	}
}

func sasMAC(shared []byte, method, senderUser, senderDev, recvUser, recvDev, txn, keyID, message string) (string, error) {
	info := "MATRIX_KEY_VERIFICATION_MAC" + senderUser + senderDev + recvUser + recvDev + txn + keyID
	macKey, err := HKDFSHA256(shared, nil, []byte(info), 32)
	if err != nil {
		return "", err
	}
	mac := HMACSHA256(macKey, []byte(message))
	if method == SASMACLegacy {
		return olmBrokenMACBase64(mac), nil
	}
	return id.EncodeUnpadded(mac), nil
}

// olmBrokenMACBase64 reproduces libolm's in-place base64 bug used by
// the deprecated hkdf-hmac-sha256 MAC method. Attribution: libolm
// encode_base64 (Apache-2.0) called with the same buffer as input and output.
func olmBrokenMACBase64(mac []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	n := len(mac)
	outLen := base64.RawStdEncoding.EncodedLen(n)
	buf := make([]byte, outLen)
	copy(buf, mac)
	pos := 0
	out := 0
	end := (n / 3) * 3
	for pos != end {
		value := uint(buf[pos])
		value <<= 8
		value |= uint(buf[pos+1])
		value <<= 8
		value |= uint(buf[pos+2])
		pos += 3
		buf[out+3] = alphabet[value&0x3f]
		value >>= 6
		buf[out+2] = alphabet[value&0x3f]
		value >>= 6
		buf[out+1] = alphabet[value&0x3f]
		value >>= 6
		buf[out] = alphabet[value]
		out += 4
	}
	remain := n - pos
	if remain != 0 {
		value := uint(buf[pos])
		if remain == 2 {
			value <<= 8
			value |= uint(buf[pos+1])
			value <<= 2
			buf[out+2] = alphabet[value&0x3f]
			value >>= 6
		} else {
			value <<= 4
		}
		buf[out+1] = alphabet[value&0x3f]
		value >>= 6
		buf[out] = alphabet[value]
	}
	return string(buf[:outLen])
}
