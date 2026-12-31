package megolm

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/id"
)

// ErrReplay is returned when a message index has already been decrypted.
var ErrReplay = fmt.Errorf("megolm: message index already decrypted")

// ErrUnknownIndex is returned when the session cannot decrypt that index.
var ErrUnknownIndex = fmt.Errorf("megolm: unknown message index")

// OutboundSession is a sender's Megolm group session.
type OutboundSession struct {
	ratchet ratchet
	sign    *crypto.Ed25519Key
}

// NewOutboundSession creates a session with a random ratchet and signing key.
func NewOutboundSession() (*OutboundSession, error) {
	return NewOutboundSessionFrom(rand.Reader)
}

// NewOutboundSessionFrom creates a session using r for key material.
// r must supply 160 bytes: 128 ratchet bytes and a 32-byte Ed25519 seed.
func NewOutboundSessionFrom(r io.Reader) (*OutboundSession, error) {
	var data [ratchetLength]byte
	if _, err := io.ReadFull(r, data[:]); err != nil {
		return nil, err
	}
	seed := make([]byte, 32)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, err
	}
	sign, err := crypto.Ed25519FromPrivate(seed)
	if err != nil {
		return nil, err
	}
	return &OutboundSession{ratchet: newRatchet(data), sign: sign}, nil
}

// ID returns the session identifier: unpadded Base64 of the signing public key.
func (s *OutboundSession) ID() string {
	if s == nil || s.sign == nil {
		return ""
	}
	return id.EncodeUnpadded(s.sign.PublicBytes())
}

// MessageIndex is the index of the next message this session will encrypt.
func (s *OutboundSession) MessageIndex() uint32 {
	if s == nil {
		return 0
	}
	return s.ratchet.counter
}

// SessionKey returns the signed session-sharing key for other participants.
func (s *OutboundSession) SessionKey() (string, error) {
	raw, err := s.sessionKeyBytes()
	if err != nil {
		return "", err
	}
	return id.EncodeUnpadded(raw), nil
}

func (s *OutboundSession) sessionKeyBytes() ([]byte, error) {
	if s == nil || s.sign == nil {
		return nil, fmt.Errorf("megolm: nil outbound session")
	}
	buf := make([]byte, 0, sessionKeyLength)
	buf = append(buf, sessionKeyVersion)
	var idx [4]byte
	binary.BigEndian.PutUint32(idx[:], s.ratchet.counter)
	buf = append(buf, idx[:]...)
	buf = append(buf, s.ratchet.data[:]...)
	buf = append(buf, s.sign.PublicBytes()...)
	sig := s.sign.Sign(buf)
	return append(buf, sig...), nil
}

// Encrypt encrypts plaintext and advances the ratchet.
func (s *OutboundSession) Encrypt(plaintext []byte) ([]byte, error) {
	if s == nil || s.sign == nil {
		return nil, fmt.Errorf("megolm: nil outbound session")
	}
	msg, err := seal(s.ratchet.bytes(), plaintext, s.ratchet.counter, s.sign)
	if err != nil {
		return nil, err
	}
	s.ratchet.advance()
	return msg, nil
}

// InboundSession decrypts messages from one outbound Megolm session.
type InboundSession struct {
	initial ratchet
	current ratchet
	pub     []byte
	seen    map[uint32]struct{}
}

// NewInboundSession verifies a session-sharing key and builds a receiver.
func NewInboundSession(sessionKey string) (*InboundSession, error) {
	raw, err := id.DecodeUnpadded(sessionKey)
	if err != nil {
		return nil, err
	}
	return inboundFromShare(raw)
}

func inboundFromShare(raw []byte) (*InboundSession, error) {
	if len(raw) != sessionKeyLength {
		return nil, fmt.Errorf("megolm: session key length %d", len(raw))
	}
	if raw[0] != sessionKeyVersion {
		return nil, fmt.Errorf("megolm: unsupported session key version %d", raw[0])
	}
	pub := append([]byte(nil), raw[133:165]...)
	if !crypto.VerifyEd25519(pub, raw[:sessionKeySigned], raw[sessionKeySigned:]) {
		return nil, crypto.ErrBadSignature
	}
	return inboundFromParts(raw[1:5], raw[5:133], pub)
}

// ImportInboundSession restores a session from the export format.
func ImportInboundSession(exported string) (*InboundSession, error) {
	raw, err := id.DecodeUnpadded(exported)
	if err != nil {
		return nil, err
	}
	if len(raw) != sessionExportLen {
		return nil, fmt.Errorf("megolm: export length %d", len(raw))
	}
	if raw[0] != sessionExportVer {
		return nil, fmt.Errorf("megolm: unsupported export version %d", raw[0])
	}
	pub := append([]byte(nil), raw[133:165]...)
	return inboundFromParts(raw[1:5], raw[5:133], pub)
}

func inboundFromParts(indexRaw, ratchetRaw, pub []byte) (*InboundSession, error) {
	if len(indexRaw) != 4 || len(ratchetRaw) != ratchetLength || len(pub) != 32 {
		return nil, crypto.ErrBadKey
	}
	var data [ratchetLength]byte
	copy(data[:], ratchetRaw)
	r := newRatchet(data)
	r.counter = binary.BigEndian.Uint32(indexRaw)
	return &InboundSession{
		initial: r.clone(),
		current: r.clone(),
		pub:     pub,
		seen:    map[uint32]struct{}{},
	}, nil
}

// ID returns the session identifier.
func (s *InboundSession) ID() string {
	if s == nil {
		return ""
	}
	return id.EncodeUnpadded(s.pub)
}

// FirstKnownIndex is the earliest index this session can decrypt.
func (s *InboundSession) FirstKnownIndex() uint32 {
	if s == nil {
		return 0
	}
	return s.initial.counter
}

// Export returns the unsigned session-export key at the earliest known index.
func (s *InboundSession) Export() (string, error) {
	if s == nil {
		return "", fmt.Errorf("megolm: nil inbound session")
	}
	buf := make([]byte, 0, sessionExportLen)
	buf = append(buf, sessionExportVer)
	var idx [4]byte
	binary.BigEndian.PutUint32(idx[:], s.initial.counter)
	buf = append(buf, idx[:]...)
	buf = append(buf, s.initial.data[:]...)
	buf = append(buf, s.pub...)
	return id.EncodeUnpadded(buf), nil
}

// Decrypt verifies and decrypts a Megolm message. A repeated index is a replay.
func (s *InboundSession) Decrypt(message []byte) (plaintext []byte, index uint32, err error) {
	if s == nil {
		return nil, 0, fmt.Errorf("megolm: nil inbound session")
	}
	msg, err := openMessage(message)
	if err != nil {
		return nil, 0, err
	}
	if !crypto.VerifyEd25519(s.pub, msg.signed, msg.signature) {
		return nil, 0, crypto.ErrBadSignature
	}
	if _, dup := s.seen[msg.index]; dup {
		return nil, msg.index, ErrReplay
	}
	r, err := s.ratchetFor(msg.index)
	if err != nil {
		return nil, msg.index, err
	}
	pt, err := decryptPayload(r.bytes(), msg)
	if err != nil {
		return nil, msg.index, err
	}
	if msg.index >= s.current.counter {
		next := r.clone()
		next.advance()
		s.current = next
	}
	s.seen[msg.index] = struct{}{}
	return pt, msg.index, nil
}

func (s *InboundSession) ratchetFor(index uint32) (ratchet, error) {
	if index < s.initial.counter {
		return ratchet{}, ErrUnknownIndex
	}
	var r ratchet
	if index >= s.current.counter {
		r = s.current.clone()
	} else {
		r = s.initial.clone()
	}
	if err := r.advanceTo(index); err != nil {
		return ratchet{}, err
	}
	return r, nil
}
