package olm

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/id"
)

// Session is an Olm v1 session.
type Session struct {
	rand io.Reader

	root []byte

	sender   *senderChain
	receiver []receiverChain

	received bool

	ourIdentity   []byte
	theirIdentity []byte
	ourBase       []byte
	theirBase     []byte
	theirOneTime  []byte

	// inbound is true when this session was created from a pre-key message.
	inbound bool
}

// NewOutboundSession creates Alice's session to Bob from Bob's identity and
// one-time (or fallback) public keys.
func NewOutboundSession(account *crypto.Account, theirIdentity, theirOneTime []byte) (*Session, error) {
	return NewOutboundSessionFrom(rand.Reader, account, theirIdentity, theirOneTime)
}

// NewOutboundSessionFrom is NewOutboundSession with an explicit RNG.
func NewOutboundSessionFrom(r io.Reader, account *crypto.Account, theirIdentity, theirOneTime []byte) (*Session, error) {
	if account == nil {
		return nil, fmt.Errorf("olm: account required")
	}
	if len(theirIdentity) != crypto.KeySize || len(theirOneTime) != crypto.KeySize {
		return nil, crypto.ErrBadKey
	}
	base, err := crypto.GenerateCurve25519From(r)
	if err != nil {
		return nil, err
	}
	ratchet, err := crypto.GenerateCurve25519From(r)
	if err != nil {
		return nil, err
	}
	ia := account.Curve25519Private()
	secret, err := tripleDHAlice(ia, base, theirIdentity, theirOneTime)
	if err != nil {
		return nil, err
	}
	root, ck, err := kdfRoot(secret)
	if err != nil {
		return nil, err
	}
	return &Session{
		rand:          r,
		root:          root,
		sender:        &senderChain{ratchet: ratchet, chain: chain{key: ck, index: 0}},
		ourIdentity:   account.Curve25519Public(),
		theirIdentity: cloneBytes(theirIdentity),
		ourBase:       base.PublicBytes(),
		theirOneTime:  cloneBytes(theirOneTime),
	}, nil
}

// NewInboundSession creates Bob's session from a pre-key message and decrypts
// the embedded payload. The one-time key is not discarded until decrypt
// succeeds; the caller should call Account.RemoveOneTimeKey afterwards for
// a one-time (not fallback) key.
func NewInboundSession(account *crypto.Account, msg Message) (*Session, []byte, error) {
	if msg.Type != MessageTypePreKey {
		return nil, nil, fmt.Errorf("olm: inbound session requires a pre-key message")
	}
	pre, err := decodePreKey(msg.Body)
	if err != nil {
		return nil, nil, err
	}
	otk, ok := account.PrivateKeyFor(pre.oneTimeKey)
	if !ok {
		return nil, nil, crypto.ErrUnknownOneTimeKey
	}
	ib := account.Curve25519Private()
	secret, err := tripleDHBob(ib, otk, pre.identityKey, pre.baseKey)
	if err != nil {
		return nil, nil, err
	}
	root, ck, err := kdfRoot(secret)
	if err != nil {
		return nil, nil, err
	}
	inner, err := decodeNormal(pre.message)
	if err != nil {
		return nil, nil, err
	}
	s := &Session{
		rand:          rand.Reader,
		root:          root,
		ourIdentity:   account.Curve25519Public(),
		theirIdentity: cloneBytes(pre.identityKey),
		theirBase:     cloneBytes(pre.baseKey),
		theirOneTime:  cloneBytes(pre.oneTimeKey),
		inbound:       true,
		receiver: []receiverChain{{
			ratchet: cloneBytes(inner.ratchetKey),
			chain:   chain{key: ck, index: 0},
		}},
	}
	pt, err := decryptOnChain(&s.receiver[0], inner)
	if err != nil {
		return nil, nil, err
	}
	s.received = true
	return s, pt, nil
}

// MatchesInbound reports whether msg is a pre-key message for this session.
func (s *Session) MatchesInbound(msg Message) bool {
	if s == nil || msg.Type != MessageTypePreKey {
		return false
	}
	pre, err := decodePreKey(msg.Body)
	if err != nil {
		return false
	}
	return bytesEqual(pre.identityKey, s.theirIdentity) &&
		bytesEqual(pre.baseKey, s.theirBase) &&
		bytesEqual(pre.oneTimeKey, s.theirOneTime)
}

// HasReceivedMessage reports whether a message has been decrypted.
func (s *Session) HasReceivedMessage() bool {
	return s != nil && s.received
}

// ID returns a stable session identifier shared by both sides.
func (s *Session) ID() string {
	h := sha256.New()
	a, b := s.ourIdentity, s.theirIdentity
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	_, _ = h.Write(a)
	_, _ = h.Write(b)
	base := s.ourBase
	if len(base) == 0 {
		base = s.theirBase
	}
	_, _ = h.Write(base)
	_, _ = h.Write(s.theirOneTime)
	return id.EncodeUnpadded(h.Sum(nil))
}

// TheirIdentityKey returns the remote Curve25519 identity key.
func (s *Session) TheirIdentityKey() []byte {
	return cloneBytes(s.theirIdentity)
}

// TheirOneTimeKey returns the one-time or fallback public key used to
// create this inbound session.
func (s *Session) TheirOneTimeKey() []byte {
	return cloneBytes(s.theirOneTime)
}

// Encrypt encrypts plaintext. Until a message has been received the result
// is a pre-key message.
func (s *Session) Encrypt(plaintext []byte) (Message, error) {
	if err := s.ensureSender(); err != nil {
		return Message{}, err
	}
	mk := s.sender.chain.messageKey()
	idx := s.sender.chain.index
	body, err := seal(mk, s.sender.ratchet.PublicBytes(), idx, plaintext)
	if err != nil {
		return Message{}, err
	}
	s.sender.chain.advance()
	if s.received {
		return Message{Type: MessageTypeNormal, Body: body}, nil
	}
	pre := encodePreKey(preKeyPayload{
		oneTimeKey:  s.theirOneTime,
		baseKey:     s.ourBase,
		identityKey: s.ourIdentity,
		message:     body,
	})
	return Message{Type: MessageTypePreKey, Body: pre}, nil
}

// Decrypt decrypts a pre-key or normal message.
func (s *Session) Decrypt(msg Message) ([]byte, error) {
	var raw []byte
	switch msg.Type {
	case MessageTypePreKey:
		pre, err := decodePreKey(msg.Body)
		if err != nil {
			return nil, err
		}
		if !bytesEqual(pre.identityKey, s.theirIdentity) {
			return nil, fmt.Errorf("olm: identity key mismatch")
		}
		raw = pre.message
	case MessageTypeNormal:
		raw = msg.Body
	default:
		return nil, fmt.Errorf("olm: unknown message type %d", msg.Type)
	}
	p, err := decodeNormal(raw)
	if err != nil {
		return nil, err
	}
	if i := findReceiver(s.receiver, p.ratchetKey); i >= 0 {
		pt, err := decryptOnChain(&s.receiver[i], p)
		if err != nil {
			return nil, err
		}
		s.received = true
		return pt, nil
	}
	if s.sender == nil {
		return nil, fmt.Errorf("olm: unknown ratchet key")
	}
	secret, err := s.sender.ratchet.ECDH(p.ratchetKey)
	if err != nil {
		return nil, err
	}
	nextRoot, ck, err := kdfRatchet(s.root, secret)
	if err != nil {
		return nil, err
	}
	rc := receiverChain{
		ratchet: cloneBytes(p.ratchetKey),
		chain:   chain{key: ck, index: 0},
	}
	pt, err := decryptOnChain(&rc, p)
	if err != nil {
		return nil, err
	}
	s.root = nextRoot
	s.receiver = append([]receiverChain{rc}, s.receiver...)
	if len(s.receiver) > maxRecvChains {
		s.receiver = s.receiver[:maxRecvChains]
	}
	s.sender = nil
	s.received = true
	return pt, nil
}

func (s *Session) ensureSender() error {
	if s.sender != nil {
		return nil
	}
	if len(s.receiver) == 0 {
		return fmt.Errorf("olm: no ratchet state")
	}
	r := s.rand
	if r == nil {
		r = rand.Reader
	}
	ratchet, err := crypto.GenerateCurve25519From(r)
	if err != nil {
		return err
	}
	secret, err := ratchet.ECDH(s.receiver[0].ratchet)
	if err != nil {
		return err
	}
	nextRoot, ck, err := kdfRatchet(s.root, secret)
	if err != nil {
		return err
	}
	s.root = nextRoot
	s.sender = &senderChain{ratchet: ratchet, chain: chain{key: ck, index: 0}}
	return nil
}

// RatchetPublic is the current sender ratchet public key, if any.
func (s *Session) RatchetPublic() []byte {
	if s.sender == nil {
		return nil
	}
	return s.sender.ratchet.PublicBytes()
}
