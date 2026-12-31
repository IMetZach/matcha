package megolm

import (
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/id"
)

type pickledOutbound struct {
	Ratchet string `json:"ratchet"`
	Index   uint32 `json:"index"`
	Seed    string `json:"seed"`
}

type pickledInbound struct {
	Initial string   `json:"initial"`
	Current string   `json:"current"`
	First   uint32   `json:"first"`
	Index   uint32   `json:"index"`
	Pub     string   `json:"pub"`
	Seen    []uint32 `json:"seen,omitempty"`
}

// Pickle serializes the outbound session. An empty key writes an unencrypted pickle.
func (s *OutboundSession) Pickle(key []byte) ([]byte, error) {
	if s == nil || s.sign == nil {
		return nil, fmt.Errorf("megolm: nil outbound session")
	}
	raw, err := json.Marshal(pickledOutbound{
		Ratchet: id.EncodeUnpadded(s.ratchet.bytes()),
		Index:   s.ratchet.counter,
		Seed:    id.EncodeUnpadded(s.sign.Seed()),
	})
	if err != nil {
		return nil, err
	}
	return crypto.SealPickle(key, raw)
}

// UnpickleOutbound restores an outbound session from Pickle.
func UnpickleOutbound(key, pickle []byte) (*OutboundSession, error) {
	raw, err := crypto.OpenPickle(key, pickle)
	if err != nil {
		return nil, err
	}
	var snap pickledOutbound
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, crypto.ErrBadPickle
	}
	data, err := decodeFixed(snap.Ratchet, ratchetLength)
	if err != nil {
		return nil, err
	}
	seed, err := decodeFixed(snap.Seed, 32)
	if err != nil {
		return nil, err
	}
	sign, err := crypto.Ed25519FromPrivate(seed)
	if err != nil {
		return nil, err
	}
	var rdata [ratchetLength]byte
	copy(rdata[:], data)
	r := newRatchet(rdata)
	r.counter = snap.Index
	return &OutboundSession{ratchet: r, sign: sign}, nil
}

// Pickle serializes the inbound session. An empty key writes an unencrypted pickle.
func (s *InboundSession) Pickle(key []byte) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("megolm: nil inbound session")
	}
	seen := make([]uint32, 0, len(s.seen))
	for idx := range s.seen {
		seen = append(seen, idx)
	}
	raw, err := json.Marshal(pickledInbound{
		Initial: id.EncodeUnpadded(s.initial.bytes()),
		Current: id.EncodeUnpadded(s.current.bytes()),
		First:   s.initial.counter,
		Index:   s.current.counter,
		Pub:     id.EncodeUnpadded(s.pub),
		Seen:    seen,
	})
	if err != nil {
		return nil, err
	}
	return crypto.SealPickle(key, raw)
}

// UnpickleInbound restores an inbound session from Pickle.
func UnpickleInbound(key, pickle []byte) (*InboundSession, error) {
	raw, err := crypto.OpenPickle(key, pickle)
	if err != nil {
		return nil, err
	}
	var snap pickledInbound
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, crypto.ErrBadPickle
	}
	initial, err := decodeFixed(snap.Initial, ratchetLength)
	if err != nil {
		return nil, err
	}
	current, err := decodeFixed(snap.Current, ratchetLength)
	if err != nil {
		return nil, err
	}
	pub, err := decodeFixed(snap.Pub, 32)
	if err != nil {
		return nil, err
	}
	var idata, cdata [ratchetLength]byte
	copy(idata[:], initial)
	copy(cdata[:], current)
	in := newRatchet(idata)
	in.counter = snap.First
	cur := newRatchet(cdata)
	cur.counter = snap.Index
	seen := map[uint32]struct{}{}
	for _, idx := range snap.Seen {
		seen[idx] = struct{}{}
	}
	return &InboundSession{initial: in, current: cur, pub: pub, seen: seen}, nil
}

func decodeFixed(s string, n int) ([]byte, error) {
	b, err := id.DecodeUnpadded(s)
	if err != nil || len(b) != n {
		return nil, crypto.ErrBadPickle
	}
	return b, nil
}
