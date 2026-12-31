package olm

import (
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/id"
)

type pickledChain struct {
	Key   string `json:"key"`
	Index uint64 `json:"index"`
}

type pickledSkipped struct {
	Ratchet string `json:"ratchet"`
	Index   uint64 `json:"index"`
	Key     string `json:"key"`
}

type pickledReceiver struct {
	Ratchet string           `json:"ratchet"`
	Chain   pickledChain     `json:"chain"`
	Skipped []pickledSkipped `json:"skipped,omitempty"`
}

type pickledSender struct {
	Ratchet string       `json:"ratchet"`
	Chain   pickledChain `json:"chain"`
}

type pickledSession struct {
	Root          string            `json:"root"`
	Sender        *pickledSender    `json:"sender,omitempty"`
	Receiver      []pickledReceiver `json:"receiver,omitempty"`
	Received      bool              `json:"received"`
	OurIdentity   string            `json:"our_identity"`
	TheirIdentity string            `json:"their_identity"`
	OurBase       string            `json:"our_base,omitempty"`
	TheirBase     string            `json:"their_base,omitempty"`
	TheirOneTime  string            `json:"their_one_time,omitempty"`
	Inbound       bool              `json:"inbound"`
}

// Pickle serializes the session. An empty key writes an unencrypted pickle.
func (s *Session) Pickle(key []byte) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("olm: nil session")
	}
	snap := pickledSession{
		Root:          id.EncodeUnpadded(s.root),
		Received:      s.received,
		OurIdentity:   id.EncodeUnpadded(s.ourIdentity),
		TheirIdentity: id.EncodeUnpadded(s.theirIdentity),
		OurBase:       id.EncodeUnpadded(s.ourBase),
		TheirBase:     id.EncodeUnpadded(s.theirBase),
		TheirOneTime:  id.EncodeUnpadded(s.theirOneTime),
		Inbound:       s.inbound,
	}
	if s.sender != nil {
		snap.Sender = &pickledSender{
			Ratchet: id.EncodeUnpadded(s.sender.ratchet.PrivateBytes()),
			Chain: pickledChain{
				Key:   id.EncodeUnpadded(s.sender.chain.key),
				Index: s.sender.chain.index,
			},
		}
	}
	for _, rc := range s.receiver {
		pr := pickledReceiver{
			Ratchet: id.EncodeUnpadded(rc.ratchet),
			Chain: pickledChain{
				Key:   id.EncodeUnpadded(rc.chain.key),
				Index: rc.chain.index,
			},
		}
		for _, sk := range rc.skipped {
			pr.Skipped = append(pr.Skipped, pickledSkipped{
				Ratchet: id.EncodeUnpadded(sk.ratchet),
				Index:   sk.index,
				Key:     id.EncodeUnpadded(sk.key),
			})
		}
		snap.Receiver = append(snap.Receiver, pr)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	return crypto.SealPickle(key, raw)
}

// UnpickleSession restores a session from Pickle.
func UnpickleSession(key, pickle []byte) (*Session, error) {
	raw, err := crypto.OpenPickle(key, pickle)
	if err != nil {
		return nil, err
	}
	var snap pickledSession
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, crypto.ErrBadPickle
	}
	root, err := decodePickleBytes(snap.Root, crypto.KeySize)
	if err != nil {
		return nil, err
	}
	ourID, err := decodePickleBytes(snap.OurIdentity, crypto.KeySize)
	if err != nil {
		return nil, err
	}
	theirID, err := decodePickleBytes(snap.TheirIdentity, crypto.KeySize)
	if err != nil {
		return nil, err
	}
	s := &Session{
		root:          root,
		received:      snap.Received,
		ourIdentity:   ourID,
		theirIdentity: theirID,
		inbound:       snap.Inbound,
	}
	if snap.OurBase != "" {
		s.ourBase, err = decodePickleBytes(snap.OurBase, crypto.KeySize)
		if err != nil {
			return nil, err
		}
	}
	if snap.TheirBase != "" {
		s.theirBase, err = decodePickleBytes(snap.TheirBase, crypto.KeySize)
		if err != nil {
			return nil, err
		}
	}
	if snap.TheirOneTime != "" {
		s.theirOneTime, err = decodePickleBytes(snap.TheirOneTime, crypto.KeySize)
		if err != nil {
			return nil, err
		}
	}
	if snap.Sender != nil {
		priv, err := decodePickleBytes(snap.Sender.Ratchet, crypto.KeySize)
		if err != nil {
			return nil, err
		}
		ratchet, err := crypto.Curve25519FromPrivate(priv)
		if err != nil {
			return nil, err
		}
		ck, err := decodePickleBytes(snap.Sender.Chain.Key, crypto.KeySize)
		if err != nil {
			return nil, err
		}
		s.sender = &senderChain{
			ratchet: ratchet,
			chain:   chain{key: ck, index: snap.Sender.Chain.Index},
		}
	}
	for _, pr := range snap.Receiver {
		ratchet, err := decodePickleBytes(pr.Ratchet, crypto.KeySize)
		if err != nil {
			return nil, err
		}
		ck, err := decodePickleBytes(pr.Chain.Key, crypto.KeySize)
		if err != nil {
			return nil, err
		}
		rc := receiverChain{
			ratchet: ratchet,
			chain:   chain{key: ck, index: pr.Chain.Index},
		}
		for _, sk := range pr.Skipped {
			r, err := decodePickleBytes(sk.Ratchet, crypto.KeySize)
			if err != nil {
				return nil, err
			}
			mk, err := decodePickleBytes(sk.Key, crypto.KeySize)
			if err != nil {
				return nil, err
			}
			rc.skipped = append(rc.skipped, skippedKey{ratchet: r, index: sk.Index, key: mk})
		}
		s.receiver = append(s.receiver, rc)
	}
	return s, nil
}

func decodePickleBytes(s string, n int) ([]byte, error) {
	b, err := id.DecodeUnpadded(s)
	if err != nil || len(b) != n {
		return nil, crypto.ErrBadPickle
	}
	return b, nil
}
