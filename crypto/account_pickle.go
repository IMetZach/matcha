package crypto

import (
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/id"
)

type pickledKey struct {
	ID        string `json:"id"`
	Private   string `json:"private"`
	Published bool   `json:"published"`
	Fallback  bool   `json:"fallback,omitempty"`
}

type pickledAccount struct {
	Ed25519Seed  string       `json:"ed25519_seed"`
	Curve25519   string       `json:"curve25519"`
	NextID       uint32       `json:"next_id"`
	OneTime      []pickledKey `json:"one_time,omitempty"`
	Fallback     *pickledKey  `json:"fallback,omitempty"`
	PrevFallback *pickledKey  `json:"prev_fallback,omitempty"`
}

// Pickle serializes the account. An empty key writes an unencrypted pickle.
func (a *Account) Pickle(key []byte) ([]byte, error) {
	if a == nil {
		return nil, fmt.Errorf("crypto: nil account")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	snap := pickledAccount{
		Ed25519Seed: id.EncodeUnpadded(a.ed.Seed()),
		Curve25519:  id.EncodeUnpadded(a.curve.PrivateBytes()),
		NextID:      a.nextID,
	}
	for _, sk := range a.oneTime {
		snap.OneTime = append(snap.OneTime, pickleStoredKey(sk))
	}
	if a.fallback != nil {
		k := pickleStoredKey(a.fallback)
		snap.Fallback = &k
	}
	if a.prevFallback != nil {
		k := pickleStoredKey(a.prevFallback)
		snap.PrevFallback = &k
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	return SealPickle(key, raw)
}

func pickleStoredKey(sk *storedKey) pickledKey {
	return pickledKey{
		ID:        sk.id,
		Private:   id.EncodeUnpadded(sk.key.PrivateBytes()),
		Published: sk.published,
		Fallback:  sk.fallback,
	}
}

// UnpickleAccount restores an account from Pickle.
func UnpickleAccount(key, pickle []byte) (*Account, error) {
	raw, err := OpenPickle(key, pickle)
	if err != nil {
		return nil, err
	}
	var snap pickledAccount
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, ErrBadPickle
	}
	seed, err := id.DecodeUnpadded(snap.Ed25519Seed)
	if err != nil {
		return nil, ErrBadPickle
	}
	ed, err := Ed25519FromPrivate(seed)
	if err != nil {
		return nil, err
	}
	curvePriv, err := id.DecodeUnpadded(snap.Curve25519)
	if err != nil {
		return nil, ErrBadPickle
	}
	curve, err := Curve25519FromPrivate(curvePriv)
	if err != nil {
		return nil, err
	}
	a := &Account{ed: ed, curve: curve, nextID: snap.NextID}
	if a.nextID == 0 {
		a.nextID = 1
	}
	for _, pk := range snap.OneTime {
		sk, err := unpickleStoredKey(pk, false)
		if err != nil {
			return nil, err
		}
		a.oneTime = append(a.oneTime, sk)
	}
	if snap.Fallback != nil {
		sk, err := unpickleStoredKey(*snap.Fallback, true)
		if err != nil {
			return nil, err
		}
		a.fallback = sk
	}
	if snap.PrevFallback != nil {
		sk, err := unpickleStoredKey(*snap.PrevFallback, true)
		if err != nil {
			return nil, err
		}
		a.prevFallback = sk
	}
	return a, nil
}

func unpickleStoredKey(pk pickledKey, fallback bool) (*storedKey, error) {
	priv, err := id.DecodeUnpadded(pk.Private)
	if err != nil {
		return nil, ErrBadPickle
	}
	k, err := Curve25519FromPrivate(priv)
	if err != nil {
		return nil, err
	}
	return &storedKey{
		id:        pk.ID,
		key:       k,
		published: pk.Published,
		fallback:  fallback || pk.Fallback,
	}, nil
}
