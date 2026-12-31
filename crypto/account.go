package crypto

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"github.com/IMetZach/matcha/id"
)

const (
	// AlgorithmOlm is the Olm v1 messaging algorithm.
	AlgorithmOlm = "m.olm.v1.curve25519-aes-sha2"
	// AlgorithmMegolm is advertised with device keys for Phase 05.
	AlgorithmMegolm = "m.megolm.v1.aes-sha2"
	// KeyAlgCurve25519 is the unsigned Curve25519 identity algorithm name.
	KeyAlgCurve25519 = "curve25519"
	// KeyAlgEd25519 is the Ed25519 signing algorithm name.
	KeyAlgEd25519 = "ed25519"
	// KeyAlgSignedCurve25519 is the signed Curve25519 one-time/fallback name.
	KeyAlgSignedCurve25519 = "signed_curve25519"

	maxOneTimeKeys = 100
)

// IdentityKeys is the public identity of an Olm account.
type IdentityKeys struct {
	Ed25519    string
	Curve25519 string
}

// OneTimeKey is a public one-time or fallback key.
type OneTimeKey struct {
	ID       string
	Public   []byte
	Fallback bool
}

type storedKey struct {
	id        string
	key       *Curve25519Key
	published bool
	fallback  bool
}

// Account holds Olm identity keys, unpublished and published one-time keys,
// and fallback keys.
type Account struct {
	mu sync.Mutex

	ed    *Ed25519Key
	curve *Curve25519Key
	rand  io.Reader

	nextID       uint32
	oneTime      []*storedKey
	fallback     *storedKey
	prevFallback *storedKey
}

// NewAccount generates a new Olm account.
func NewAccount() (*Account, error) {
	return NewAccountFrom(rand.Reader)
}

// NewAccountFrom generates a new Olm account using r for key material.
func NewAccountFrom(r io.Reader) (*Account, error) {
	ed, err := GenerateEd25519From(r)
	if err != nil {
		return nil, err
	}
	curve, err := GenerateCurve25519From(r)
	if err != nil {
		return nil, err
	}
	return &Account{ed: ed, curve: curve, rand: r, nextID: 1}, nil
}

func (a *Account) reader() io.Reader {
	if a.rand != nil {
		return a.rand
	}
	return rand.Reader
}

// IdentityKeys returns the public Ed25519 and Curve25519 identity keys.
func (a *Account) IdentityKeys() IdentityKeys {
	a.mu.Lock()
	defer a.mu.Unlock()
	return IdentityKeys{
		Ed25519:    a.ed.PublicBase64(),
		Curve25519: a.curve.PublicBase64(),
	}
}

// Ed25519Public returns a copy of the Ed25519 public key bytes.
func (a *Account) Ed25519Public() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ed.PublicBytes()
}

// Curve25519Public returns a copy of the Curve25519 public key bytes.
func (a *Account) Curve25519Public() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.curve.PublicBytes()
}

// SigningKey returns the account Ed25519 key pair.
func (a *Account) SigningKey() *Ed25519Key {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ed
}

// Sign signs message with the account Ed25519 key.
func (a *Account) Sign(message []byte) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ed.Sign(message)
}

// SignJSON signs a JSON object with the account Ed25519 key.
func (a *Account) SignJSON(obj any) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return SignJSON(a.ed, obj)
}

// Curve25519Private returns a copy of the identity private key. Used when
// creating Olm sessions.
func (a *Account) Curve25519Private() *Curve25519Key {
	a.mu.Lock()
	defer a.mu.Unlock()
	k, _ := Curve25519FromPrivate(a.curve.PrivateBytes())
	return k
}

func (a *Account) nextKeyIDLocked() string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], a.nextID)
	a.nextID++
	// Drop leading zero bytes so IDs stay short, matching common clients.
	i := 0
	for i < 3 && b[i] == 0 {
		i++
	}
	return id.EncodeUnpadded(b[i:])
}

func (a *Account) generateKeyLocked(fallback bool) (*storedKey, error) {
	k, err := GenerateCurve25519From(a.reader())
	if err != nil {
		return nil, err
	}
	return &storedKey{
		id:       a.nextKeyIDLocked(),
		key:      k,
		fallback: fallback,
	}, nil
}

// GenerateOneTimeKeys adds n unpublished one-time keys. Existing unpublished
// keys are kept. The total stored one-time keys is capped at maxOneTimeKeys;
// oldest published keys are dropped first when the cap is hit.
func (a *Account) GenerateOneTimeKeys(n int) error {
	if n < 0 {
		return fmt.Errorf("crypto: one-time key count %d", n)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := 0; i < n; i++ {
		sk, err := a.generateKeyLocked(false)
		if err != nil {
			return err
		}
		a.oneTime = append(a.oneTime, sk)
	}
	a.trimOneTimeLocked()
	return nil
}

func (a *Account) trimOneTimeLocked() {
	for len(a.oneTime) > maxOneTimeKeys {
		dropped := false
		for i, sk := range a.oneTime {
			if sk.published {
				a.oneTime = append(a.oneTime[:i], a.oneTime[i+1:]...)
				dropped = true
				break
			}
		}
		if !dropped {
			a.oneTime = a.oneTime[1:]
		}
	}
}

// OneTimeKeys returns unpublished one-time public keys.
func (a *Account) OneTimeKeys() []OneTimeKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []OneTimeKey
	for _, sk := range a.oneTime {
		if sk.published {
			continue
		}
		out = append(out, OneTimeKey{ID: sk.id, Public: sk.key.PublicBytes()})
	}
	return out
}

// MarkKeysAsPublished marks current unpublished one-time keys as published
// and the current fallback key as published.
func (a *Account) MarkKeysAsPublished() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, sk := range a.oneTime {
		sk.published = true
	}
	if a.fallback != nil {
		a.fallback.published = true
	}
}

// GenerateFallbackKey rotates in a new fallback key. The previous fallback
// private key is retained so in-flight pre-key messages can still decrypt.
func (a *Account) GenerateFallbackKey() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	sk, err := a.generateKeyLocked(true)
	if err != nil {
		return err
	}
	a.prevFallback = a.fallback
	a.fallback = sk
	return nil
}

// FallbackKey returns the current fallback public key, if any.
func (a *Account) FallbackKey() (OneTimeKey, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fallback == nil {
		return OneTimeKey{}, false
	}
	return OneTimeKey{
		ID:       a.fallback.id,
		Public:   a.fallback.key.PublicBytes(),
		Fallback: true,
	}, true
}

// ForgetOldFallbackKey drops the previous fallback private key.
func (a *Account) ForgetOldFallbackKey() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prevFallback = nil
}

// PrivateKeyFor returns the private Curve25519 key matching public, if this
// account holds it as a one-time or fallback key.
func (a *Account) PrivateKeyFor(public []byte) (*Curve25519Key, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	sk, ok := a.lookupPrivateLocked(public)
	if !ok {
		return nil, false
	}
	k, err := Curve25519FromPrivate(sk.key.PrivateBytes())
	if err != nil {
		return nil, false
	}
	return k, true
}

// lookupPrivate finds a one-time or fallback private key by public bytes.
func (a *Account) lookupPrivate(public []byte) (*storedKey, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lookupPrivateLocked(public)
}

func (a *Account) lookupPrivateLocked(public []byte) (*storedKey, bool) {
	for _, sk := range a.oneTime {
		if bytesEqual(sk.key.PublicBytes(), public) {
			return sk, true
		}
	}
	if a.fallback != nil && bytesEqual(a.fallback.key.PublicBytes(), public) {
		return a.fallback, true
	}
	if a.prevFallback != nil && bytesEqual(a.prevFallback.key.PublicBytes(), public) {
		return a.prevFallback, true
	}
	return nil, false
}

// RemoveOneTimeKey discards a used one-time key. Fallback keys are kept
// until rotated and forgotten.
func (a *Account) RemoveOneTimeKey(public []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, sk := range a.oneTime {
		if bytesEqual(sk.key.PublicBytes(), public) {
			a.oneTime = append(a.oneTime[:i], a.oneTime[i+1:]...)
			return
		}
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}

// SignedOneTimeKeyJSON builds the signed_curve25519 object for a public key.
func (a *Account) SignedOneTimeKeyJSON(userID, deviceID string, key OneTimeKey) (map[string]any, error) {
	obj := map[string]any{
		"key": id.EncodeUnpadded(key.Public),
	}
	if key.Fallback {
		obj["fallback"] = true
	}
	sig, err := a.SignJSON(obj)
	if err != nil {
		return nil, err
	}
	obj["signatures"] = map[string]any{
		userID: map[string]any{
			KeyAlgEd25519 + ":" + deviceID: sig,
		},
	}
	return obj, nil
}

// DeviceKeysJSON builds the signed device_keys object for /keys/upload.
func (a *Account) DeviceKeysJSON(userID, deviceID string) (map[string]any, error) {
	ids := a.IdentityKeys()
	obj := map[string]any{
		"algorithms": []string{AlgorithmOlm, AlgorithmMegolm},
		"device_id":  deviceID,
		"user_id":    userID,
		"keys": map[string]any{
			KeyAlgCurve25519 + ":" + deviceID: ids.Curve25519,
			KeyAlgEd25519 + ":" + deviceID:    ids.Ed25519,
		},
	}
	sig, err := a.SignJSON(obj)
	if err != nil {
		return nil, err
	}
	obj["signatures"] = map[string]any{
		userID: map[string]any{
			KeyAlgEd25519 + ":" + deviceID: sig,
		},
	}
	return obj, nil
}

// MaxOneTimeKeys is the local cap on stored one-time keys.
func MaxOneTimeKeys() int { return maxOneTimeKeys }
