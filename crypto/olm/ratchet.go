package olm

import (
	"fmt"

	"github.com/IMetZach/matcha/crypto"
)

const (
	maxMessageGap  = 2000
	maxSkippedKeys = 40
	maxRecvChains  = 5
)

var (
	rootKDFInfo    = []byte("OLM_ROOT")
	ratchetKDFInfo = []byte("OLM_RATCHET")
)

type chain struct {
	key   []byte
	index uint64
}

func (c *chain) messageKey() []byte {
	return crypto.HMACSHA256(c.key, []byte{0x01})
}

func (c *chain) advance() {
	c.key = crypto.HMACSHA256(c.key, []byte{0x02})
	c.index++
}

type skippedKey struct {
	ratchet []byte
	index   uint64
	key     []byte
}

type receiverChain struct {
	ratchet []byte
	chain   chain
	skipped []skippedKey
}

type senderChain struct {
	ratchet *crypto.Curve25519Key
	chain   chain
}

func kdfRoot(secret []byte) (root, chainKey []byte, err error) {
	out, err := crypto.HKDFSHA256(secret, nil, rootKDFInfo, 64)
	if err != nil {
		return nil, nil, err
	}
	return out[:32], out[32:], nil
}

func kdfRatchet(root, secret []byte) (nextRoot, chainKey []byte, err error) {
	out, err := crypto.HKDFSHA256(secret, root, ratchetKDFInfo, 64)
	if err != nil {
		return nil, nil, err
	}
	return out[:32], out[32:], nil
}

func tripleDHAlice(ia, ea *crypto.Curve25519Key, ib, eb []byte) ([]byte, error) {
	dh1, err := ia.ECDH(eb)
	if err != nil {
		return nil, err
	}
	dh2, err := ea.ECDH(ib)
	if err != nil {
		return nil, err
	}
	dh3, err := ea.ECDH(eb)
	if err != nil {
		return nil, err
	}
	s := make([]byte, 0, 96)
	s = append(s, dh1...)
	s = append(s, dh2...)
	s = append(s, dh3...)
	return s, nil
}

func tripleDHBob(ib, eb *crypto.Curve25519Key, ia, ea []byte) ([]byte, error) {
	dh1, err := eb.ECDH(ia)
	if err != nil {
		return nil, err
	}
	dh2, err := ib.ECDH(ea)
	if err != nil {
		return nil, err
	}
	dh3, err := eb.ECDH(ea)
	if err != nil {
		return nil, err
	}
	s := make([]byte, 0, 96)
	s = append(s, dh1...)
	s = append(s, dh2...)
	s = append(s, dh3...)
	return s, nil
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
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

func findReceiver(chains []receiverChain, ratchet []byte) int {
	for i := range chains {
		if bytesEqual(chains[i].ratchet, ratchet) {
			return i
		}
	}
	return -1
}

func decryptOnChain(rc *receiverChain, p normalPayload) ([]byte, error) {
	if key, idx := findSkipped(rc.skipped, p.chainIndex); idx >= 0 {
		pt, err := open(key, p)
		if err != nil {
			return nil, err
		}
		rc.skipped = append(rc.skipped[:idx], rc.skipped[idx+1:]...)
		return pt, nil
	}
	if p.chainIndex < rc.chain.index {
		return nil, fmt.Errorf("olm: missing message key for index %d", p.chainIndex)
	}
	gap := p.chainIndex - rc.chain.index
	if gap > maxMessageGap {
		return nil, fmt.Errorf("olm: message gap %d exceeds %d", gap, maxMessageGap)
	}
	work := chain{key: cloneBytes(rc.chain.key), index: rc.chain.index}
	var skipped []skippedKey
	for work.index < p.chainIndex {
		mk := work.messageKey()
		if p.chainIndex-work.index <= maxSkippedKeys {
			skipped = append(skipped, skippedKey{
				ratchet: cloneBytes(rc.ratchet),
				index:   work.index,
				key:     mk,
			})
		}
		work.advance()
	}
	mk := work.messageKey()
	pt, err := open(mk, p)
	if err != nil {
		return nil, err
	}
	work.advance()
	rc.chain = work
	rc.skipped = appendSkipped(rc.skipped, skipped)
	return pt, nil
}

func findSkipped(keys []skippedKey, index uint64) ([]byte, int) {
	for i, k := range keys {
		if k.index == index {
			return k.key, i
		}
	}
	return nil, -1
}

func appendSkipped(dst, src []skippedKey) []skippedKey {
	dst = append(dst, src...)
	if len(dst) > maxSkippedKeys {
		dst = dst[len(dst)-maxSkippedKeys:]
	}
	return dst
}

func open(messageKey []byte, p normalPayload) ([]byte, error) {
	if err := crypto.OlmVerifyMAC(messageKey, p.framed, p.mac); err != nil {
		return nil, err
	}
	return crypto.OlmDecrypt(messageKey, p.ciphertext)
}

func seal(messageKey, ratchet []byte, index uint64, plaintext []byte) ([]byte, error) {
	ct, err := crypto.OlmEncrypt(messageKey, plaintext)
	if err != nil {
		return nil, err
	}
	// MAC is computed after framing without the MAC bytes.
	var payload []byte
	payload = append(payload, tagRatchetKey)
	payload = appendUvarint(payload, uint64(len(ratchet)))
	payload = append(payload, ratchet...)
	payload = append(payload, tagChainIndex)
	payload = appendUvarint(payload, index)
	payload = append(payload, tagCiphertext)
	payload = appendUvarint(payload, uint64(len(ct)))
	payload = append(payload, ct...)
	framed := append([]byte{protocolVersion}, payload...)
	mac, err := crypto.OlmMAC(messageKey, framed)
	if err != nil {
		return nil, err
	}
	return append(framed, mac...), nil
}
