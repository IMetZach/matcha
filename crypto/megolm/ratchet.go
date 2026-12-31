package megolm

import (
	"fmt"

	"github.com/IMetZach/matcha/crypto"
)

const (
	ratchetLength = 128
	ratchetParts  = 4
	partLength    = 32
)

// ratchet is the Megolm hash ratchet: four 32-byte parts and a counter.
type ratchet struct {
	data    [ratchetLength]byte
	counter uint32
}

func newRatchet(data [ratchetLength]byte) ratchet {
	return ratchet{data: data}
}

func (r *ratchet) part(i int) []byte {
	return r.data[i*partLength : (i+1)*partLength]
}

func hmacPart(key []byte, seed byte) []byte {
	return crypto.HMACSHA256(key, []byte{seed})
}

// advance moves the ratchet forward by one message index.
func (r *ratchet) advance() {
	r.counter++
	h := 3
	switch {
	case r.counter%(1<<24) == 0:
		h = 0
	case r.counter%(1<<16) == 0:
		h = 1
	case r.counter%(1<<8) == 0:
		h = 2
	}
	src := append([]byte(nil), r.part(h)...)
	for i := h; i < ratchetParts; i++ {
		copy(r.part(i), hmacPart(src, byte(i)))
	}
}

// advanceTo winds the ratchet forward to target. Going backwards is an error.
func (r *ratchet) advanceTo(target uint32) error {
	if target < r.counter {
		return fmt.Errorf("megolm: cannot rewind ratchet from %d to %d", r.counter, target)
	}
	for r.counter < target {
		remain := target - r.counter
		switch {
		case r.counter%(1<<24) == 0 && remain >= 1<<24:
			src := append([]byte(nil), r.part(0)...)
			for i := 0; i < ratchetParts; i++ {
				copy(r.part(i), hmacPart(src, byte(i)))
			}
			r.counter += 1 << 24
		case r.counter%(1<<16) == 0 && remain >= 1<<16:
			src := append([]byte(nil), r.part(1)...)
			for i := 1; i < ratchetParts; i++ {
				copy(r.part(i), hmacPart(src, byte(i)))
			}
			r.counter += 1 << 16
		case r.counter%(1<<8) == 0 && remain >= 1<<8:
			src := append([]byte(nil), r.part(2)...)
			copy(r.part(2), hmacPart(src, 2))
			copy(r.part(3), hmacPart(src, 3))
			r.counter += 1 << 8
		default:
			r.advance()
		}
	}
	return nil
}

func (r ratchet) clone() ratchet {
	return r
}

func (r ratchet) bytes() []byte {
	out := make([]byte, ratchetLength)
	copy(out, r.data[:])
	return out
}
