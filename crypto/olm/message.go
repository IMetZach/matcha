package olm

import (
	"fmt"

	"github.com/IMetZach/matcha/crypto"
	"github.com/IMetZach/matcha/id"
)

const (
	protocolVersion = 0x03
	macLength       = 8

	tagRatchetKey = 0x0A
	tagChainIndex = 0x10
	tagCiphertext = 0x22

	tagOneTimeKey  = 0x0A
	tagBaseKey     = 0x12
	tagIdentityKey = 0x1A
	tagMessage     = 0x22

	// MessageTypePreKey is an Olm pre-key message.
	MessageTypePreKey = 0
	// MessageTypeNormal is an Olm normal message.
	MessageTypeNormal = 1
)

// Message is an encoded Olm message and its type.
type Message struct {
	Type int
	Body []byte
}

// Encode returns the unpadded Base64 form used in Matrix events.
func (m Message) Encode() string {
	return id.EncodeUnpadded(m.Body)
}

// DecodeMessage parses unpadded Base64 into a Message of the given type.
func DecodeMessage(msgType int, body string) (Message, error) {
	raw, err := id.DecodeUnpadded(body)
	if err != nil {
		return Message{}, err
	}
	return Message{Type: msgType, Body: raw}, nil
}

type normalPayload struct {
	ratchetKey []byte
	chainIndex uint64
	ciphertext []byte
	mac        []byte
	framed     []byte
}

type preKeyPayload struct {
	oneTimeKey  []byte
	baseKey     []byte
	identityKey []byte
	message     []byte
}

func encodeNormal(p normalPayload) []byte {
	var payload []byte
	payload = append(payload, tagRatchetKey)
	payload = appendUvarint(payload, uint64(len(p.ratchetKey)))
	payload = append(payload, p.ratchetKey...)
	payload = append(payload, tagChainIndex)
	payload = appendUvarint(payload, p.chainIndex)
	payload = append(payload, tagCiphertext)
	payload = appendUvarint(payload, uint64(len(p.ciphertext)))
	payload = append(payload, p.ciphertext...)
	framed := append([]byte{protocolVersion}, payload...)
	return append(framed, p.mac...)
}

func decodeNormal(raw []byte) (normalPayload, error) {
	if len(raw) < 1+macLength {
		return normalPayload{}, fmt.Errorf("olm: message too short")
	}
	if raw[0] != protocolVersion {
		return normalPayload{}, fmt.Errorf("olm: unsupported version %d", raw[0])
	}
	framed := raw[:len(raw)-macLength]
	mac := raw[len(raw)-macLength:]
	fields, err := parseFields(framed[1:])
	if err != nil {
		return normalPayload{}, err
	}
	p := normalPayload{
		ratchetKey: fields.bytes[tagRatchetKey],
		chainIndex: fields.ints[tagChainIndex],
		ciphertext: fields.bytes[tagCiphertext],
		mac:        mac,
		framed:     framed,
	}
	if len(p.ratchetKey) != crypto.KeySize || len(p.ciphertext) == 0 {
		return normalPayload{}, fmt.Errorf("olm: incomplete normal message")
	}
	if _, ok := fields.ints[tagChainIndex]; !ok {
		return normalPayload{}, fmt.Errorf("olm: missing chain index")
	}
	return p, nil
}

func encodePreKey(p preKeyPayload) []byte {
	var payload []byte
	payload = append(payload, tagOneTimeKey)
	payload = appendUvarint(payload, uint64(len(p.oneTimeKey)))
	payload = append(payload, p.oneTimeKey...)
	payload = append(payload, tagBaseKey)
	payload = appendUvarint(payload, uint64(len(p.baseKey)))
	payload = append(payload, p.baseKey...)
	payload = append(payload, tagIdentityKey)
	payload = appendUvarint(payload, uint64(len(p.identityKey)))
	payload = append(payload, p.identityKey...)
	payload = append(payload, tagMessage)
	payload = appendUvarint(payload, uint64(len(p.message)))
	payload = append(payload, p.message...)
	return append([]byte{protocolVersion}, payload...)
}

func decodePreKey(raw []byte) (preKeyPayload, error) {
	if len(raw) < 1 {
		return preKeyPayload{}, fmt.Errorf("olm: pre-key message too short")
	}
	if raw[0] != protocolVersion {
		return preKeyPayload{}, fmt.Errorf("olm: unsupported version %d", raw[0])
	}
	fields, err := parseFields(raw[1:])
	if err != nil {
		return preKeyPayload{}, err
	}
	p := preKeyPayload{
		oneTimeKey:  fields.bytes[tagOneTimeKey],
		baseKey:     fields.bytes[tagBaseKey],
		identityKey: fields.bytes[tagIdentityKey],
		message:     fields.bytes[tagMessage],
	}
	if len(p.oneTimeKey) != crypto.KeySize || len(p.baseKey) != crypto.KeySize ||
		len(p.identityKey) != crypto.KeySize || len(p.message) == 0 {
		return preKeyPayload{}, fmt.Errorf("olm: incomplete pre-key message")
	}
	return p, nil
}

type parsedFields struct {
	bytes map[byte][]byte
	ints  map[byte]uint64
}

func parseFields(src []byte) (parsedFields, error) {
	out := parsedFields{bytes: map[byte][]byte{}, ints: map[byte]uint64{}}
	for len(src) > 0 {
		tag := src[0]
		src = src[1:]
		switch tag & 0x07 {
		case 0:
			v, n, err := readUvarint(src)
			if err != nil {
				return parsedFields{}, err
			}
			out.ints[tag] = v
			src = src[n:]
		case 2:
			n, used, err := readUvarint(src)
			if err != nil {
				return parsedFields{}, err
			}
			src = src[used:]
			if uint64(len(src)) < n {
				return parsedFields{}, fmt.Errorf("olm: truncated field")
			}
			out.bytes[tag] = append([]byte(nil), src[:n]...)
			src = src[n:]
		default:
			return parsedFields{}, fmt.Errorf("olm: unknown field type %d", tag&0x07)
		}
	}
	return out, nil
}
