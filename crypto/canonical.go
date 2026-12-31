package crypto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"unicode/utf8"
)

// CanonicalJSON encodes v as Matrix Canonical JSON: UTF-8, lexicographically
// sorted object keys, no insignificant whitespace, and integers in
// [-(2^53)+1, (2^53)-1] without exponents or fractions.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalJSON, err)
	}
	return CanonicalJSONBytes(raw)
}

// CanonicalJSONBytes re-encodes JSON bytes as Canonical JSON.
func CanonicalJSONBytes(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalJSON, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrCanonicalJSON)
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		return writeCanonicalNumber(buf, x)
	case float64:
		return writeCanonicalNumber(buf, json.Number(strconv.FormatFloat(x, 'f', -1, 64)))
	case string:
		return writeCanonicalString(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("%w: unsupported type %T", ErrCanonicalJSON, v)
	}
	return nil
}

func writeCanonicalNumber(buf *bytes.Buffer, n json.Number) error {
	s := n.String()
	if s == "-0" {
		return fmt.Errorf("%w: negative zero", ErrCanonicalJSON)
	}
	if bytes.ContainsAny([]byte(s), ".eE") {
		return fmt.Errorf("%w: non-integer %s", ErrCanonicalJSON, s)
	}
	i, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: number %s", ErrCanonicalJSON, s)
	}
	const max = (1 << 53) - 1
	const min = -max
	if i < min || i > max {
		return fmt.Errorf("%w: integer out of range", ErrCanonicalJSON)
	}
	if math.Trunc(float64(i)) != float64(i) {
		return fmt.Errorf("%w: non-integer", ErrCanonicalJSON)
	}
	buf.WriteString(strconv.FormatInt(i, 10))
	return nil
}

func writeCanonicalString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: invalid UTF-8", ErrCanonicalJSON)
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			buf.WriteByte('\\')
			buf.WriteRune(r)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
				continue
			}
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
	return nil
}

// SignJSON signs obj with key after removing signatures and unsigned, and
// returns the unpadded Base64 signature. obj must marshal to a JSON object.
func SignJSON(key *Ed25519Key, obj any) (string, error) {
	if key == nil {
		return "", ErrBadKey
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	return SignJSONBytes(key, raw)
}

// SignJSONBytes signs a JSON object.
func SignJSONBytes(key *Ed25519Key, raw []byte) (string, error) {
	canon, err := canonicalForSigning(raw)
	if err != nil {
		return "", err
	}
	return key.SignBase64(canon), nil
}

// VerifyJSON reports whether sig is a valid signature of obj by pub.
func VerifyJSON(pub []byte, obj any, sig []byte) error {
	raw, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	return VerifyJSONBytes(pub, raw, sig)
}

// VerifyJSONBytes verifies a JSON object signature.
func VerifyJSONBytes(pub, raw, sig []byte) error {
	canon, err := canonicalForSigning(raw)
	if err != nil {
		return err
	}
	if !VerifyEd25519(pub, canon, sig) {
		return ErrBadSignature
	}
	return nil
}

func canonicalForSigning(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalJSON, err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: signed value must be an object", ErrCanonicalJSON)
	}
	delete(obj, "signatures")
	delete(obj, "unsigned")
	var buf bytes.Buffer
	if err := writeCanonical(&buf, obj); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
