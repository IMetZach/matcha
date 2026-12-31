package crypto

import (
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/id"
)

// ParseDeviceKeys decodes and verifies a device_keys object. The Ed25519
// signature from ed25519:<device_id> must be valid.
func ParseDeviceKeys(raw json.RawMessage) (DeviceKeys, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return DeviceKeys{}, fmt.Errorf("crypto: device keys JSON: %w", err)
	}
	return ParseDeviceKeysMap(obj)
}

// ParseDeviceKeysMap verifies a decoded device_keys object.
func ParseDeviceKeysMap(obj map[string]any) (DeviceKeys, error) {
	userStr, _ := obj["user_id"].(string)
	devStr, _ := obj["device_id"].(string)
	userID, err := id.ParseUserID(userStr)
	if err != nil {
		return DeviceKeys{}, fmt.Errorf("crypto: device keys user_id: %w", err)
	}
	deviceID, err := id.ParseDeviceID(devStr)
	if err != nil {
		return DeviceKeys{}, fmt.Errorf("crypto: device keys device_id: %w", err)
	}
	keys, _ := obj["keys"].(map[string]any)
	if keys == nil {
		return DeviceKeys{}, fmt.Errorf("crypto: device keys missing keys")
	}
	curve, _ := keys[KeyAlgCurve25519+":"+devStr].(string)
	ed, _ := keys[KeyAlgEd25519+":"+devStr].(string)
	if curve == "" || ed == "" {
		return DeviceKeys{}, fmt.Errorf("crypto: device keys missing identity keys")
	}
	if _, err := DecodeCurve25519Public(curve); err != nil {
		return DeviceKeys{}, err
	}
	edPub, err := DecodeEd25519Public(ed)
	if err != nil {
		return DeviceKeys{}, err
	}
	sigs := signaturesMap(obj["signatures"])
	userSigs := sigs[userStr]
	sigB64 := userSigs[KeyAlgEd25519+":"+devStr]
	if sigB64 == "" {
		return DeviceKeys{}, ErrBadSignature
	}
	sig, err := DecodeEd25519Signature(sigB64)
	if err != nil {
		return DeviceKeys{}, err
	}
	if err := VerifyJSON(edPub, obj, sig); err != nil {
		return DeviceKeys{}, err
	}
	var algs []string
	if arr, ok := obj["algorithms"].([]any); ok {
		for _, a := range arr {
			if s, ok := a.(string); ok {
				algs = append(algs, s)
			}
		}
	}
	return DeviceKeys{
		UserID:     userID,
		DeviceID:   deviceID,
		Algorithms: algs,
		Curve25519: curve,
		Ed25519:    ed,
		Signatures: sigs,
		Raw:        obj,
	}, nil
}

// ParseSignedCurve25519 verifies a signed_curve25519 one-time or fallback key.
func ParseSignedCurve25519(userID, deviceID, ed25519Pub string, raw any) (public []byte, fallback bool, err error) {
	switch v := raw.(type) {
	case string:
		pub, err := DecodeCurve25519Public(v)
		return pub, false, err
	case map[string]any:
		key, _ := v["key"].(string)
		pub, err := DecodeCurve25519Public(key)
		if err != nil {
			return nil, false, err
		}
		if fb, ok := v["fallback"].(bool); ok {
			fallback = fb
		}
		edPub, err := DecodeEd25519Public(ed25519Pub)
		if err != nil {
			return nil, false, err
		}
		sigs := signaturesMap(v["signatures"])
		sigB64 := sigs[userID][KeyAlgEd25519+":"+deviceID]
		if sigB64 == "" {
			return nil, false, ErrBadSignature
		}
		sig, err := DecodeEd25519Signature(sigB64)
		if err != nil {
			return nil, false, err
		}
		if err := VerifyJSON(edPub, v, sig); err != nil {
			return nil, false, err
		}
		return pub, fallback, nil
	default:
		return nil, false, fmt.Errorf("crypto: signed_curve25519 key has unexpected type")
	}
}

func signaturesMap(v any) map[string]map[string]string {
	out := map[string]map[string]string{}
	top, ok := v.(map[string]any)
	if !ok {
		return out
	}
	for user, inner := range top {
		m, ok := inner.(map[string]any)
		if !ok {
			continue
		}
		dst := map[string]string{}
		for k, val := range m {
			if s, ok := val.(string); ok {
				dst[k] = s
			}
		}
		out[user] = dst
	}
	return out
}

// SupportsOlm reports whether the device advertises Olm v1.
func (d DeviceKeys) SupportsOlm() bool {
	for _, a := range d.Algorithms {
		if a == AlgorithmOlm {
			return true
		}
	}
	return false
}

// SupportsMegolm reports whether the device advertises Megolm v1.
func (d DeviceKeys) SupportsMegolm() bool {
	for _, a := range d.Algorithms {
		if a == AlgorithmMegolm {
			return true
		}
	}
	return false
}
