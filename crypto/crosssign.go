package crypto

import (
	"encoding/json"
	"fmt"

	"github.com/IMetZach/matcha/id"
)

// Cross-signing secret names and key usages.
const (
	SecretCrossSigningMaster      = "m.cross_signing.master"
	SecretCrossSigningSelfSigning = "m.cross_signing.self_signing"
	SecretCrossSigningUserSigning = "m.cross_signing.user_signing"
	UsageMaster                   = "master"
	UsageSelfSigning              = "self_signing"
	UsageUserSigning              = "user_signing"
)

// CrossSigningPrivate holds the local cross-signing private seeds.
type CrossSigningPrivate struct {
	Master      []byte
	SelfSigning []byte
	UserSigning []byte
}

// Empty reports whether no private cross-signing keys are stored.
func (p CrossSigningPrivate) Empty() bool {
	return len(p.Master) == 0 && len(p.SelfSigning) == 0 && len(p.UserSigning) == 0
}

// CrossSigningKey is a published cross-signing public key.
type CrossSigningKey struct {
	UserID     id.UserID
	Usage      []string
	PublicKey  string
	Signatures map[string]map[string]string
	Raw        map[string]any
}

// CrossSigningSet is the cross-signing public keys known for one user.
type CrossSigningSet struct {
	Master         *CrossSigningKey
	SelfSigning    *CrossSigningKey
	UserSigning    *CrossSigningKey
	MasterChanged  bool
	PreviousMaster string
}

// CrossSigningKeys is a generated cross-signing key set.
type CrossSigningKeys struct {
	Master      *Ed25519Key
	SelfSigning *Ed25519Key
	UserSigning *Ed25519Key
}

// GenerateCrossSigning creates master, self-signing, and user-signing keys.
func GenerateCrossSigning() (*CrossSigningKeys, error) {
	master, err := GenerateEd25519()
	if err != nil {
		return nil, err
	}
	self, err := GenerateEd25519()
	if err != nil {
		return nil, err
	}
	user, err := GenerateEd25519()
	if err != nil {
		return nil, err
	}
	return &CrossSigningKeys{Master: master, SelfSigning: self, UserSigning: user}, nil
}

// Private returns the seeds for storage.
func (k *CrossSigningKeys) Private() CrossSigningPrivate {
	if k == nil {
		return CrossSigningPrivate{}
	}
	return CrossSigningPrivate{
		Master:      k.Master.Seed(),
		SelfSigning: k.SelfSigning.Seed(),
		UserSigning: k.UserSigning.Seed(),
	}
}

// CrossSigningFromPrivate reconstructs keys from stored seeds.
func CrossSigningFromPrivate(p CrossSigningPrivate) (*CrossSigningKeys, error) {
	if p.Empty() {
		return nil, nil
	}
	master, err := Ed25519FromPrivate(p.Master)
	if err != nil {
		return nil, err
	}
	self, err := Ed25519FromPrivate(p.SelfSigning)
	if err != nil {
		return nil, err
	}
	user, err := Ed25519FromPrivate(p.UserSigning)
	if err != nil {
		return nil, err
	}
	return &CrossSigningKeys{Master: master, SelfSigning: self, UserSigning: user}, nil
}

// PublicObject builds the upload object for one cross-signing key.
// signer and signerID sign the object when both are set. The master key
// may be uploaded unsigned.
func PublicCrossSigningObject(userID id.UserID, usage string, key *Ed25519Key, signer *Ed25519Key, signerID string) (map[string]any, error) {
	if key == nil {
		return nil, ErrBadKey
	}
	pub := key.PublicBase64()
	obj := map[string]any{
		"user_id": string(userID),
		"usage":   []string{usage},
		"keys":    map[string]string{KeyAlgEd25519 + ":" + pub: pub},
	}
	if signer != nil && signerID != "" {
		sig, err := SignJSON(signer, obj)
		if err != nil {
			return nil, err
		}
		obj["signatures"] = map[string]any{
			string(userID): map[string]string{KeyAlgEd25519 + ":" + signerID: sig},
		}
	}
	return obj, nil
}

// ParseCrossSigningKey verifies structure and, when masterPub is set, the
// master-key signature required for self-signing and user-signing keys.
func ParseCrossSigningKey(raw json.RawMessage, userID id.UserID, usage, masterPub string) (*CrossSigningKey, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("crypto: cross-signing JSON: %w", err)
	}
	return ParseCrossSigningKeyMap(obj, userID, usage, masterPub)
}

// ParseCrossSigningKeyMap verifies a decoded cross-signing key.
func ParseCrossSigningKeyMap(obj map[string]any, userID id.UserID, usage, masterPub string) (*CrossSigningKey, error) {
	if obj == nil {
		return nil, fmt.Errorf("crypto: missing cross-signing key")
	}
	gotUser, _ := obj["user_id"].(string)
	if gotUser != string(userID) {
		return nil, fmt.Errorf("crypto: cross-signing user_id mismatch")
	}
	if !usageListed(obj["usage"], usage) {
		return nil, fmt.Errorf("crypto: cross-signing usage missing %s", usage)
	}
	keys := stringMap(obj["keys"])
	if len(keys) != 1 {
		return nil, fmt.Errorf("crypto: cross-signing key must have one public key")
	}
	var pub string
	for kid, s := range keys {
		if kid != KeyAlgEd25519+":"+s || s == "" {
			return nil, fmt.Errorf("crypto: cross-signing key id mismatch")
		}
		pub = s
	}
	if _, err := DecodeEd25519Public(pub); err != nil {
		return nil, err
	}
	sigs := signaturesMap(obj["signatures"])
	if usage != UsageMaster {
		if masterPub == "" {
			return nil, fmt.Errorf("crypto: master key required to verify %s", usage)
		}
		if err := verifyUserSignature(obj, sigs, string(userID), masterPub); err != nil {
			return nil, err
		}
	}
	usageCopy := []string{usage}
	return &CrossSigningKey{
		UserID:     userID,
		Usage:      usageCopy,
		PublicKey:  pub,
		Signatures: sigs,
		Raw:        obj,
	}, nil
}

func stringMap(v any) map[string]string {
	out := map[string]string{}
	switch m := v.(type) {
	case map[string]any:
		for k, val := range m {
			if s, ok := val.(string); ok {
				out[k] = s
			}
		}
	case map[string]string:
		for k, s := range m {
			out[k] = s
		}
	}
	return out
}

func usageListed(v any, want string) bool {
	switch arr := v.(type) {
	case []any:
		for _, item := range arr {
			if s, _ := item.(string); s == want {
				return true
			}
		}
	case []string:
		for _, s := range arr {
			if s == want {
				return true
			}
		}
	}
	return false
}

func verifyUserSignature(obj map[string]any, sigs map[string]map[string]string, userID, pub string) error {
	sigB64 := sigs[userID][KeyAlgEd25519+":"+pub]
	if sigB64 == "" {
		return ErrBadSignature
	}
	sig, err := DecodeEd25519Signature(sigB64)
	if err != nil {
		return err
	}
	rawPub, err := DecodeEd25519Public(pub)
	if err != nil {
		return err
	}
	return VerifyJSON(rawPub, obj, sig)
}

// DeviceCrossSigned reports whether device keys are signed by selfSigningPub
// and that self-signing key is signed by masterPub.
func DeviceCrossSigned(dev DeviceKeys, self, master *CrossSigningKey) bool {
	if self == nil || master == nil || dev.Raw == nil {
		return false
	}
	if err := verifyUserSignature(self.Raw, self.Signatures, string(master.UserID), master.PublicKey); err != nil {
		return false
	}
	return verifyUserSignature(dev.Raw, dev.Signatures, string(dev.UserID), self.PublicKey) == nil
}

// MasterSignedBy reports whether master is signed by signerUser's key signerPub.
func MasterSignedBy(master *CrossSigningKey, signerUser id.UserID, signerPub string) bool {
	if master == nil || master.Raw == nil || signerPub == "" {
		return false
	}
	return verifyUserSignature(master.Raw, master.Signatures, string(signerUser), signerPub) == nil
}

// AddSignature adds a signature from signer to obj and returns the signed object.
func AddSignature(obj map[string]any, signerUser id.UserID, signerID string, signer *Ed25519Key) (map[string]any, error) {
	if obj == nil || signer == nil {
		return nil, ErrBadKey
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	var cp map[string]any
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, err
	}
	sig, err := SignJSON(signer, cp)
	if err != nil {
		return nil, err
	}
	sigs, _ := cp["signatures"].(map[string]any)
	if sigs == nil {
		sigs = map[string]any{}
	}
	userSigs, _ := sigs[string(signerUser)].(map[string]any)
	if userSigs == nil {
		// JSON round-trip may have produced map[string]string.
		if existing, ok := sigs[string(signerUser)].(map[string]string); ok {
			userSigs = map[string]any{}
			for k, v := range existing {
				userSigs[k] = v
			}
		} else {
			userSigs = map[string]any{}
		}
	}
	userSigs[KeyAlgEd25519+":"+signerID] = sig
	sigs[string(signerUser)] = userSigs
	cp["signatures"] = sigs
	return cp, nil
}
