package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"

	"github.com/IMetZach/matcha/id"
)

const (
	// KeyBackupAlgorithm is the server-side Megolm backup algorithm.
	KeyBackupAlgorithm = "m.megolm_backup.v1.curve25519-aes-sha2"
	// SecretMegolmBackup is the SSSS name of the backup decryption key.
	SecretMegolmBackup = "m.megolm_backup.v1"
	keyBackupMACSize   = 8
)

// KeyBackupAuthData is auth_data for m.megolm_backup.v1.curve25519-aes-sha2.
type KeyBackupAuthData struct {
	PublicKey  string                       `json:"public_key"`
	Signatures map[string]map[string]string `json:"signatures,omitempty"`
}

// KeyBackupSessionData is the encrypted session payload stored on the server.
type KeyBackupSessionData struct {
	Ephemeral  string `json:"ephemeral"`
	Ciphertext string `json:"ciphertext"`
	MAC        string `json:"mac"`
}

// BackedUpSessionData is the plaintext Megolm session stored in a backup.
type BackedUpSessionData struct {
	Algorithm                    string            `json:"algorithm"`
	ForwardingCurve25519KeyChain []string          `json:"forwarding_curve25519_key_chain"`
	SenderClaimedKeys            map[string]string `json:"sender_claimed_keys"`
	SenderKey                    string            `json:"sender_key"`
	SessionKey                   string            `json:"session_key"`
	SharedHistory                bool              `json:"shared_history,omitempty"`
}

// GenerateKeyBackupKey creates a Curve25519 backup key pair.
func GenerateKeyBackupKey() (*Curve25519Key, error) {
	return GenerateCurve25519()
}

// EncryptKeyBackup encrypts one Megolm session for the backup public key.
func EncryptKeyBackup(backupPublic []byte, session BackedUpSessionData) (KeyBackupSessionData, error) {
	eph, err := GenerateCurve25519()
	if err != nil {
		return KeyBackupSessionData{}, err
	}
	return EncryptKeyBackupWith(eph, backupPublic, session)
}

// EncryptKeyBackupWith encrypts session with a caller-supplied ephemeral key.
func EncryptKeyBackupWith(ephemeral *Curve25519Key, backupPublic []byte, session BackedUpSessionData) (KeyBackupSessionData, error) {
	if ephemeral == nil {
		return KeyBackupSessionData{}, ErrBadKey
	}
	if session.Algorithm == "" {
		session.Algorithm = AlgorithmMegolm
	}
	if session.ForwardingCurve25519KeyChain == nil {
		session.ForwardingCurve25519KeyChain = []string{}
	}
	if session.SenderClaimedKeys == nil {
		session.SenderClaimedKeys = map[string]string{}
	}
	plain, err := json.Marshal(session)
	if err != nil {
		return KeyBackupSessionData{}, err
	}
	shared, err := ephemeral.ECDH(backupPublic)
	if err != nil {
		return KeyBackupSessionData{}, err
	}
	aesKey, macKey, iv, err := expandKeyBackup(shared)
	if err != nil {
		return KeyBackupSessionData{}, err
	}
	ciphertext, err := AESCBCEncrypt(aesKey, iv, plain)
	if err != nil {
		return KeyBackupSessionData{}, err
	}
	mac := HMACSHA256(macKey, nil)[:keyBackupMACSize]
	return KeyBackupSessionData{
		Ephemeral:  ephemeral.PublicBase64(),
		Ciphertext: id.EncodeUnpadded(ciphertext),
		MAC:        id.EncodeUnpadded(mac),
	}, nil
}

// DecryptKeyBackup decrypts one backed-up session with the backup private key.
func DecryptKeyBackup(backupPrivate []byte, data KeyBackupSessionData) (BackedUpSessionData, error) {
	key, err := Curve25519FromPrivate(backupPrivate)
	if err != nil {
		return BackedUpSessionData{}, err
	}
	ephPub, err := id.DecodeUnpadded(data.Ephemeral)
	if err != nil {
		return BackedUpSessionData{}, err
	}
	shared, err := key.ECDH(ephPub)
	if err != nil {
		return BackedUpSessionData{}, err
	}
	aesKey, macKey, iv, err := expandKeyBackup(shared)
	if err != nil {
		return BackedUpSessionData{}, err
	}
	mac, err := id.DecodeUnpadded(data.MAC)
	if err != nil {
		return BackedUpSessionData{}, err
	}
	want := HMACSHA256(macKey, nil)[:keyBackupMACSize]
	if len(mac) != keyBackupMACSize || subtle.ConstantTimeCompare(mac, want) != 1 {
		return BackedUpSessionData{}, ErrBadMAC
	}
	ciphertext, err := id.DecodeUnpadded(data.Ciphertext)
	if err != nil {
		return BackedUpSessionData{}, err
	}
	plain, err := AESCBCDecrypt(aesKey, iv, ciphertext)
	if err != nil {
		return BackedUpSessionData{}, err
	}
	var session BackedUpSessionData
	if err := json.Unmarshal(plain, &session); err != nil {
		return BackedUpSessionData{}, err
	}
	if session.SessionKey == "" || session.Algorithm == "" {
		return BackedUpSessionData{}, fmt.Errorf("crypto: incomplete backed-up session")
	}
	return session, nil
}

// SignKeyBackupAuthData signs auth_data with key for userID and key ID.
func SignKeyBackupAuthData(auth KeyBackupAuthData, userID id.UserID, keyID string, key *Ed25519Key) (KeyBackupAuthData, error) {
	if auth.PublicKey == "" || key == nil || userID == "" || keyID == "" {
		return KeyBackupAuthData{}, ErrBadKey
	}
	obj := map[string]any{"public_key": auth.PublicKey}
	if len(auth.Signatures) > 0 {
		sigs := map[string]any{}
		for user, keys := range auth.Signatures {
			inner := map[string]any{}
			for id, sig := range keys {
				inner[id] = sig
			}
			sigs[user] = inner
		}
		obj["signatures"] = sigs
	}
	sig, err := SignJSON(key, obj)
	if err != nil {
		return KeyBackupAuthData{}, err
	}
	if auth.Signatures == nil {
		auth.Signatures = map[string]map[string]string{}
	}
	if auth.Signatures[string(userID)] == nil {
		auth.Signatures[string(userID)] = map[string]string{}
	}
	auth.Signatures[string(userID)]["ed25519:"+keyID] = sig
	return auth, nil
}

// VerifyKeyBackupAuthData checks one signature on auth_data.
func VerifyKeyBackupAuthData(auth KeyBackupAuthData, userID id.UserID, keyID string, pub []byte) error {
	if auth.Signatures == nil {
		return ErrBadSignature
	}
	sigB64 := auth.Signatures[string(userID)]["ed25519:"+keyID]
	if sigB64 == "" {
		return ErrBadSignature
	}
	sig, err := DecodeEd25519Signature(sigB64)
	if err != nil {
		return err
	}
	obj := map[string]any{
		"public_key": auth.PublicKey,
		"signatures": auth.Signatures,
	}
	return VerifyJSON(pub, obj, sig)
}

// KeyBackupPublicFromPrivate returns the unpadded base64 public key for priv.
func KeyBackupPublicFromPrivate(priv []byte) (string, error) {
	key, err := Curve25519FromPrivate(priv)
	if err != nil {
		return "", err
	}
	return key.PublicBase64(), nil
}

func expandKeyBackup(shared []byte) (aesKey, macKey, iv []byte, err error) {
	out, err := HKDFSHA256(shared, make([]byte, 32), []byte(""), 80)
	if err != nil {
		return nil, nil, nil, err
	}
	return out[:32], out[32:64], out[64:80], nil
}

// RandomKeyBackupKey reads a backup private key from r. Tests use this.
func RandomKeyBackupKey(r io.Reader) (*Curve25519Key, error) {
	if r == nil {
		r = rand.Reader
	}
	return GenerateCurve25519From(r)
}
