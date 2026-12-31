package crypto

import "github.com/IMetZach/matcha/id"

// SAS algorithm identifiers. Full SAS lands in the next Phase 06 change;
// the verification framework already advertises m.sas.v1.
const (
	SASKeyAgreement       = "curve25519-hkdf-sha256"
	SASKeyAgreementLegacy = "curve25519"
	SASMACV2              = "hkdf-hmac-sha256.v2"
	SASMACLegacy          = "hkdf-hmac-sha256"
	SASDecimal            = "decimal"
	SASEmoji              = "emoji"
)

// SAS holds SAS state for one verification. PR 1 records the chosen method
// only; decimal, emoji, and MAC checks arrive with the SAS implementation.
type SAS struct {
	Verified bool
}

func (s *SAS) snapshotLocked() *SAS {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

func (m *VerificationManager) maybeStartSAS(v *Verification, startedByUs bool) ([]VerificationMessage, error) {
	_ = startedByUs
	if v == nil {
		return nil, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.SAS == nil {
		v.SAS = &SAS{}
	}
	return nil, nil
}

func (m *VerificationManager) handleSAS(v *Verification, ourUser id.UserID, ourDevice id.DeviceID, msg VerificationMessage) ([]VerificationMessage, error) {
	_ = v
	_ = ourUser
	_ = ourDevice
	_ = msg
	return nil, nil
}
