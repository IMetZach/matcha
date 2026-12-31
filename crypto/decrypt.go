package crypto

import "fmt"

// DecryptError is a typed Olm, Megolm, or to-device decryption failure.
// Chat layers can show "unable to decrypt" without treating it as a
// transport error.
type DecryptError struct {
	Sender    string
	Reason    string
	Err       error
	RoomID    string
	SessionID string
	EventID   string
	Withheld  *WithheldInfo
}

// WithheldInfo is the m.room_key.withheld payload that blocked decrypt.
type WithheldInfo struct {
	Code      string
	Reason    string
	RoomID    string
	SessionID string
	SenderKey string
}

func (e *DecryptError) Error() string {
	if e == nil {
		return "crypto: decrypt failed"
	}
	if e.Withheld != nil {
		if e.Withheld.Reason != "" {
			return fmt.Sprintf("crypto: decrypt from %s: withheld %s: %s", e.Sender, e.Withheld.Code, e.Withheld.Reason)
		}
		return fmt.Sprintf("crypto: decrypt from %s: withheld %s", e.Sender, e.Withheld.Code)
	}
	if e.Err != nil {
		return fmt.Sprintf("crypto: decrypt from %s: %s: %v", e.Sender, e.Reason, e.Err)
	}
	return fmt.Sprintf("crypto: decrypt from %s: %s", e.Sender, e.Reason)
}

func (e *DecryptError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}
