package crypto

import "fmt"

// DecryptError is a typed Olm or to-device decryption failure. Chat layers
// can show "unable to decrypt" without treating it as a transport error.
type DecryptError struct {
	Sender string
	Reason string
	Err    error
}

func (e *DecryptError) Error() string {
	if e == nil {
		return "crypto: decrypt failed"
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
