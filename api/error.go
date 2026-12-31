package api

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// Error is a Matrix standard error response.
type Error struct {
	StatusCode   int             `json:"-"`
	Code         string          `json:"errcode"`
	Message      string          `json:"error"`
	RetryAfterMS int64           `json:"retry_after_ms,omitempty"`
	SoftLogout   bool            `json:"soft_logout,omitempty"`
	AdminContact string          `json:"admin_contact,omitempty"`
	InfoURI      string          `json:"info_uri,omitempty"`
	CanUpgrade   bool            `json:"can_upgrade,omitempty"`
	Extra        json.RawMessage `json:"-"`
}

func (e *Error) Error() string {
	if e == nil {
		return "api: <nil>"
	}
	if e.Message != "" {
		return fmt.Sprintf("api: %s: %s (HTTP %d)", e.Code, e.Message, e.StatusCode)
	}
	return fmt.Sprintf("api: %s (HTTP %d)", e.Code, e.StatusCode)
}

// Is reports whether target is an *Error with the same code, or a sentinel
// for that code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok || e == nil || t == nil {
		return false
	}
	return e.Code != "" && e.Code == t.Code
}

// SoftLogoutError is returned when the homeserver rejects a token with
// M_UNKNOWN_TOKEN and soft_logout true. Crypto state is kept.
type SoftLogoutError struct {
	Err *Error
}

func (e *SoftLogoutError) Error() string {
	if e == nil || e.Err == nil {
		return "api: soft logout"
	}
	return "api: soft logout: " + e.Err.Error()
}

func (e *SoftLogoutError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Sentinel errors for errors.Is. Status and message are ignored.
var (
	ErrUnknownToken  = &Error{Code: CodeUnknownToken}
	ErrMissingToken  = &Error{Code: CodeMissingToken}
	ErrLimitExceeded = &Error{Code: CodeLimitExceeded}
	ErrForbidden     = &Error{Code: CodeForbidden}
	ErrUnrecognized  = &Error{Code: CodeUnrecognized}
	ErrUserLocked    = &Error{Code: CodeUserLocked}
	ErrUserSuspended = &Error{Code: CodeUserSuspended}
	ErrUnauthorized  = &Error{Code: CodeUnauthorized}
)

// IsCode reports whether err is a Matrix error with the given errcode.
func IsCode(err error, code string) bool {
	var e *Error
	if AsError(err, &e) {
		return e.Code == code
	}
	return false
}

// AsError extracts a Matrix *Error from err.
func AsError(err error, dest **Error) bool {
	if err == nil {
		return false
	}
	if e, ok := err.(*Error); ok {
		*dest = e
		return true
	}
	if s, ok := err.(*SoftLogoutError); ok && s.Err != nil {
		*dest = s.Err
		return true
	}
	type unwrapper interface{ Unwrap() error }
	for err != nil {
		if e, ok := err.(*Error); ok {
			*dest = e
			return true
		}
		if s, ok := err.(*SoftLogoutError); ok && s.Err != nil {
			*dest = s.Err
			return true
		}
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func parseErrorBody(status int, body []byte, retryAfterMS int64) error {
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(body, &raw)

	e := &Error{StatusCode: status, Extra: append(json.RawMessage(nil), body...)}
	if len(body) > 0 {
		_ = json.Unmarshal(body, e)
	}
	if e.Code == "" {
		e.Code = CodeUnknown
		if e.Message == "" {
			e.Message = http.StatusText(status)
		}
	}
	if e.RetryAfterMS == 0 && retryAfterMS > 0 {
		e.RetryAfterMS = retryAfterMS
	}
	if e.Code == CodeUnknownToken && e.SoftLogout {
		return &SoftLogoutError{Err: e}
	}
	return e
}
