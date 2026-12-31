package id

import (
	"encoding/base64"
	"fmt"
)

// EncodeUnpadded encodes src as standard unpadded base64.
func EncodeUnpadded(src []byte) string {
	return base64.RawStdEncoding.EncodeToString(src)
}

// DecodeUnpadded decodes standard base64 with or without padding.
func DecodeUnpadded(s string) ([]byte, error) {
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("id: unpadded base64: %w", err)
	}
	return b, nil
}

// EncodeUnpaddedURL encodes src as URL-safe unpadded base64.
func EncodeUnpaddedURL(src []byte) string {
	return base64.RawURLEncoding.EncodeToString(src)
}

// DecodeUnpaddedURL decodes URL-safe base64 with or without padding.
func DecodeUnpaddedURL(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	b, err := base64.URLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("id: url-safe unpadded base64: %w", err)
	}
	return b, nil
}
