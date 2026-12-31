package id

import (
	"crypto/rand"
	"fmt"
	"strings"
)

const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"

// DeviceID is a Matrix device identifier. Device IDs are opaque strings.
type DeviceID string

// String returns the device ID as a string.
func (d DeviceID) String() string { return string(d) }

// ParseDeviceID parses a device ID. Empty IDs and IDs longer than 255 bytes
// are rejected. Other characters are accepted because homeservers historically
// generated opaque values.
func ParseDeviceID(s string) (DeviceID, error) {
	if s == "" {
		return "", fmt.Errorf("id: empty device ID")
	}
	if len(s) > maxIDBytes {
		return "", fmt.Errorf("id: device ID longer than %d bytes", maxIDBytes)
	}
	if strings.ContainsRune(s, 0) {
		return "", fmt.Errorf("id: device ID contains NUL")
	}
	return DeviceID(s), nil
}

// NewDeviceID returns a random device ID using the RFC 3986 unreserved
// alphabet. The OAuth 2.0 API requires the client to allocate the device ID.
func NewDeviceID() (DeviceID, error) {
	const n = 16
	var buf [n]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("id: generate device ID: %w", err)
	}
	out := make([]byte, n)
	for i, b := range buf {
		out[i] = unreserved[int(b)%len(unreserved)]
	}
	return DeviceID(out), nil
}
