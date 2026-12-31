package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// TxnIDs generates transaction IDs for send paths. The same ID must be
// reused when retrying one send so the homeserver can deduplicate.
type TxnIDs struct {
	mu sync.Mutex
	n  uint64
}

// Next returns a new transaction ID: millisecond timestamp, counter, and
// random suffix.
func (t *TxnIDs) Next() string {
	if t == nil {
		return NewTxnID()
	}
	t.mu.Lock()
	t.n++
	n := t.n
	t.mu.Unlock()
	return fmt.Sprintf("m%d.%d.%s", time.Now().UnixMilli(), n, randomHex(4))
}

// NewTxnID returns a transaction ID using a timestamp and random bytes.
func NewTxnID() string {
	return fmt.Sprintf("m%d.%s", time.Now().UnixMilli(), randomHex(8))
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return hex.EncodeToString([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
	}
	return hex.EncodeToString(b)
}
