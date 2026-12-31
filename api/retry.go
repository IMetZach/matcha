package api

import (
	"context"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func retryableTransport(err error) bool {
	if err == nil {
		return false
	}
	if ne, ok := err.(net.Error); ok && (ne.Timeout() || ne.Temporary()) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "EOF")
}

func backoffDuration(attempt int, retryAfter time.Duration, cap time.Duration) time.Duration {
	if retryAfter > 0 {
		if cap > 0 && retryAfter > cap {
			return cap
		}
		return retryAfter
	}
	// Exponential backoff with jitter: 200ms * 2^attempt, plus up to 100ms.
	base := 200 * time.Millisecond
	for i := 0; i < attempt; i++ {
		base *= 2
		if cap > 0 && base >= cap {
			base = cap
			break
		}
	}
	jitter := time.Duration(rand.Int64N(int64(100 * time.Millisecond)))
	d := base + jitter
	if cap > 0 && d > cap {
		return cap
	}
	return d
}

func retryAfterFrom(resp *http.Response, matrixMS int64) time.Duration {
	if resp != nil {
		if h := resp.Header.Get("Retry-After"); h != "" {
			if secs, err := strconv.Atoi(h); err == nil && secs >= 0 {
				return time.Duration(secs) * time.Second
			}
			if when, err := http.ParseTime(h); err == nil {
				d := time.Until(when)
				if d < 0 {
					return 0
				}
				return d
			}
		}
	}
	if matrixMS > 0 {
		return time.Duration(matrixMS) * time.Millisecond
	}
	return 0
}
