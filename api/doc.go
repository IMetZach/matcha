// Package api is the typed Matrix Client-Server HTTP client.
//
// It sends JSON over HTTP, authenticates with Authorization: Bearer, retries
// transient failures and M_LIMIT_EXCEEDED, and returns typed errors.
package api
