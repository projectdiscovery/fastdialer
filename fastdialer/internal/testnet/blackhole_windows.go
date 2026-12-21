//go:build windows

// Package testnet holds network fixtures for the tests of fastdialer.
package testnet

import "testing"

// Blackhole skips the test: it needs a listener whose accept queue can be
// filled, which the tests set up through Unix sockets.
func Blackhole(t testing.TB) string {
	t.Helper()
	t.Skip("needs a listener with a full accept queue")
	return ""
}
