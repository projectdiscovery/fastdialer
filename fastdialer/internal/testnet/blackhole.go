//go:build !windows

// Package testnet holds network fixtures for the tests of fastdialer.
package testnet

import (
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// Blackhole returns the port of a listener on 127.0.0.1 whose accept queue is
// full, so that a connect to it gets no answer and times out, as one to a
// filtered port does. It skips the test where the queue doesn't fill.
func Blackhole(t testing.TB) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatalf("listen: %v", err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatalf("getsockname: %v", err)
	}
	port := strconv.Itoa(sa.(*syscall.SockaddrInet4).Port)
	addr := net.JoinHostPort("127.0.0.1", port)
	// the connections that fill the queue are never accepted
	for i := 0; i < 1024; i++ {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return port
			}
			t.Skipf("a connect to a full listener fails with %v, not a timeout", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
	t.Skip("the accept queue didn't fill")
	return ""
}
