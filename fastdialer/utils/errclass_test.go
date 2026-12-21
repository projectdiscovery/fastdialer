package utils

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/require"
)

// opError wraps errno as a dial reports it.
func opError(errno syscall.Errno) error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", errno)}
}

func TestClassifyDialErrors(t *testing.T) {
	if len(closedErrnos) == 0 || len(localErrnos) == 0 {
		t.Skip("no errno tables on this platform")
	}
	refused, local := opError(closedErrnos[0]), opError(localErrnos[0])
	timeout := &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}

	tests := []struct {
		name string
		errs []error
		want dialErrClass
	}{
		{"refused", []error{refused}, dialErrClosed},
		{"refused on every ip", []error{refused, refused}, dialErrClosed},
		{"timeout", []error{timeout}, dialErrOther},
		{"refused and timeout", []error{refused, timeout}, dialErrOther},
		{"local", []error{local}, dialErrLocal},
		{"refused and local", []error{refused, local}, dialErrLocal},
		{"cancelled", []error{fmt.Errorf("dial: %w", context.Canceled)}, dialErrCanceled},
		{"nothing dialed", nil, dialErrCanceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, classifyDialErrors(tt.errs))
		})
	}
	require.True(t, IsTimeout(timeout))
	require.True(t, IsTimeout(context.DeadlineExceeded))
	require.False(t, IsTimeout(refused))
}

// countingDialer returns a dialer that counts its connection attempts and
// fails them with the error fail returns for the attempt number, nil to
// connect.
func countingDialer(fail func(attempt int32) error) (*net.Dialer, *atomic.Int32) {
	attempts := &atomic.Int32{}
	return &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(_, _ string, _ syscall.RawConn) error {
			n := attempts.Add(1)
			if fail != nil {
				return fail(n)
			}
			return nil
		},
	}, attempts
}

// refusedAddr returns the port of an address nothing listens on.
func refusedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, ln.Close())
	return port
}

// acceptingAddr returns the port of a listener that accepts connections.
func acceptingAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func newTestWrap(t *testing.T, dialer *net.Dialer, port string) *DialWrap {
	t.Helper()
	dw, err := NewDialWrap(dialer, []string{"127.0.0.1"}, "tcp", "127.0.0.1:"+port, port)
	require.NoError(t, err)
	return dw
}

// TestDialWrapRefusedIsPermanent ensures a refused first dial is permanent
// and returned to later dials without dialing, until it expires.
func TestDialWrapRefusedIsPermanent(t *testing.T) {
	dialer, attempts := countingDialer(nil)
	dw := newTestWrap(t, dialer, refusedAddr(t))
	dw.SetErrorCacheTTL(200 * time.Millisecond)
	var reported atomic.Int32
	dw.SetAttemptHook(func(error) { reported.Add(1) })

	_, err := dw.DialContext(context.Background(), "", "")
	require.True(t, errkit.Is(err, ErrPortClosedOrFiltered), "got %v", err)
	require.Equal(t, errkit.ErrKindNetworkPermanent, errkit.GetErrorKind(err))
	for i := 0; i < 5; i++ {
		_, err := dw.DialContext(context.Background(), "", "")
		require.True(t, errkit.Is(err, ErrPortClosedOrFiltered))
	}
	require.EqualValues(t, 1, attempts.Load())
	require.EqualValues(t, 1, reported.Load(), "cached errors aren't reported")
	require.False(t, dw.Expired())

	time.Sleep(250 * time.Millisecond)
	require.True(t, dw.Expired())
	_, err = dw.DialContext(context.Background(), "", "")
	require.Error(t, err)
	require.EqualValues(t, 2, attempts.Load(), "dialed again once the error expired")
}

// TestDialWrapTimeoutIsTemporary ensures a first dial that times out gives a
// temporary error, cached like the others.
func TestDialWrapTimeoutIsTemporary(t *testing.T) {
	dialer, attempts := countingDialer(func(int32) error { return os.ErrDeadlineExceeded })
	dw := newTestWrap(t, dialer, acceptingAddr(t))

	_, err := dw.DialContext(context.Background(), "", "")
	require.True(t, errkit.Is(err, ErrPortFiltered), "got %v", err)
	require.False(t, errkit.Is(err, ErrPortClosedOrFiltered))
	require.Equal(t, errkit.ErrKindNetworkTemporary, errkit.GetErrorKind(err))
	require.True(t, IsTimeout(err))
	_, err = dw.DialContext(context.Background(), "", "")
	require.True(t, errkit.Is(err, ErrPortFiltered))
	require.EqualValues(t, 1, attempts.Load())
}

// TestDialWrapLocalErrorIsNotCached ensures a first dial that failed for want
// of a local resource says nothing about the target: the next dial connects.
func TestDialWrapLocalErrorIsNotCached(t *testing.T) {
	if len(localErrnos) == 0 {
		t.Skip("no errno tables on this platform")
	}
	dialer, attempts := countingDialer(func(n int32) error {
		if n == 1 {
			return os.NewSyscallError("socket", localErrnos[0])
		}
		return nil
	})
	dw := newTestWrap(t, dialer, acceptingAddr(t))

	_, err := dw.DialContext(context.Background(), "", "")
	require.Error(t, err)
	require.False(t, errkit.Is(err, ErrPortClosedOrFiltered))
	require.False(t, errkit.Is(err, ErrPortFiltered))
	conn, err := dw.DialContext(context.Background(), "", "")
	require.NoError(t, err)
	_ = conn.Close()
	require.EqualValues(t, 2, attempts.Load())
	require.False(t, dw.Expired())
}

// TestDialWrapErrorCacheDisabled ensures a negative TTL makes every dial
// dial.
func TestDialWrapErrorCacheDisabled(t *testing.T) {
	dialer, attempts := countingDialer(nil)
	dw := newTestWrap(t, dialer, refusedAddr(t))
	dw.SetErrorCacheTTL(-1)
	for i := 0; i < 3; i++ {
		_, err := dw.DialContext(context.Background(), "", "")
		require.True(t, errkit.Is(err, ErrPortClosedOrFiltered))
	}
	require.EqualValues(t, 3, attempts.Load())
	require.False(t, dw.Expired())
}

// TestDialWrapConcurrentColdDialsShareOneAttempt ensures concurrent dials to
// a target that doesn't answer wait on one first dial and share its error.
func TestDialWrapConcurrentColdDialsShareOneAttempt(t *testing.T) {
	dialer, attempts := countingDialer(func(int32) error {
		time.Sleep(100 * time.Millisecond)
		return os.ErrDeadlineExceeded
	})
	dw := newTestWrap(t, dialer, acceptingAddr(t))
	var wg sync.WaitGroup
	errs := make([]error, 50)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = dw.DialContext(context.Background(), "", "")
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.True(t, errors.Is(err, os.ErrDeadlineExceeded) || errkit.Is(err, ErrPortFiltered), "got %v", err)
	}
	require.EqualValues(t, 1, attempts.Load())
}
