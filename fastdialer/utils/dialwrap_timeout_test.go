package utils

import (
	"context"
	"io"
	"math/rand"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer/internal/testnet"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFirstDialTimeoutCached ensures the first dial to an address that doesn't
// answer is cached as ErrPortFiltered, whether it timed out by the dialer's
// timeout or by the deadline of its context, which is how fastdialer's Dialer
// and http.Client bound a dial.
func TestFirstDialTimeoutCached(t *testing.T) {
	port := testnet.Blackhole(t)
	addr := net.JoinHostPort("127.0.0.1", port)
	for _, tc := range []struct {
		name   string
		dialer *net.Dialer
		ctx    func() (context.Context, context.CancelFunc)
	}{
		{"the timeout of the dialer", &net.Dialer{Timeout: 600 * time.Millisecond}, func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}},
		{"the deadline of the context", &net.Dialer{}, func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 600*time.Millisecond)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 3; i++ {
				dw, err := NewDialWrap(tc.dialer, []string{"127.0.0.1"}, "tcp", addr, port)
				require.NoError(t, err)
				ctx, cancel := tc.ctx()
				_, err = dw.DialContext(ctx, "", "")
				cancel()
				requireFiltered(t, err)
				require.NotZero(t, dw.errUntil.Load(), "the timeout wasn't cached")

				start := time.Now()
				_, err = dw.DialContext(context.Background(), "", "")
				require.True(t, errkit.Is(err, ErrPortFiltered), "got %v", err)
				require.Equal(t, errkit.ErrKindNetworkTemporary, errkit.GetErrorKind(err))
				require.Less(t, time.Since(start), 100*time.Millisecond, "dialed again")
			}
		})
	}
}

// requireFiltered asserts err is the temporary ErrPortFiltered of a dial that
// got no answer, not a cancellation.
func requireFiltered(t *testing.T, err error) {
	t.Helper()
	require.True(t, errkit.Is(err, ErrPortFiltered), "got %v", err)
	require.False(t, errkit.Is(err, ErrInflightCancel), "got %v", err)
	require.Equal(t, errkit.ErrKindNetworkTemporary, errkit.GetErrorKind(err))
}

// lateTimeoutDialer returns a dialer whose connects get no answer: each
// fails with a timeout delay after its context ends, as the dial of the
// operating system returns a moment after its deadline.
func lateTimeoutDialer(delay time.Duration) *net.Dialer {
	return &net.Dialer{ControlContext: func(ctx context.Context, _, _ string, _ syscall.RawConn) error {
		<-ctx.Done()
		time.Sleep(delay)
		return os.ErrDeadlineExceeded
	}}
}

// TestFirstDialOutlivesDeadline ensures a first dial that times out at the
// deadline of its caller's context gives ErrPortFiltered to that caller, and
// to the callers waiting on it with the same deadline, even though their
// contexts end before the dial returns. A caller with an earlier deadline
// gives up without waiting.
func TestFirstDialOutlivesDeadline(t *testing.T) {
	port := acceptingAddr(t)
	dw := newTestWrap(t, lateTimeoutDialer(100*time.Millisecond), port)
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()

	errs := make(chan error, 3)
	go func() {
		_, err := dw.DialContext(ctx, "", "")
		errs <- err
	}()
	require.Eventually(t, dw.busyFirstConnection.Load, time.Second, time.Millisecond)
	for i := 0; i < 2; i++ {
		go func() {
			_, err := dw.DialContext(ctx, "", "")
			errs <- err
		}()
	}

	short, cancelShort := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancelShort()
	_, err := dw.DialContext(short, "", "")
	require.True(t, errkit.Is(err, ErrInflightCancel), "got %v", err)
	require.Zero(t, dw.errUntil.Load(), "waited for the first dial")

	for i := 0; i < 3; i++ {
		requireFiltered(t, <-errs)
	}
	require.NotZero(t, dw.errUntil.Load(), "the timeout wasn't cached")
}

// TestFirstDialReportedBeforeReturn ensures the first dial is passed to the
// attempt hook before any caller gets its result, so a caller that counts
// timeouts with the hook finds this one counted.
func TestFirstDialReportedBeforeReturn(t *testing.T) {
	dialer, _ := countingDialer(func(int32) error {
		time.Sleep(50 * time.Millisecond)
		return os.ErrDeadlineExceeded
	})
	dw := newTestWrap(t, dialer, acceptingAddr(t))
	var reported atomic.Bool
	dw.SetAttemptHook(func(error) {
		time.Sleep(100 * time.Millisecond)
		reported.Store(true)
	})
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := dw.DialContext(context.Background(), "", "")
			assert.True(t, errkit.Is(err, ErrPortFiltered), "got %v", err)
			assert.True(t, reported.Load(), "returned before the dial was reported")
		}()
	}
	wg.Wait()
}

// TestFirstDialGivenUpNotCached ensures a first dial the caller gave up on, by
// cancelling it or with too little time left, isn't cached: it says nothing
// about the address.
func TestFirstDialGivenUpNotCached(t *testing.T) {
	port := testnet.Blackhole(t)
	addr := net.JoinHostPort("127.0.0.1", port)
	for _, tc := range []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
	}{
		{"a short deadline", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 100*time.Millisecond)
		}},
		{"a cancel", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(100*time.Millisecond, cancel)
			return ctx, cancel
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dw, err := NewDialWrap(&net.Dialer{}, []string{"127.0.0.1"}, "tcp", addr, port)
			require.NoError(t, err)
			ctx, cancel := tc.ctx()
			defer cancel()
			_, err = dw.DialContext(ctx, "", "")
			require.True(t, errkit.Is(err, ErrInflightCancel), "got %v", err)
			require.Never(t, func() bool { return dw.errUntil.Load() != 0 }, 200*time.Millisecond, 10*time.Millisecond)
		})
	}
}

// TestNoLeaksUnderCancellation dials many DialWraps from concurrent callers
// cancelled at random. Every connection a caller gets is closed by it, so
// none may stay open on the server, nor any goroutine of the dials.
func TestNoLeaksUnderCancellation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	var open atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			open.Add(1)
			go func() {
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
				open.Add(-1)
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	baseline := runtime.NumGoroutine()
	for round := 0; round < 200; round++ {
		dw, err := NewDialWrap(&net.Dialer{Timeout: time.Second}, []string{"127.0.0.1", "127.0.0.1"}, "tcp", ln.Addr().String(), port)
		require.NoError(t, err)
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				time.AfterFunc(time.Duration(rand.Intn(300))*time.Microsecond, cancel)
				if conn, err := dw.DialContext(ctx, "", ""); err == nil {
					_ = conn.Close()
				}
			}()
		}
		wg.Wait()
	}
	require.Eventually(t, func() bool { return open.Load() == 0 }, 5*time.Second, 20*time.Millisecond, "connections left open: %d", open.Load())
	require.Eventually(t, func() bool { return runtime.NumGoroutine() <= baseline+3 }, 5*time.Second, 20*time.Millisecond, "goroutines: %d, at the start %d", runtime.NumGoroutine(), baseline)
}
