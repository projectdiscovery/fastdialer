package utils

import (
	"context"
	"io"
	"math/rand"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer/internal/testnet"
	"github.com/projectdiscovery/utils/errkit"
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
				require.Error(t, err)
				require.Eventually(t, func() bool { return dw.errUntil.Load() != 0 }, time.Second, 5*time.Millisecond, "the timeout wasn't cached: %v", err)

				start := time.Now()
				_, err = dw.DialContext(context.Background(), "", "")
				require.True(t, errkit.Is(err, ErrPortFiltered), "got %v", err)
				require.Equal(t, errkit.ErrKindNetworkTemporary, errkit.GetErrorKind(err))
				require.Less(t, time.Since(start), 100*time.Millisecond, "dialed again")
			}
		})
	}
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
