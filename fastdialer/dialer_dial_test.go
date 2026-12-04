package fastdialer

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer/utils"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/require"
)

// controlDialer returns a dialer that counts its connection attempts and
// fails them while fail returns an error.
func controlDialer(fail func() error) (*net.Dialer, *atomic.Int32) {
	attempts := &atomic.Int32{}
	return &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(_, _ string, _ syscall.RawConn) error {
			attempts.Add(1)
			if fail != nil {
				return fail()
			}
			return nil
		},
	}, attempts
}

// closedPort returns a port of 127.0.0.1 nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, ln.Close())
	return port
}

// TestColdDialsShareOneAttempt ensures concurrent dials to a host not dialed
// before share one resolution and one first dial.
func TestColdDialsShareOneAttempt(t *testing.T) {
	base := startZone(t, map[string][]string{"cold.test": {"127.0.0.1"}})
	dialer, attempts := controlDialer(nil)
	d := newDNSTestDialer(t, nil, base, func(o *Options) { o.Dialer = dialer })
	addr := net.JoinHostPort("cold.test", closedPort(t))

	var wg sync.WaitGroup
	errs := make([]error, 50)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = d.Dial(context.Background(), "tcp", addr)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.True(t, errkit.Is(err, utils.ErrPortClosedOrFiltered), "got %v", err)
	}
	require.EqualValues(t, 1, attempts.Load())
	require.Equal(t, 2, base.count("cold.test"))
}

// TestDialErrorExpires ensures a server that comes up after its first dial
// failed is reached once the error expires, and not dialed before.
func TestDialErrorExpires(t *testing.T) {
	dialer, attempts := controlDialer(nil)
	d := newFallbackTestDialer(t, func(o *Options) {
		o.Dialer = dialer
		o.DialErrorCacheTTL = 200 * time.Millisecond
	})
	port := closedPort(t)
	addr := net.JoinHostPort("127.0.0.1", port)
	_, err := d.Dial(context.Background(), "tcp", addr)
	require.True(t, errkit.Is(err, utils.ErrPortClosedOrFiltered), "got %v", err)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("could not listen on %s again: %v", addr, err)
	}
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

	_, err = d.Dial(context.Background(), "tcp", addr)
	require.True(t, errkit.Is(err, utils.ErrPortClosedOrFiltered), "still cached")
	require.EqualValues(t, 1, attempts.Load())

	time.Sleep(250 * time.Millisecond)
	conn, err := d.Dial(context.Background(), "tcp", addr)
	require.NoError(t, err)
	_ = conn.Close()
}

// TestDialTimeoutEscalation ensures timeouts are temporary until an address
// timed out more than MaxTemporaryErrors times in a row, and that a
// successful dial starts the count over.
func TestDialTimeoutEscalation(t *testing.T) {
	var failing atomic.Bool
	failing.Store(true)
	dialer, _ := controlDialer(func() error {
		if failing.Load() {
			return os.ErrDeadlineExceeded
		}
		return nil
	})
	d := newFallbackTestDialer(t, func(o *Options) {
		o.Dialer = dialer
		o.MaxTemporaryErrors = 2
		o.DialErrorCacheTTL = -1
	})
	addr, _ := countingListener(t)

	kinds := make([]errkit.ErrKind, 0, 3)
	for i := 0; i < 3; i++ {
		_, err := d.Dial(context.Background(), "tcp", addr)
		require.Error(t, err)
		kinds = append(kinds, errkit.GetErrorKind(err))
	}
	require.Equal(t, []errkit.ErrKind{errkit.ErrKindNetworkTemporary, errkit.ErrKindNetworkTemporary, errkit.ErrKindNetworkPermanent}, kinds)

	failing.Store(false)
	conn, err := d.Dial(context.Background(), "tcp", addr)
	require.NoError(t, err)
	_ = conn.Close()

	failing.Store(true)
	_, err = d.Dial(context.Background(), "tcp", addr)
	require.Equal(t, errkit.ErrKindNetworkTemporary, errkit.GetErrorKind(err), "a success starts the count over")
}

func TestDialHistory(t *testing.T) {
	base := startZone(t, map[string][]string{"hist.test": {"127.0.0.1"}})
	d := newDNSTestDialer(t, nil, base, func(o *Options) { o.WithDialerHistory = true })
	addr, _ := countingListener(t)
	_, port, _ := net.SplitHostPort(addr)
	for i := 0; i < 3; i++ {
		conn, err := d.Dial(context.Background(), "tcp", net.JoinHostPort("hist.test", port))
		require.NoError(t, err)
		_ = conn.Close()
	}
	require.Equal(t, "127.0.0.1", d.GetDialedIP("hist.test"))
	require.Empty(t, d.GetDialedIP("never.test"))
}

// TestDialTLSResumesSessions ensures a second TLS dial to a server resumes
// the session of the first, with the default config.
func TestDialTLSResumesSessions(t *testing.T) {
	srv := newTLSServer(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	d := newFallbackTestDialer(t, nil)
	addr := hostPort(t, srv)
	for i, wantResumed := range []bool{false, true, true} {
		conn, err := d.DialTLS(context.Background(), "tcp", addr)
		require.NoError(t, err)
		require.Equal(t, wantResumed, conn.(*tls.Conn).ConnectionState().DidResume, "dial %d", i)
		_ = conn.Close()
	}
}

// alpnRejectingServer starts a TLS server that accepts only the imap
// protocol, and counts the connections it accepts.
func alpnRejectingServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	srv := newTLSServer(t, nil)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: srv.TLS.Certificates, NextProtos: []string{"imap"}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	conns := &atomic.Int32{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				_ = conn.(*tls.Conn).Handshake()
				_ = conn.Close()
			}()
		}
	}()
	return ln.Addr().String(), conns
}

// TestALPNRetryWithOptionsTLSConfig ensures the retry without ALPN also
// applies to the config of Options.TLSConfig, which DialTLS uses.
func TestALPNRetryWithOptionsTLSConfig(t *testing.T) {
	addr, _ := alpnRejectingServer(t)
	config := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}
	d := newFallbackTestDialer(t, func(o *Options) { o.TLSConfig = config })
	conn, err := d.DialTLS(context.Background(), "tcp", addr)
	require.NoError(t, err)
	require.Empty(t, conn.(*tls.Conn).ConnectionState().NegotiatedProtocol)
	_ = conn.Close()
	require.Equal(t, []string{"http/1.1"}, config.NextProtos, "the caller's config is left alone")
}

// TestTLSQuirkNoALPN ensures an address that rejected the default ALPN is
// dialed without it from then on, instead of failing a handshake first.
func TestTLSQuirkNoALPN(t *testing.T) {
	addr, conns := alpnRejectingServer(t)
	d := newFallbackTestDialer(t, nil)
	for i, want := range []int32{2, 3, 4} {
		conn, err := d.DialTLS(context.Background(), "tcp", addr)
		require.NoError(t, err)
		_ = conn.Close()
		require.Eventually(t, func() bool { return conns.Load() == want }, time.Second, 10*time.Millisecond, "dial %d: %d connections", i, conns.Load())
	}
}

// TestTLSQuirkZTLS ensures an address that needed the ztls fallback is dialed
// with ztls from then on, instead of failing a crypto/tls handshake first.
func TestTLSQuirkZTLS(t *testing.T) {
	srv, conns := newRSAOnlyServer(t)
	d := newFallbackTestDialer(t, nil)
	addr := hostPort(t, srv)
	for i, want := range []int32{2, 3, 4} {
		conn, err := d.DialTLSWithConfig(context.Background(), "tcp", addr, ecdheOnlyConfig())
		require.NoError(t, err)
		_ = conn.Close()
		require.Eventually(t, func() bool { return conns.Load() == want }, time.Second, 10*time.Millisecond, "dial %d: %d connections", i, conns.Load())
	}
}

func TestAsASCII(t *testing.T) {
	for _, name := range []string{"example.com", "Example.COM", "under_score.test", "trailing.dot.", "", "127.0.0.1", "[::1]", "xn--bcher-kva.example"} {
		require.Equal(t, name, asAscii(name))
	}
	require.Equal(t, "xn--bcher-kva.example", asAscii("bücher.example"))
}
