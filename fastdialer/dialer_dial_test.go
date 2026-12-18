package fastdialer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer/internal/testnet"
	"github.com/projectdiscovery/fastdialer/fastdialer/utils"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/assert"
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

// TestDialTLSCloneRunsVerifyPeerCertificate ensures a clone of the default
// config that adds VerifyPeerCertificate runs it, even when the shared
// session cache has a session for the server.
func TestDialTLSCloneRunsVerifyPeerCertificate(t *testing.T) {
	srv := newTLSServer(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	d := newFallbackTestDialer(t, nil)
	addr := hostPort(t, srv)

	conn, err := d.DialTLS(context.Background(), "tcp", addr)
	require.NoError(t, err)
	_ = conn.Close()

	checkErr := errors.New("certificate rejected")
	config := DefaultTLSConfig.Clone()
	config.VerifyPeerCertificate = func([][]byte, [][]*x509.Certificate) error {
		return checkErr
	}
	conn, err = d.DialTLSWithConfig(context.Background(), "tcp", addr, config)
	if conn != nil {
		_ = conn.Close()
	}
	require.ErrorIs(t, err, checkErr)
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

// TestALPNRetryWithOptionsTLSConfig ensures the protocols of Options.TLSConfig,
// which DialTLS uses, are the caller's: a server that rejects them fails the
// dial, rather than being retried without ALPN and remembered as such.
func TestALPNRetryWithOptionsTLSConfig(t *testing.T) {
	addr, conns := alpnRejectingServer(t)
	config := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12}
	d := newFallbackTestDialer(t, func(o *Options) { o.TLSConfig = config })
	for i := int32(1); i <= 2; i++ {
		conn, err := d.DialTLS(context.Background(), "tcp", addr)
		if conn != nil {
			_ = conn.Close()
		}
		require.ErrorContains(t, err, "tls: no application protocol", "dial %d", i)
		require.Eventually(t, func() bool { return conns.Load() == i }, time.Second, 10*time.Millisecond, "dial %d: %d connections", i, conns.Load())
	}
	require.Zero(t, d.tlsQuirksOf("tcp-"+addr)&quirkNoALPN, "a caller's protocols aren't dropped for the address")
	require.Equal(t, []string{"h2"}, config.NextProtos, "the caller's config is left alone")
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
	t.Run("the dialer's config", func(t *testing.T) {
		srv, conns := newRSAOnlyServer(t)
		d := newFallbackTestDialer(t, func(o *Options) { o.TLSConfig = ecdheOnlyConfig() })
		addr := hostPort(t, srv)
		// the first dial fails a handshake and falls back to ztls; the
		// next ones go straight to ztls
		for i, want := range []int32{2, 3, 4} {
			conn, err := d.DialTLS(context.Background(), "tcp", addr)
			require.NoError(t, err)
			_ = conn.Close()
			require.Eventually(t, func() bool { return conns.Load() == want }, time.Second, 10*time.Millisecond, "dial %d: %d connections", i, conns.Load())
		}
	})
	t.Run("a caller's config", func(t *testing.T) {
		srv, conns := newRSAOnlyServer(t)
		d := newFallbackTestDialer(t, nil)
		addr := hostPort(t, srv)
		// remembered per address, a quirk would apply to every config:
		// it isn't remembered for a caller's own
		for i, want := range []int32{2, 4} {
			conn, err := d.DialTLSWithConfig(context.Background(), "tcp", addr, ecdheOnlyConfig())
			require.NoError(t, err)
			_ = conn.Close()
			require.Eventually(t, func() bool { return conns.Load() == want }, time.Second, 10*time.Millisecond, "dial %d: %d connections", i, conns.Load())
		}
		rsa := &tls.Config{InsecureSkipVerify: true, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}
		conn, err := d.DialTLSWithConfig(context.Background(), "tcp", addr, rsa)
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()
		_, isTLS := conn.(*tls.Conn)
		require.True(t, isTLS, "a config crypto/tls can use got %T", conn)
	})
}

// TestTLSQuirkZTLSKeptOnDialError ensures a dial to an address with the ztls
// quirk that fails to connect is not retried, and keeps the quirk: the
// address didn't answer, which says nothing of its handshake.
func TestTLSQuirkZTLSKeptOnDialError(t *testing.T) {
	srv, _ := newRSAOnlyServer(t)
	dialer, attempts := controlDialer(nil)
	d := newFallbackTestDialer(t, func(o *Options) {
		o.Dialer = dialer
		o.TLSConfig = ecdheOnlyConfig()
	})
	addr := hostPort(t, srv)
	conn, err := d.DialTLS(context.Background(), "tcp", addr)
	require.NoError(t, err)
	_ = conn.Close()
	require.NotZero(t, d.tlsQuirksOf("tcp-"+addr)&quirkZTLS)

	srv.Close()
	before := attempts.Load()
	_, err = d.DialTLS(context.Background(), "tcp", addr)
	require.Error(t, err)
	require.EqualValues(t, 1, attempts.Load()-before, "connected again")
	require.NotZero(t, d.tlsQuirksOf("tcp-"+addr)&quirkZTLS, "the quirk was dropped")
}

func TestAsASCII(t *testing.T) {
	for _, name := range []string{"example.com", "Example.COM", "under_score.test", "trailing.dot.", "", "127.0.0.1", "[::1]", "xn--bcher-kva.example"} {
		require.Equal(t, name, asAscii(name))
	}
	require.Equal(t, "xn--bcher-kva.example", asAscii("bücher.example"))
}

// TestDialTimeoutBurst ensures dials to an address that doesn't answer cost
// one timeout: a burst shares the first dial, and later dials get its
// timeout, cached, without dialing.
func TestDialTimeoutBurst(t *testing.T) {
	port := testnet.Blackhole(t)
	base := startZone(t, map[string][]string{"filtered.test": {"127.0.0.1"}})
	dialer, attempts := controlDialer(nil)
	d := newDNSTestDialer(t, nil, base, func(o *Options) {
		o.Dialer = dialer
		o.DialerTimeout = time.Second
	})
	addr := net.JoinHostPort("filtered.test", port)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := d.Dial(context.Background(), "tcp", addr)
			assert.Error(t, err)
		}()
		time.Sleep(10 * time.Millisecond)
	}
	wg.Wait()
	require.EqualValues(t, 1, attempts.Load())

	start := time.Now()
	_, err := d.Dial(context.Background(), "tcp", addr)
	require.True(t, errkit.Is(err, utils.ErrPortFiltered), "got %v", err)
	require.Equal(t, errkit.ErrKindNetworkTemporary, errkit.GetErrorKind(err))
	require.Less(t, time.Since(start), 200*time.Millisecond)
	require.EqualValues(t, 1, attempts.Load())
}

// TestExpiredErrorBurst ensures a burst of dials after a cached dial error
// expired makes one new first dial, not one per caller.
func TestExpiredErrorBurst(t *testing.T) {
	base := startZone(t, map[string][]string{"expired.test": {"127.0.0.1"}})
	dialer, attempts := controlDialer(nil)
	d := newDNSTestDialer(t, nil, base, func(o *Options) {
		o.Dialer = dialer
		o.DialErrorCacheTTL = 50 * time.Millisecond
	})
	addr := net.JoinHostPort("expired.test", closedPort(t))
	for round := 0; round < 10; round++ {
		before := attempts.Load()
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 64; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, _ = d.Dial(context.Background(), "tcp", addr)
			}()
		}
		close(start)
		wg.Wait()
		require.EqualValues(t, 1, attempts.Load()-before, "round %d", round)
		time.Sleep(60 * time.Millisecond) // the error expires
	}
}

// TestFlightPanicReachesCaller ensures a panic in a callback run by a dial
// shared with other callers, such as OnBeforeDial, is raised in the caller's
// goroutine, where it can be recovered, rather than crashing the process.
func TestFlightPanicReachesCaller(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	base := startZone(t, map[string][]string{"panic.test": {"127.0.0.1"}})
	d := newDNSTestDialer(t, nil, base, func(o *Options) {
		o.OnBeforeDial = func(_, _, _ string) { panic("callback panic") }
	})
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	for i := 0; i < 2; i++ {
		recovered := func() (r any) {
			defer func() { r = recover() }()
			_, _ = d.Dial(context.Background(), "tcp", net.JoinHostPort("panic.test", port))
			return nil
		}()
		require.Equal(t, "callback panic", recovered, "dial %d", i)
	}
}
