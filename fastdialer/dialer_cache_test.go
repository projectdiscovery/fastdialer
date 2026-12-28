package fastdialer

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/require"
)

func TestCachedDialIsValidated(t *testing.T) {
	resolver, _, shutdown := startMockDNSServer(t, map[string]string{
		"cached.test": "127.0.0.1",
	})
	defer shutdown()

	port := listenBanner(t, "127.0.0.1", "0", "one")
	target := net.JoinHostPort("cached.test", port)

	var block atomic.Bool
	fd := newPinTestDialer(t, resolver, func(opts *Options) {
		opts.OnValidateTarget = func(hostname, ip, port string) error {
			if block.Load() {
				return errors.New("blocked")
			}
			return nil
		}
	})

	conn, err := fd.Dial(context.Background(), "tcp", target)
	require.NoError(t, err)
	require.Equal(t, "one", readBanner(t, conn))
	require.True(t, fd.dialCache.Has("tcp-"+target), "first dial is cached")

	block.Store(true)
	_, err = fd.Dial(context.Background(), "tcp", target)
	require.ErrorIs(t, err, NoAddressAllowedError)

	block.Store(false)
	conn, err = fd.Dial(context.Background(), "tcp", target)
	require.NoError(t, err)
	require.Equal(t, "one", readBanner(t, conn))
}

// TestResolutionCacheExpiryRedialsNewIP ensures a Dialer with a max age
// follows a DNS change, while the default keeps dialing the cached address.
func TestResolutionCacheExpiryRedialsNewIP(t *testing.T) {
	t.Run("expires", func(t *testing.T) {
		base := startZone(t, map[string][]string{"move.test": {"127.0.0.1"}})
		port := listenBanner(t, "127.0.0.1", "0", "one")
		listenBanner(t, "127.0.0.2", port, "two")
		d := newDNSTestDialer(t, nil, base, func(o *Options) { o.ResolutionCacheExpiry = 100 * time.Millisecond })
		target := net.JoinHostPort("move.test", port)

		conn, err := d.Dial(context.Background(), "tcp", target)
		require.NoError(t, err)
		require.Equal(t, "one", readBanner(t, conn))

		base.set("move.test", []string{"127.0.0.2"})
		conn, err = d.Dial(context.Background(), "tcp", target)
		require.NoError(t, err)
		require.Equal(t, "one", readBanner(t, conn), "still cached")

		time.Sleep(150 * time.Millisecond)
		conn, err = d.Dial(context.Background(), "tcp", target)
		require.NoError(t, err)
		require.Equal(t, "two", readBanner(t, conn))
	})
	t.Run("disabled", func(t *testing.T) {
		base := startZone(t, map[string][]string{"stay.test": {"127.0.0.1"}})
		port := listenBanner(t, "127.0.0.1", "0", "one")
		listenBanner(t, "127.0.0.2", port, "two")
		d := newDNSTestDialer(t, nil, base, nil)
		target := net.JoinHostPort("stay.test", port)

		conn, err := d.Dial(context.Background(), "tcp", target)
		require.NoError(t, err)
		require.Equal(t, "one", readBanner(t, conn))

		base.set("stay.test", []string{"127.0.0.2"})
		time.Sleep(150 * time.Millisecond)
		conn, err = d.Dial(context.Background(), "tcp", target)
		require.NoError(t, err)
		require.Equal(t, "one", readBanner(t, conn), "default keeps the cached address")
	})
}

// TestResolutionCacheExpiryFailedRelookupDoesNotDialStaleIP ensures that after
// a cached answer expires, a failed re-lookup fails the dial instead of
// connecting to the old address.
func TestResolutionCacheExpiryFailedRelookupDoesNotDialStaleIP(t *testing.T) {
	base := startZone(t, map[string][]string{"gone.test": {"127.0.0.1"}})
	addr, conns := countingListener(t)
	_, port, _ := net.SplitHostPort(addr)
	d := newDNSTestDialer(t, nil, base, func(o *Options) { o.ResolutionCacheExpiry = 100 * time.Millisecond })
	target := net.JoinHostPort("gone.test", port)

	conn, err := d.Dial(context.Background(), "tcp", target)
	require.NoError(t, err)
	_ = conn.Close()
	require.Eventually(t, func() bool { return conns.Load() == 1 }, time.Second, 10*time.Millisecond)

	base.set("gone.test", nil)
	base.setRcode(dns.RcodeServerFailure)
	time.Sleep(150 * time.Millisecond)
	_, err = d.Dial(context.Background(), "tcp", target)
	require.True(t, errkit.Is(err, ErrDNSResolveFailed), "got %v", err)
	require.EqualValues(t, 1, conns.Load(), "dialed the expired address")
}

// TestResolutionCacheExpiryWrapOutlivesAnswer ensures a DialWrap built from a
// cached answer is not reused after that answer expired and the name was
// resolved again to other addresses.
func TestResolutionCacheExpiryWrapOutlivesAnswer(t *testing.T) {
	base := startZone(t, map[string][]string{"late.test": {"127.0.0.1"}})
	port := listenBanner(t, "127.0.0.1", "0", "one")
	listenBanner(t, "127.0.0.2", port, "two")
	d := newDNSTestDialer(t, nil, base, func(o *Options) { o.ResolutionCacheExpiry = 400 * time.Millisecond })
	target := net.JoinHostPort("late.test", port)

	_, err := d.GetDNSData("late.test")
	require.NoError(t, err)
	time.Sleep(200 * time.Millisecond)
	// built from the cached answer, so it expires after the answer does
	conn, err := d.Dial(context.Background(), "tcp", target)
	require.NoError(t, err)
	require.Equal(t, "one", readBanner(t, conn))

	base.set("late.test", []string{"127.0.0.2"})
	time.Sleep(250 * time.Millisecond)
	data, err := d.GetDNSData("late.test")
	require.NoError(t, err)
	require.Equal(t, []string{"127.0.0.2"}, data.A)

	conn, err = d.Dial(context.Background(), "tcp", target)
	require.NoError(t, err)
	require.Equal(t, "two", readBanner(t, conn), "reused the wrap of the expired answer")
}
