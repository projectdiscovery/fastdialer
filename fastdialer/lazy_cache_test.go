package fastdialer

import (
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestNewDialerDoesNotPreallocateCaches ensures creating a dialer doesn't
// allocate the full-sized map of each empty gcache cache.
func TestNewDialerDoesNotPreallocateCaches(t *testing.T) {
	options := DefaultOptions
	options.ResolversFile = false
	options.HostsFile = false
	options.EnableFallback = false
	options.BaseResolvers = []string{"127.0.0.1:53"}
	options.WithDialerHistory = true
	options.DNSNegativeCacheTTL = time.Second
	options.MaxTemporaryErrors = 1
	options.MaxTemporaryToPermanentDuration = time.Second

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	d, err := NewDialer(options)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	t.Cleanup(d.Close)

	allocated := after.TotalAlloc - before.TotalAlloc
	require.Less(t, allocated, uint64(4<<20), "NewDialer allocated %d bytes", allocated)
}
