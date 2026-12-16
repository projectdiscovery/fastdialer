package fastdialer

import (
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/gcache"
	"github.com/stretchr/testify/require"
)

// TestLazyCacheBuildsOnFirstWrite ensures reads of an empty cache don't build
// it, and the cache works and keeps its capacity after the first write.
func TestLazyCacheBuildsOnFirstWrite(t *testing.T) {
	builds := 0
	cache := newLazyCache(func() gcache.Cache[string, int] {
		builds++
		return gcache.New[string, int](2).LRU().Build()
	})

	_, err := cache.GetIFPresent("a")
	require.ErrorIs(t, err, gcache.KeyNotFoundError)
	require.False(t, cache.Has("a"))
	require.False(t, cache.Remove("a"))
	require.Zero(t, cache.Len(false))
	require.Empty(t, cache.GetALL(false))
	require.Zero(t, cache.HitCount())
	require.Zero(t, cache.MissCount())
	require.Zero(t, cache.LookupCount())
	require.Zero(t, cache.HitRate())
	cache.Purge()
	require.Zero(t, builds, "reads built the cache")

	require.NoError(t, cache.Set("a", 1))
	require.Equal(t, 1, builds)
	value, err := cache.GetIFPresent("a")
	require.NoError(t, err)
	require.Equal(t, 1, value)
	require.True(t, cache.Has("a"))
	require.Equal(t, 1, cache.Len(false))

	require.NoError(t, cache.Set("b", 2))
	require.NoError(t, cache.Set("c", 3))
	require.Equal(t, 2, cache.Len(false), "capacity changed")
	_, err = cache.GetIFPresent("a")
	require.ErrorIs(t, err, gcache.KeyNotFoundError, "least recently used entry wasn't evicted")

	require.True(t, cache.Remove("b"))
	require.False(t, cache.Has("b"))
	cache.Purge()
	require.Zero(t, cache.Len(false))

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			_, _ = cache.GetIFPresent("key")
			_ = cache.Len(false)
			_ = cache.HitCount()
			_ = cache.MissCount()
		}(i)
		go func(i int) {
			defer wg.Done()
			_ = cache.Set("key", i)
			_ = cache.SetWithExpire("key", i, time.Second)
		}(i)
	}
	wg.Wait()
}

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
