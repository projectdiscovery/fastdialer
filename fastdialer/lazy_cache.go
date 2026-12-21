package fastdialer

import (
	"sync"
	"time"

	"github.com/projectdiscovery/gcache"
)

// lazyCache builds its gcache on the first write, so an empty cache doesn't
// allocate its pre-sized map until something is stored.
type lazyCache[K comparable, V any] struct {
	gcache.Cache[K, V]
	mu    sync.RWMutex
	inner gcache.Cache[K, V]
	build func() gcache.Cache[K, V]
}

var _ gcache.Cache[string, string] = (*lazyCache[string, string])(nil)

func newLazyCache[K comparable, V any](build func() gcache.Cache[K, V]) gcache.Cache[K, V] {
	return &lazyCache[K, V]{build: build}
}

func (c *lazyCache[K, V]) get() gcache.Cache[K, V] {
	c.mu.RLock()
	inner := c.inner
	c.mu.RUnlock()
	if inner != nil {
		return inner
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inner == nil {
		c.inner = c.build()
	}
	return c.inner
}

func (c *lazyCache[K, V]) present() gcache.Cache[K, V] {
	c.mu.RLock()
	inner := c.inner
	c.mu.RUnlock()
	return inner
}

func (c *lazyCache[K, V]) Set(key K, value V) error {
	return c.get().Set(key, value)
}

func (c *lazyCache[K, V]) SetWithExpire(key K, value V, expiration time.Duration) error {
	return c.get().SetWithExpire(key, value, expiration)
}

func (c *lazyCache[K, V]) Get(key K) (V, error) {
	return c.get().Get(key)
}

func (c *lazyCache[K, V]) GetIFPresent(key K) (V, error) {
	var zero V
	inner := c.present()
	if inner == nil {
		return zero, gcache.KeyNotFoundError
	}
	return inner.GetIFPresent(key)
}

func (c *lazyCache[K, V]) GetALL(checkExpired bool) map[K]V {
	inner := c.present()
	if inner == nil {
		return map[K]V{}
	}
	return inner.GetALL(checkExpired)
}

func (c *lazyCache[K, V]) Remove(key K) bool {
	inner := c.present()
	if inner == nil {
		return false
	}
	return inner.Remove(key)
}

func (c *lazyCache[K, V]) Purge() {
	if inner := c.present(); inner != nil {
		inner.Purge()
	}
}

func (c *lazyCache[K, V]) Keys(checkExpired bool) []K {
	inner := c.present()
	if inner == nil {
		return nil
	}
	return inner.Keys(checkExpired)
}

func (c *lazyCache[K, V]) Len(checkExpired bool) int {
	inner := c.present()
	if inner == nil {
		return 0
	}
	return inner.Len(checkExpired)
}

func (c *lazyCache[K, V]) Has(key K) bool {
	inner := c.present()
	if inner == nil {
		return false
	}
	return inner.Has(key)
}

func (c *lazyCache[K, V]) HitCount() uint64 {
	if inner := c.present(); inner != nil {
		return inner.HitCount()
	}
	return 0
}

func (c *lazyCache[K, V]) MissCount() uint64 {
	if inner := c.present(); inner != nil {
		return inner.MissCount()
	}
	return 0
}

func (c *lazyCache[K, V]) LookupCount() uint64 {
	if inner := c.present(); inner != nil {
		return inner.LookupCount()
	}
	return 0
}

func (c *lazyCache[K, V]) HitRate() float64 {
	if inner := c.present(); inner != nil {
		return inner.HitRate()
	}
	return 0
}
