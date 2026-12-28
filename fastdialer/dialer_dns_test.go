package fastdialer

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/stretchr/testify/require"
)

// zone is a DNS server for tests. It answers from records, gives names
// missing from them rcode, and counts the queries for each name.
type zone struct {
	addr    string
	records map[string][]string
	rcode   int
	delay   time.Duration

	mu      sync.Mutex
	queries map[string]int
	total   atomic.Int32
}

// startZone starts a zone answering NXDOMAIN for the names missing from
// records.
func startZone(t *testing.T, records map[string][]string) *zone {
	t.Helper()
	return startZoneWith(t, records, dns.RcodeNameError, 0)
}

func startZoneWith(t *testing.T, records map[string][]string, rcode int, delay time.Duration) *zone {
	t.Helper()
	copied := make(map[string][]string, len(records))
	for name, addrs := range records {
		copied[name] = slices.Clone(addrs)
	}
	z := &zone{records: copied, rcode: rcode, delay: delay, queries: map[string]int{}}
	z.addr = serveDNS(t, dns.HandlerFunc(z.handle))
	return z
}

// set replaces the addresses of name. A nil addrs removes the name, so later
// queries get the zone's rcode.
func (z *zone) set(name string, addrs []string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if addrs == nil {
		delete(z.records, name)
		return
	}
	z.records[name] = slices.Clone(addrs)
}

// setRcode sets the rcode returned for names missing from the zone.
func (z *zone) setRcode(rcode int) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.rcode = rcode
}

// serveDNS starts a DNS server answering with handler and returns its
// address.
func serveDNS(t *testing.T, handler dns.Handler) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	go func() { _ = server.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func (z *zone) handle(w dns.ResponseWriter, r *dns.Msg) {
	if z.delay > 0 {
		time.Sleep(z.delay)
	}
	msg := new(dns.Msg)
	msg.SetReply(r)
	q := r.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	z.total.Add(1)
	z.mu.Lock()
	z.queries[name]++
	addrs, ok := z.records[name]
	if ok {
		addrs = slices.Clone(addrs)
	}
	rcode := z.rcode
	z.mu.Unlock()

	if !ok {
		msg.Rcode = rcode
		_ = w.WriteMsg(msg)
		return
	}
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		switch {
		case q.Qtype == dns.TypeA && ip.To4() != nil:
			msg.Answer = append(msg.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: ip.To4()})
		case q.Qtype == dns.TypeAAAA && ip.To4() == nil:
			msg.Answer = append(msg.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: ip})
		}
	}
	_ = w.WriteMsg(msg)
}

// count returns the number of queries for name.
func (z *zone) count(name string) int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.queries[name]
}

// newDNSTestDialer returns a dialer asking base, and system as its system
// resolver when it is not nil.
func newDNSTestDialer(t *testing.T, system, base *zone, mutate func(*Options)) *Dialer {
	t.Helper()
	options := DefaultOptions
	options.BaseResolvers = []string{base.addr}
	options.ResolversFile = false
	options.HostsFile = false
	options.EnableFallback = false
	options.MaxRetries = 2
	if mutate != nil {
		mutate(&options)
	}
	d, err := NewDialer(options)
	require.NoError(t, err)
	t.Cleanup(d.Close)
	if system != nil {
		d.dnsclient.Close()
		require.NoError(t, d.initResolvers([]string{system.addr}, options.BaseResolvers, options.MaxRetries))
	}
	return d
}

// TestLookupNXDomainCost ensures a name that doesn't exist costs one A and
// AAAA query per source, no retries, and nothing more within the negative
// cache TTL.
func TestLookupNXDomainCost(t *testing.T) {
	t.Run("one source", func(t *testing.T) {
		base := startZone(t, nil)
		d := newDNSTestDialer(t, nil, base, func(o *Options) { o.MaxRetries = 5 })
		_, err := d.GetDNSData("missing.test")
		require.True(t, errkit.Is(err, ResolveHostError), "got %v", err)
		require.LessOrEqual(t, base.count("missing.test"), 2)
		require.NotEqual(t, errkit.ErrKindNetworkTemporary, errkit.GetErrorKind(err))

		asked := base.total.Load()
		_, err = d.GetDNSData("missing.test")
		require.True(t, errkit.Is(err, ResolveHostError))
		require.Equal(t, asked, base.total.Load(), "answered from the negative cache")
	})
	t.Run("two sources", func(t *testing.T) {
		system, base := startZone(t, nil), startZone(t, nil)
		d := newDNSTestDialer(t, system, base, func(o *Options) { o.MaxRetries = 5 })
		_, err := d.GetDNSData("missing.test")
		require.True(t, errkit.Is(err, ResolveHostError), "got %v", err)
		// both queries of the lookup, and the A query that confirms it
		require.LessOrEqual(t, system.count("missing.test")+base.count("missing.test"), 3)
		require.GreaterOrEqual(t, system.count("missing.test"), 1)
		require.GreaterOrEqual(t, base.count("missing.test"), 1)

		asked := system.total.Load() + base.total.Load()
		_, err = d.GetDNSData("missing.test")
		require.True(t, errkit.Is(err, ResolveHostError))
		require.Equal(t, asked, system.total.Load()+base.total.Load(), "answered from the negative cache")
	})
}

// TestLookupSplitHorizon ensures names only the system resolver knows always
// resolve, though the base resolver answers NXDOMAIN for them, and names only
// the base resolver knows resolve too.
func TestLookupSplitHorizon(t *testing.T) {
	internal, public := map[string][]string{}, map[string][]string{}
	for i := 0; i < 20; i++ {
		internal[fmt.Sprintf("app%d.corp.internal", i)] = []string{fmt.Sprintf("10.0.0.%d", i+1)}
		public[fmt.Sprintf("www%d.example.com", i)] = []string{fmt.Sprintf("192.0.2.%d", i+1)}
	}
	system, base := startZone(t, internal), startZone(t, public)
	d := newDNSTestDialer(t, system, base, nil)
	for name, addrs := range internal {
		data, err := d.GetDNSData(name)
		require.NoError(t, err, name)
		require.Equal(t, addrs, data.A, name)
	}
	for name, addrs := range public {
		data, err := d.GetDNSData(name)
		require.NoError(t, err, name)
		require.Equal(t, addrs, data.A, name)
	}
}

// TestLookupTimedOutAIsNotCached ensures an A query that timed out doesn't
// leave an AAAA answer cached as if the name had no IPv4 address.
func TestLookupTimedOutAIsNotCached(t *testing.T) {
	var timeoutA atomic.Bool
	timeoutA.Store(true)
	addr := serveDNS(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		if q.Qtype == dns.TypeA && timeoutA.Load() {
			return
		}
		msg := new(dns.Msg)
		msg.SetReply(r)
		if q.Qtype == dns.TypeA {
			msg.Answer = append(msg.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.1")})
		} else {
			msg.Answer = append(msg.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::1")})
		}
		_ = w.WriteMsg(msg)
	}))
	base := &zone{addr: addr}
	d := newDNSTestDialer(t, nil, base, func(o *Options) { o.MaxRetries = 1 })

	_, err := d.GetDNSData("v6.test")
	require.True(t, errkit.Is(err, ErrDNSResolveFailed), "got %v", err)
	require.False(t, errkit.Is(err, ResolveHostError))
	require.Equal(t, errkit.ErrKindNetworkTemporary, errkit.GetErrorKind(err))
	_, cacheErr := d.mDnsCache.GetIFPresent("v6.test")
	require.Error(t, cacheErr, "a failed lookup is cached")

	timeoutA.Store(false)
	data, err := d.GetDNSData("v6.test")
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.1"}, data.A)
	require.Equal(t, []string{"2001:db8::1"}, data.AAAA)
}

// TestLookupSearchNegativeDoesNotShadowDirect ensures a negative answer for a
// search candidate from the system resolvers doesn't hide the name from the
// base resolvers on a direct lookup.
func TestLookupSearchNegativeDoesNotShadowDirect(t *testing.T) {
	system := startZone(t, nil)
	base := startZone(t, map[string][]string{"svc.corp.internal": {"192.0.2.5"}})
	d := newDNSTestDialer(t, system, base, nil)
	d.searchDomains, d.ndots = []string{"corp.internal"}, 5

	_, err := d.GetDNSData("svc")
	require.True(t, errkit.Is(err, ResolveHostError), "got %v", err)

	data, err := d.GetDNSData("svc.corp.internal")
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.5"}, data.A)
}

// TestLookupSearchDomains ensures, with a Kubernetes resolv.conf (ndots:5 and
// three search domains), that the search candidates of an external name cost
// one query each and go to the system resolver only.
func TestLookupSearchDomains(t *testing.T) {
	search := []string{"ns.svc.cluster.local", "svc.cluster.local", "cluster.local"}
	records := map[string][]string{
		"api.example.com":            {"192.0.2.10"},
		"redis.ns.svc.cluster.local": {"10.96.0.20"},
	}
	system, base := startZone(t, records), startZone(t, records)
	d := newDNSTestDialer(t, system, base, nil)
	d.searchDomains, d.ndots = search, 5

	data, err := d.GetDNSData("api.example.com")
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.10"}, data.A)
	for _, domain := range search {
		candidate := "api.example.com." + domain
		require.Equal(t, 1, system.count(candidate), candidate)
		require.Zero(t, base.count(candidate), candidate)
	}
	require.Equal(t, 2, system.count("api.example.com")+base.count("api.example.com"))

	data, err = d.GetDNSData("redis")
	require.NoError(t, err)
	require.Equal(t, []string{"10.96.0.20"}, data.A)
	require.Zero(t, base.total.Load()-int32(base.count("api.example.com")))
}

// TestLookupUnconfirmedNegativeNotCached ensures a name one source says
// doesn't exist isn't cached as such while the other source gives no
// definitive answer: it may know the name, as with split-horizon DNS.
func TestLookupUnconfirmedNegativeNotCached(t *testing.T) {
	system, base := startZoneWith(t, nil, dns.RcodeServerFailure, 0), startZone(t, nil)
	d := newDNSTestDialer(t, system, base, nil)
	_, err := d.GetDNSData("app.corp.internal")
	require.True(t, errkit.Is(err, ResolveHostError), "got %v", err)

	asked := system.total.Load()
	_, err = d.GetDNSData("app.corp.internal")
	require.True(t, errkit.Is(err, ResolveHostError), "got %v", err)
	require.Greater(t, system.total.Load(), asked, "answered from the negative cache")
}

// TestLookupIPv6OnlyStatus ensures a name with only an IPv6 address has the
// status of its AAAA answer, though the A query got NXDOMAIN.
func TestLookupIPv6OnlyStatus(t *testing.T) {
	addr := serveDNS(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		q := r.Question[0]
		if q.Qtype == dns.TypeAAAA {
			msg.Answer = append(msg.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::1")})
		} else {
			msg.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(msg)
	}))
	d := newDNSTestDialer(t, nil, &zone{addr: addr}, nil)
	data, err := d.GetDNSData("v6only.test")
	require.NoError(t, err)
	require.Equal(t, []string{"2001:db8::1"}, data.AAAA)
	require.Equal(t, dns.RcodeToString[dns.RcodeSuccess], data.StatusCode)
	require.Equal(t, dns.RcodeSuccess, data.StatusCodeRaw)
}

// TestLookupFailureIsTemporary ensures resolvers that give no definitive
// answer make a temporary error that isn't cached.
func TestLookupFailureIsTemporary(t *testing.T) {
	base := startZoneWith(t, nil, dns.RcodeServerFailure, 0)
	d := newDNSTestDialer(t, nil, base, nil)
	_, err := d.GetDNSData("flaky.test")
	require.True(t, errkit.Is(err, ErrDNSResolveFailed), "got %v", err)
	require.False(t, errkit.Is(err, ResolveHostError))
	require.Equal(t, errkit.ErrKindNetworkTemporary, errkit.GetErrorKind(err))

	asked := base.total.Load()
	_, err = d.GetDNSData("flaky.test")
	require.True(t, errkit.Is(err, ErrDNSResolveFailed))
	require.Greater(t, base.total.Load(), asked, "a failure isn't cached")
}

// TestLookupsShareOneResolution ensures concurrent lookups of a name send one
// resolution upstream.
func TestLookupsShareOneResolution(t *testing.T) {
	base := startZoneWith(t, map[string][]string{"shared.test": {"192.0.2.1"}}, dns.RcodeNameError, 50*time.Millisecond)
	d := newDNSTestDialer(t, nil, base, nil)
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data, err := d.GetDNSData("shared.test")
			require.NoError(t, err)
			require.Equal(t, []string{"192.0.2.1"}, data.A)
		}()
	}
	wg.Wait()
	require.Equal(t, 2, base.count("shared.test"), "one A and one AAAA query")
}

// TestLookupTakesOneRoundTrip ensures the A and AAAA queries of a lookup go
// out together.
func TestLookupTakesOneRoundTrip(t *testing.T) {
	const delay = 100 * time.Millisecond
	base := startZoneWith(t, map[string][]string{"dual.test": {"192.0.2.1", "2001:db8::1"}}, dns.RcodeNameError, delay)
	d := newDNSTestDialer(t, nil, base, nil)
	start := time.Now()
	data, err := d.GetDNSData("dual.test")
	require.NoError(t, err)
	require.Less(t, time.Since(start), 2*delay-10*time.Millisecond)
	require.Equal(t, []string{"192.0.2.1"}, data.A)
	require.Equal(t, []string{"2001:db8::1"}, data.AAAA)
}

func TestNegativeCacheTTL(t *testing.T) {
	t.Run("expires", func(t *testing.T) {
		base := startZone(t, nil)
		d := newDNSTestDialer(t, nil, base, func(o *Options) { o.DNSNegativeCacheTTL = 100 * time.Millisecond })
		_, _ = d.GetDNSData("gone.test")
		asked := base.total.Load()
		_, _ = d.GetDNSData("gone.test")
		require.Equal(t, asked, base.total.Load())
		time.Sleep(150 * time.Millisecond)
		_, _ = d.GetDNSData("gone.test")
		require.Greater(t, base.total.Load(), asked)
	})
	t.Run("disabled", func(t *testing.T) {
		base := startZone(t, nil)
		d := newDNSTestDialer(t, nil, base, func(o *Options) { o.DNSNegativeCacheTTL = -1 })
		_, _ = d.GetDNSData("gone.test")
		asked := base.total.Load()
		_, _ = d.GetDNSData("gone.test")
		require.Greater(t, base.total.Load(), asked)
	})
}

// TestCacheMemoryMaxItems ensures the option, ignored before, bounds the DNS
// cache.
func TestCacheMemoryMaxItems(t *testing.T) {
	records := map[string][]string{}
	for i := 0; i < 10; i++ {
		records[fmt.Sprintf("h%d.test", i)] = []string{"192.0.2.1"}
	}
	base := startZone(t, records)
	d := newDNSTestDialer(t, nil, base, func(o *Options) { o.CacheMemoryMaxItems = 3 })
	for name := range records {
		_, err := d.GetDNSData(name)
		require.NoError(t, err)
	}
	require.LessOrEqual(t, d.mDnsCache.Len(false), 3)
}

// TestCachedDNSDataIsTrimmed ensures cached answers leave out the raw DNS
// messages.
func TestCachedDNSDataIsTrimmed(t *testing.T) {
	base := startZone(t, map[string][]string{"trim.test": {"192.0.2.1"}})
	d := newDNSTestDialer(t, nil, base, nil)
	for i := 0; i < 2; i++ {
		data, err := d.GetDNSData("trim.test")
		require.NoError(t, err)
		require.Empty(t, data.Raw)
		require.Nil(t, data.RawResp)
		require.Equal(t, "trim.test", data.Host)
		require.NotEmpty(t, data.Resolver)
	}
}

// TestDialStopsWaitingOnResolution ensures a dial whose context ends stops
// waiting for the resolution of its host.
func TestDialStopsWaitingOnResolution(t *testing.T) {
	base := startZoneWith(t, map[string][]string{"slow.test": {"127.0.0.1"}}, dns.RcodeNameError, 500*time.Millisecond)
	d := newDNSTestDialer(t, nil, base, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := d.Dial(ctx, "tcp", "slow.test:80")
	require.Error(t, err)
	require.Less(t, time.Since(start), 300*time.Millisecond)
}

// TestLookupLyingResolver ensures one resolver of several that answers that
// every name doesn't exist, or has no address, can't decide alone, while a
// name that doesn't exist is settled by the two queries of the lookup. An
// AAAA answer without records isn't checked, since most names have none, so
// the one that lies that way can cost a name its IPv6 addresses, not its IPv4
// ones.
func TestLookupLyingResolver(t *testing.T) {
	records := map[string][]string{"dual.test": {"192.0.2.100", "2001:db8::100"}}
	for i := 0; i < 20; i++ {
		records[fmt.Sprintf("host%d.test", i)] = []string{fmt.Sprintf("192.0.2.%d", i+1)}
	}
	for _, liar := range []struct {
		name  string
		rcode int
	}{
		{"nxdomain", dns.RcodeNameError},
		{"empty noerror", dns.RcodeSuccess},
	} {
		t.Run(liar.name, func(t *testing.T) {
			lying := startZoneWith(t, nil, liar.rcode, 0)
			honest1, honest2 := startZone(t, records), startZone(t, records)
			d := newDNSTestDialer(t, nil, honest1, func(o *Options) {
				o.BaseResolvers = []string{lying.addr, honest1.addr, honest2.addr}
			})
			for name, addrs := range records {
				data, err := d.GetDNSData(name)
				require.NoError(t, err, name)
				got := append(slices.Clone(data.A), data.AAAA...)
				if liar.rcode == dns.RcodeSuccess {
					require.Equal(t, addrs[:1], data.A, name)
					require.Subset(t, addrs, got, name)
					continue
				}
				require.ElementsMatch(t, addrs, got, name)
			}
		})
	}
	t.Run("a name that doesn't exist", func(t *testing.T) {
		zones := []*zone{startZone(t, nil), startZone(t, nil), startZone(t, nil)}
		d := newDNSTestDialer(t, nil, zones[0], func(o *Options) {
			o.BaseResolvers = []string{zones[0].addr, zones[1].addr, zones[2].addr}
		})
		for i := 0; i < 10; i++ {
			name := fmt.Sprintf("missing%d.test", i)
			_, err := d.GetDNSData(name)
			require.True(t, errkit.Is(err, ResolveHostError), "got %v", err)
			total, asked := 0, 0
			for _, z := range zones {
				total += z.count(name)
				if z.count(name) > 0 {
					asked++
				}
			}
			// A and AAAA, and one more query when both went to one resolver
			require.LessOrEqual(t, total, 3, name)
			require.GreaterOrEqual(t, asked, 2, name)
		}
	})
}

func TestResolutionCacheExpiry(t *testing.T) {
	t.Run("expires", func(t *testing.T) {
		base := startZone(t, map[string][]string{"ttl.test": {"192.0.2.1"}})
		d := newDNSTestDialer(t, nil, base, func(o *Options) { o.ResolutionCacheExpiry = 100 * time.Millisecond })
		data, err := d.GetDNSData("ttl.test")
		require.NoError(t, err)
		require.Equal(t, []string{"192.0.2.1"}, data.A)

		asked := base.total.Load()
		data, err = d.GetDNSData("ttl.test")
		require.NoError(t, err)
		require.Equal(t, []string{"192.0.2.1"}, data.A)
		require.Equal(t, asked, base.total.Load(), "answered from the DNS cache")

		base.set("ttl.test", []string{"192.0.2.2"})
		time.Sleep(150 * time.Millisecond)
		data, err = d.GetDNSData("ttl.test")
		require.NoError(t, err)
		require.Equal(t, []string{"192.0.2.2"}, data.A)
		require.Greater(t, base.total.Load(), asked)
	})
	t.Run("disabled", func(t *testing.T) {
		base := startZone(t, map[string][]string{"keep.test": {"192.0.2.1"}})
		d := newDNSTestDialer(t, nil, base, nil)
		_, err := d.GetDNSData("keep.test")
		require.NoError(t, err)

		asked := base.total.Load()
		base.set("keep.test", []string{"192.0.2.2"})
		time.Sleep(150 * time.Millisecond)
		data, err := d.GetDNSData("keep.test")
		require.NoError(t, err)
		require.Equal(t, []string{"192.0.2.1"}, data.A)
		require.Equal(t, asked, base.total.Load(), "successful answers stay cached")
	})
}

// TestResolutionCacheExpiryFailedRelookup ensures a name whose cached answer
// expired is not answered from that answer when the new lookup fails.
func TestResolutionCacheExpiryFailedRelookup(t *testing.T) {
	base := startZone(t, map[string][]string{"flaky.test": {"192.0.2.1"}})
	d := newDNSTestDialer(t, nil, base, func(o *Options) { o.ResolutionCacheExpiry = 100 * time.Millisecond })
	data, err := d.GetDNSData("flaky.test")
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.1"}, data.A)

	base.set("flaky.test", nil)
	base.setRcode(dns.RcodeServerFailure)
	time.Sleep(150 * time.Millisecond)
	_, err = d.GetDNSData("flaky.test")
	require.True(t, errkit.Is(err, ErrDNSResolveFailed), "got %v", err)
	_, cacheErr := d.mDnsCache.GetIFPresent("flaky.test")
	require.Error(t, cacheErr, "the expired answer was reused")
}

// TestResolutionCacheExpiryHybrid ensures the expiry applies to the hybrid
// and disk DNS caches too.
func TestResolutionCacheExpiryHybrid(t *testing.T) {
	for _, cacheType := range []CacheType{Hybrid, Disk} {
		base := startZone(t, map[string][]string{"hyb.test": {"192.0.2.1"}})
		d := newDNSTestDialer(t, nil, base, func(o *Options) {
			o.CacheType = cacheType
			o.ResolutionCacheExpiry = 2 * time.Second
		})
		data, err := d.GetDNSData("hyb.test")
		require.NoError(t, err)
		require.Equal(t, []string{"192.0.2.1"}, data.A)

		base.set("hyb.test", []string{"192.0.2.2"})
		time.Sleep(2200 * time.Millisecond)
		data, err = d.GetDNSData("hyb.test")
		require.NoError(t, err)
		require.Equal(t, []string{"192.0.2.2"}, data.A, "cache type %v", cacheType)
	}
}
