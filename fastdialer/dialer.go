package fastdialer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	gounit "github.com/docker/go-units"
	"github.com/miekg/dns"
	"github.com/projectdiscovery/gcache"
	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/retryabledns"
	cryptoutil "github.com/projectdiscovery/utils/crypto"
	"github.com/projectdiscovery/utils/env"
	"github.com/zmap/zcrypto/encoding/asn1"
	ztls "github.com/zmap/zcrypto/tls"
	"golang.org/x/net/proxy"

	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/fastdialer/fastdialer/metafiles"
	"github.com/projectdiscovery/fastdialer/fastdialer/utils"
)

// option to disable ztls fallback in case of handshake error
// reads from env variable DISABLE_ZTLS_FALLBACK
var (
	disableZTLSFallback = false
	MaxDNSCacheSize     int64
	// MaxDNSItems is the number of names the in-memory DNS cache holds when
	// Options.CacheMemoryMaxItems is not set. The MAX_DNS_ITEMS environment
	// variable sets it.
	MaxDNSItems = DefaultMaxDNSItems
	// MaxDialCacheSize is the number of addresses whose dial state is kept
	// when Options.DialCacheMaxItems is not set.
	MaxDialCacheSize = DefaultMaxDialCacheItems
)

func init() {
	// enable permissive parsing for ztls, so that it can allow permissive parsing for X509 certificates
	asn1.AllowPermissiveParsing = true
	disableZTLSFallback = env.GetEnvOrDefault("DISABLE_ZTLS_FALLBACK", false)
	maxCacheSize := env.GetEnvOrDefault("MAX_DNS_CACHE_SIZE", "10mb")
	maxDnsCacheSize, err := gounit.FromHumanSize(maxCacheSize)
	if err != nil {
		panic(err)
	}
	MaxDNSCacheSize = maxDnsCacheSize
	MaxDNSItems = env.GetEnvOrDefault("MAX_DNS_ITEMS", DefaultMaxDNSItems)

	// Register DNS types with gob encoder
	gob.Register(&dns.SOA{})
	gob.Register(&dns.A{})
	gob.Register(&dns.AAAA{})
	gob.Register(&dns.CNAME{})
	gob.Register(&dns.MX{})
	gob.Register(&dns.NS{})
	gob.Register(&dns.PTR{})
	gob.Register(&dns.SRV{})
	gob.Register(&dns.TXT{})
	gob.Register(&dns.CAA{})
	gob.Register(&dns.DNSKEY{})
	gob.Register(&dns.DS{})
	gob.Register(&dns.NSEC{})
	gob.Register(&dns.NSEC3{})
	gob.Register(&dns.RRSIG{})
	gob.Register(&dns.TLSA{})
	gob.Register(&dns.OPT{})
}

// Dialer structure containing data information
type Dialer struct {
	options *Options
	// dnsclient asks all the resolvers, the system and the base ones
	dnsclient *retryabledns.Client
	// sysClient and baseClient ask the system and the base resolvers alone.
	// They are set only when both sources have resolvers, see resolve.go.
	sysClient  *retryabledns.Client
	baseClient *retryabledns.Client
	// systemResolvers are the system resolvers, as dnsclient names them in
	// its answers
	systemResolvers map[string]struct{}
	// memory typed cache
	mDnsCache gcache.Cache[string, *retryabledns.DNSData]
	// negDnsCache holds the names that recently had no address
	negDnsCache gcache.Cache[string, struct{}]
	// memory/disk untyped ([]byte) cache
	hmDnsCache    *hybrid.HybridMap
	hostsFileData *hybrid.HybridMap
	// dialerHistory maps a hostname to the ip it was last dialed at
	dialerHistory     gcache.Cache[string, string]
	dialerTLSData     *hybrid.HybridMap
	dialer            *net.Dialer
	proxyDialer       *proxy.Dialer
	networkpolicy     *networkpolicy.NetworkPolicy
	searchDomains     []string
	ndots             int
	dialCache         gcache.Cache[string, *utils.DialWrap]
	dialTimeoutErrors gcache.Cache[string, *atomic.Uint32]
	// dialErrorTTL is Options.DialErrorCacheTTL
	dialErrorTTL time.Duration
	// tlsQuirks holds the addresses whose TLS handshake needed a fallback
	tlsQuirks gcache.Cache[string, tlsQuirk]

	// resolutionsGroup shares a resolution among concurrent lookups of a name
	resolutionsGroup *singleflight.Group
	// wrapGroup shares the creation of the DialWrap of an address among
	// concurrent dials, so they all wait on its first connection
	wrapGroup singleflight.Group
}

// NewDialer instance
func NewDialer(options Options) (*Dialer, error) {
	var systemResolvers []string
	var searchDomains []string
	var ndots = options.Ndots
	if ndots <= 0 {
		ndots = DefaultNdots
	}

	// the system resolvers are one source of answers, the base resolvers the
	// other
	if options.ResolversFile {
		systemConfig, err := loadResolverFile(options)
		if err == nil && systemConfig != nil {
			if len(systemConfig.Resolvers) > 0 {
				systemResolvers = systemConfig.Resolvers
			}

			if len(systemConfig.SearchDomains) > 0 {
				searchDomains = systemConfig.SearchDomains
			}

			if systemConfig.Ndots > 0 {
				ndots = systemConfig.Ndots
			}
		}
	}

	dialCacheSize := options.DialCacheMaxItems
	if dialCacheSize <= 0 {
		dialCacheSize = MaxDialCacheSize
	}
	dnsCacheSize := options.CacheMemoryMaxItems
	if dnsCacheSize <= 0 {
		dnsCacheSize = MaxDNSItems
	}

	var err error
	var dialerHistory gcache.Cache[string, string]
	if options.WithDialerHistory {
		// in memory: a disk store serialised every dial on its write lock
		dialerHistory = newLazyCache(func() gcache.Cache[string, string] {
			return gcache.New[string, string](dialCacheSize).LRU().Build()
		})
	}
	// when loading in memory set max size to 10 MB
	var (
		hmDnsCache *hybrid.HybridMap
		dnsCache   gcache.Cache[string, *retryabledns.DNSData]
	)

	switch options.CacheType {
	case Hybrid, Disk:
		hmOptions := hybrid.DefaultHybridOptions
		if options.ResolutionCacheExpiry > 0 {
			// the memory layer of a hybrid map evicts to disk without an
			// expiry, so keep every answer on disk, where it has one
			hmOptions.Type = hybrid.Disk
			hmOptions.DiskExpirationTime = options.ResolutionCacheExpiry
		}
		hmDnsCache, err = hybrid.New(hmOptions)
		if err != nil {
			return nil, err
		}
	default: // Memory
		dnsCache = newLazyCache(func() gcache.Cache[string, *retryabledns.DNSData] {
			return buildDNSCache(dnsCacheSize, options.ResolutionCacheExpiry)
		})
	}

	var dialerTLSData *hybrid.HybridMap
	if options.WithTLSData {
		dialerTLSData, err = hybrid.New(hybrid.DefaultDiskOptions)
		if err != nil {
			return nil, err
		}
	}

	var dialer *net.Dialer
	if options.Dialer != nil {
		dialer = options.Dialer
	} else {
		dialer = &net.Dialer{
			Timeout:   options.DialerTimeout,
			KeepAlive: options.DialerKeepAlive,
		}
	}

	var hostsFileData *hybrid.HybridMap
	// load hardcoded values from host file
	if options.HostsFile {
		var err error
		if options.CacheType == Memory {
			hostsFileData, err = metafiles.GetHostsFileDnsData(metafiles.InMemory)
		} else {
			hostsFileData, err = metafiles.GetHostsFileDnsData(metafiles.Hybrid)
		}
		if options.Logger != nil && err != nil {
			options.Logger.Printf("could not load hosts file: %s\n", err)
		}
	}
	var np *networkpolicy.NetworkPolicy
	if options.NetworkPolicy != nil {
		np = options.NetworkPolicy
	} else {
		np, err = createNetworkPolicy(options)
		if err != nil {
			return nil, fmt.Errorf("could not create network policy: %w", err)
		}
	}

	d := &Dialer{
		mDnsCache:     dnsCache,
		hmDnsCache:    hmDnsCache,
		hostsFileData: hostsFileData,
		dialerHistory: dialerHistory,
		dialerTLSData: dialerTLSData,
		dialer:        dialer,
		proxyDialer:   options.ProxyDialer,
		options:       &options,
		networkpolicy: np,
		searchDomains: searchDomains,
		ndots:         ndots,
		dialCache: newLazyCache(func() gcache.Cache[string, *utils.DialWrap] {
			return buildDialCache(dialCacheSize, options.ResolutionCacheExpiry)
		}),
		dialErrorTTL: options.DialErrorCacheTTL,
		tlsQuirks: newLazyCache(func() gcache.Cache[string, tlsQuirk] {
			return gcache.New[string, tlsQuirk](dialCacheSize).LRU().Build()
		}),
		resolutionsGroup: &singleflight.Group{},
	}

	if err := d.initResolvers(systemResolvers, options.BaseResolvers, options.MaxRetries); err != nil {
		d.Close()
		return nil, err
	}

	negativeTTL := options.DNSNegativeCacheTTL
	if negativeTTL == 0 {
		negativeTTL = DefaultNegativeDNSCacheTTL
	}
	if negativeTTL > 0 {
		d.negDnsCache = newLazyCache(func() gcache.Cache[string, struct{}] {
			return gcache.New[string, struct{}](dnsCacheSize).LRU().Expiration(negativeTTL).Build()
		})
	}

	if options.MaxTemporaryErrors > 0 && options.MaxTemporaryToPermanentDuration > 0 {
		d.dialTimeoutErrors = newLazyCache(func() gcache.Cache[string, *atomic.Uint32] {
			return gcache.New[string, *atomic.Uint32](dialCacheSize).Expiration(options.MaxTemporaryToPermanentDuration).Build()
		})
	}

	return d, nil
}

// buildDNSCache returns the in-memory DNS cache. When expiry is set, answers
// expire after it and the size cap is kept with LRU eviction.
func buildDNSCache(size int, expiry time.Duration) gcache.Cache[string, *retryabledns.DNSData] {
	b := gcache.New[string, *retryabledns.DNSData](size)
	if expiry > 0 {
		b = b.LRU().Expiration(expiry)
	}
	return b.Build()
}

// buildDialCache returns the dial cache. When expiry is set, wraps expire
// after it so they do not outlive the DNS answer they were built from.
func buildDialCache(size int, expiry time.Duration) gcache.Cache[string, *utils.DialWrap] {
	b := gcache.New[string, *utils.DialWrap](size)
	if expiry > 0 {
		b = b.LRU().Expiration(expiry)
	}
	return b.Build()
}

func createNetworkPolicy(options Options) (*networkpolicy.NetworkPolicy, error) {
	var npOptions networkpolicy.Options
	if options.WithNetworkPolicyOptions != nil {
		npOptions = *options.WithNetworkPolicyOptions
	}

	// Populate deny list if necessary
	npOptions.DenyList = append(npOptions.DenyList, options.Deny...)
	// Populate allow list if necessary
	npOptions.AllowList = append(npOptions.AllowList, options.Allow...)

	npOptions.AllowPortList = append(npOptions.AllowPortList, options.AllowPortList...)
	npOptions.DenyPortList = append(npOptions.DenyPortList, options.DenyPortList...)

	npOptions.AllowSchemeList = append(npOptions.AllowSchemeList, options.AllowSchemeList...)
	npOptions.DenySchemeList = append(npOptions.DenySchemeList, options.DenySchemeList...)

	np, err := networkpolicy.New(npOptions)
	return np, err
}

// Dial function compatible with net/http
func (d *Dialer) Dial(ctx context.Context, network, address string) (conn net.Conn, err error) {
	return d.dial(ctx, &dialOptions{
		network:             network,
		address:             address,
		shouldUseTLS:        false,
		shouldUseZTLS:       false,
		tlsconfig:           nil,
		ztlsconfig:          nil,
		impersonateStrategy: impersonate.None,
		impersonateIdentity: nil,
	})
}

// DialTLS with encrypted connection, using Options.TLSConfig, or
// Options.ZTLSConfig when Options.WithZTLS is set.
//
// Note that the default configuration, used when those are nil, skips
// certificate verification and is not intended to be secure. Set
// Options.TLSConfig, or use the DialTLSWithConfig or
// DialTLSWithConfigImpersonate methods instead.
func (d *Dialer) DialTLS(ctx context.Context, network, address string) (conn net.Conn, err error) {
	if d.options.WithZTLS {
		return d.DialZTLSWithConfig(ctx, network, address, d.defaultZTLSConfig())
	}
	return d.DialTLSWithConfig(ctx, network, address, d.defaultTLSConfig())
}

// DialZTLS with encrypted connection using ztls and Options.ZTLSConfig
//
// Note that the default configuration, used when Options.ZTLSConfig is nil,
// is included for compatibility with the Go version <1.22, and is not
// intended to be secure. Set Options.ZTLSConfig, or use the
// DialZTLSWithConfig method instead.
func (d *Dialer) DialZTLS(ctx context.Context, network, address string) (conn net.Conn, err error) {
	return d.DialZTLSWithConfig(ctx, network, address, d.defaultZTLSConfig())
}

func (d *Dialer) defaultTLSConfig() *tls.Config {
	if d.options.TLSConfig != nil {
		return d.options.TLSConfig
	}
	return DefaultTLSConfig
}

func (d *Dialer) defaultZTLSConfig() *ztls.Config {
	if d.options.ZTLSConfig != nil {
		return d.options.ZTLSConfig
	}
	return DefaultZTLSConfig
}

// DialTLS with encrypted connection
func (d *Dialer) DialTLSWithConfig(ctx context.Context, network, address string, config *tls.Config) (conn net.Conn, err error) {
	return d.dial(ctx, &dialOptions{
		network:             network,
		address:             address,
		shouldUseTLS:        true,
		shouldUseZTLS:       false,
		tlsconfig:           config,
		ztlsconfig:          nil,
		impersonateStrategy: impersonate.None,
		impersonateIdentity: nil,
	})
}

// DialTLSWithConfigImpersonate dials tls with impersonation
//
// The config applies as in DialTLSWithConfig, except that the impersonated
// ClientHello decides what it offers, such as cipher suites and curves. Only
// TLS 1.3 sessions are stored in config.ClientSessionCache, and they resume
// only when the ClientHello has a pre_shared_key extension. utls can't resume
// a session when the server asks for another key share, so that dial fails
// and drops the session.
//
// If config.NextProtos is set, it replaces the protocols in the ALPN extension
// of the impersonated ClientHello, which can change its JA4 fingerprint but not
// its JA3 one. A ClientHello without ALPN still sends none. If NextProtos is
// empty, the ClientHello keeps its own protocols.
//
// config.MinVersion and config.MaxVersion limit the version that the server
// may select, but the ClientHello still offers its own versions, so the dial
// fails when the server selects one outside them. A zero MinVersion or
// MaxVersion leaves that limit to the ClientHello.
func (d *Dialer) DialTLSWithConfigImpersonate(ctx context.Context, network, address string, config *tls.Config, impersonate impersonate.Strategy, identity *impersonate.Identity) (conn net.Conn, err error) {
	return d.dial(ctx, &dialOptions{
		network:             network,
		address:             address,
		shouldUseTLS:        true,
		shouldUseZTLS:       false,
		tlsconfig:           config,
		ztlsconfig:          nil,
		impersonateStrategy: impersonate,
		impersonateIdentity: identity,
	})
}

// DialZTLSWithConfig dials ztls with config
func (d *Dialer) DialZTLSWithConfig(ctx context.Context, network, address string, config *ztls.Config) (conn net.Conn, err error) {
	return d.dial(ctx, &dialOptions{
		network:             network,
		address:             address,
		shouldUseTLS:        false,
		shouldUseZTLS:       true,
		tlsconfig:           nil,
		ztlsconfig:          config,
		impersonateStrategy: impersonate.None,
		impersonateIdentity: nil,
	})
}

// Close instance and cleanups
func (d *Dialer) Close() {
	if d.mDnsCache != nil {
		d.mDnsCache.Purge()
	}
	if d.negDnsCache != nil {
		d.negDnsCache.Purge()
	}
	if d.hmDnsCache != nil {
		_ = d.hmDnsCache.Close()
	}
	if d.dialerHistory != nil {
		d.dialerHistory.Purge()
	}
	if d.options.WithTLSData {
		_ = d.dialerTLSData.Close()
	}
	if d.dialCache != nil {
		d.dialCache.Purge()
	}
	if d.dialTimeoutErrors != nil {
		d.dialTimeoutErrors.Purge()
	}
	if d.tlsQuirks != nil {
		d.tlsQuirks.Purge()
	}
	// do not close hosts file as it is meant to be shared
}

// GetDialedIP returns the ip dialed by the HTTP client
func (d *Dialer) GetDialedIP(hostname string) string {
	if d.dialerHistory == nil {
		return ""
	}
	ip, err := d.dialerHistory.GetIFPresent(asAscii(hostname))
	if err != nil {
		return ""
	}
	return ip
}

// GetTLSData returns the tls data for a hostname
func (d *Dialer) GetTLSData(hostname string) (*cryptoutil.TLSData, error) {
	hostname = asAscii(hostname)
	if !d.options.WithTLSData {
		return nil, NoTLSHistoryError
	}
	v, ok := d.dialerTLSData.Get(hostname)
	if !ok {
		return nil, NoTLSDataError
	}

	var tlsData cryptoutil.TLSData
	err := json.NewDecoder(bytes.NewReader(v)).Decode(&tlsData)
	if err != nil {
		return nil, err
	}

	return &tlsData, nil
}

// GetDNSDataFromCache cached by the resolver
func (d *Dialer) GetDNSDataFromCache(hostname string) (*retryabledns.DNSData, error) {
	hostname = asAscii(hostname)
	var data retryabledns.DNSData
	var dataBytes []byte
	var ok bool
	if d.hostsFileData != nil {
		dataBytes, ok = d.hostsFileData.Get(metafiles.NormalizeHost(hostname))
	}
	if !ok {
		if d.mDnsCache != nil {
			return d.mDnsCache.GetIFPresent(hostname)
		}
		if d.hmDnsCache == nil {
			return nil, NoDNSDataError
		}

		dataBytes, ok = d.hmDnsCache.Get(hostname)
		if !ok {
			return nil, NoDNSDataError
		}
	}
	err := data.Unmarshal(dataBytes)
	return &data, err
}

// GetDNSData returns the addresses of hostname. Concurrent calls for one name,
// and dials of it, share one resolution.
//
// A name that does not exist or has no address returns ResolveHostError, a
// permanent error. A resolution that got no definitive answer, because the
// resolvers timed out or failed, returns ErrDNSResolveFailed, a temporary one.
//
// The answer holds the addresses, CNAMEs, resolvers and status of the name,
// not the raw DNS messages.
func (d *Dialer) GetDNSData(hostname string) (*retryabledns.DNSData, error) {
	hostname = asAscii(hostname)
	if data, ok := d.cachedDNSData(hostname); ok {
		return data, nil
	}
	data, err, _ := d.resolutionsGroup.Do(hostname, func() (any, error) {
		return d.resolveAndCache(hostname)
	})
	if err != nil {
		return nil, err
	}
	return data.(*retryabledns.DNSData), nil
}

var MaxDialerTimeout = time.Minute
var MinDialerTimeout = time.Second

// GetTimeout returns the maximum timeout allowed for dialer
func (d *Dialer) GetTimeout() time.Duration {
	to := d.options.DialerTimeout
	if to <= 0 || to > MaxDialerTimeout {
		to = MaxDialerTimeout
	}
	if to < MinDialerTimeout {
		to = MinDialerTimeout
	}
	return to
}
