package fastdialer

import "time"

const (
	// DefaultMaxResolverEntries is the default maximum number of resolver
	// entries to read from the resolvers file.
	DefaultMaxResolverEntries = 4096

	// DefaultNdots is the default ndots value.
	DefaultNdots = 1

	// DefaultMaxDNSItems is the default number of names the in-memory DNS
	// cache holds. A scan that visits more hosts than the cache holds
	// resolves every host again on each visit, so it is sized for large host
	// lists. An entry keeps only the addresses, CNAMEs and status of a name.
	DefaultMaxDNSItems = 65536

	// DefaultMaxDialCacheItems is the default number of addresses (network,
	// host and port) whose dial state is kept between dials.
	DefaultMaxDialCacheItems = 65536

	// DefaultNegativeDNSCacheTTL is how long a name that does not exist, or
	// has no address, is answered from memory. See
	// [Options.DNSNegativeCacheTTL].
	DefaultNegativeDNSCacheTTL = 30 * time.Second

	// DefaultDialErrorCacheTTL is how long the failure of the first dial to
	// an address is returned to later dials without dialing again. See
	// [Options.DialErrorCacheTTL].
	DefaultDialErrorCacheTTL = 30 * time.Second

	// DefaultTLSSessionCacheSize is the number of TLS sessions the session
	// cache of [DefaultTLSConfig] holds.
	DefaultTLSSessionCacheSize = 4096
)
