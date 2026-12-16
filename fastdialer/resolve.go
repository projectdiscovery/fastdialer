package fastdialer

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/retryabledns"
	"github.com/projectdiscovery/utils/errkit"
)

// Name resolution
//
// The resolvers come from two sources: the system resolvers of resolv.conf
// (Options.ResolversFile) and Options.BaseResolvers. A name is asked of all of
// them in turn, for its A and AAAA records at once, and an answer with no
// address is final: the query is not retried on NXDOMAIN or an empty NOERROR.
// Sources can disagree, as with a split-horizon DNS where only the system
// resolvers know internal names, so when both sources are configured a name is
// reported as having no address only when the source that did not answer
// agrees. Names built from the search domains of resolv.conf are asked of the
// system resolvers only, since the domains are theirs.
//
// A query that gets no definitive answer (timeouts, SERVFAIL, REFUSED) is a
// resolution failure, reported with ErrDNSResolveFailed, a temporary error,
// and never cached.
//
// The clients skip resolvers that stop answering, and wait for each resolver
// as long as its response times call for rather than a fixed second.

// lookupResult is the outcome of looking up the addresses of one name.
type lookupResult uint8

const (
	// lookupFound means the name has at least one address.
	lookupFound lookupResult = iota
	// lookupNegative means a resolver answered that the name has no address.
	lookupNegative
	// lookupFailed means no resolver answered definitively.
	lookupFailed
)

// newDNSClient returns a client asking resolvers, for which NXDOMAIN and
// NOERROR are final answers.
func newDNSClient(resolvers []string, maxRetries int) (*retryabledns.Client, error) {
	return retryabledns.NewWithOptions(retryabledns.Options{
		BaseResolvers: resolvers,
		MaxRetries:    maxRetries,
		Timeout:       1 * time.Second,
		// NXDOMAIN, and NOERROR without the record asked for, are
		// definitive: asking again only repeats them. Other rcodes
		// (SERVFAIL, REFUSED) are retried with the next resolver.
		ExitOnStatusCodes: []int{dns.RcodeSuccess, dns.RcodeNameError},
		// a name that doesn't exist has no record of any type
		StopOnNXDomain:       true,
		SkipRaw:              true,
		AdaptiveTimeout:      true,
		SkipFailingResolvers: true,
	})
}

// initResolvers sets up the clients asking the system resolvers and the base
// resolvers.
func (d *Dialer) initResolvers(system, base []string, maxRetries int) error {
	all := append(slices.Clone(system), base...)
	client, err := newDNSClient(all, maxRetries)
	if err != nil {
		return err
	}
	d.dnsclient = client
	if len(system) == 0 || len(base) == 0 {
		return nil
	}
	if d.sysClient, err = newDNSClient(system, maxRetries); err != nil {
		return err
	}
	if d.baseClient, err = newDNSClient(base, maxRetries); err != nil {
		return err
	}
	d.systemResolvers = make(map[string]struct{}, len(system))
	for _, resolver := range system {
		d.systemResolvers[resolver] = struct{}{}
	}
	return nil
}

// resolveWithSearch replicates resolv.conf search + ndots behavior before hitting DNS.
func (d *Dialer) resolveWithSearch(ctx context.Context, hostname string) (*retryabledns.DNSData, error) {
	type candidate struct {
		name   string
		search bool
	}
	var candidates []candidate

	// absolute names or trailing dot skip search-domain expansion.
	if trimmed, ok := strings.CutSuffix(hostname, "."); ok {
		candidates = append(candidates, candidate{name: trimmed})
	} else {
		seen := make(map[string]struct{})
		addCandidate := func(name string, search bool) {
			if _, ok := seen[name]; ok {
				return
			}
			seen[name] = struct{}{}
			candidates = append(candidates, candidate{name: name, search: search})
		}

		if strings.Count(hostname, ".") >= d.ndots {
			addCandidate(hostname, false)
		}
		for _, domain := range d.searchDomains {
			domain = strings.TrimSuffix(domain, ".")
			if domain == "" {
				continue
			}
			addCandidate(hostname+"."+domain, true)
		}
		// final absolute attempt.
		addCandidate(hostname, false)
	}

	// the name itself decides between "no address" and a failure; a search
	// candidate that could not be resolved is only one less guess
	absolute, absoluteErr := lookupNegative, error(nil)
	for _, c := range candidates {
		data, result, err := d.lookup(ctx, c.name, c.search)
		if result == lookupFound {
			return data, nil
		}
		if !c.search {
			absolute, absoluteErr = result, err
		}
	}

	if d.options.EnableFallback {
		data, err := d.dnsclient.ResolveWithSyscall(hostname)
		if err == nil && data != nil && len(data.A)+len(data.AAAA) > 0 {
			return data, nil
		}
	}

	if absolute == lookupFailed {
		return nil, dnsResolveError(absoluteErr)
	}
	return nil, ResolveHostError
}

// negativeCacheKey returns the key under which negDnsCache keeps the negative
// answer of a search candidate apart from the answer of a direct lookup.
func negativeCacheKey(name string, search bool) string {
	if !search {
		return name
	}
	return "\x00search:" + name
}

// negativeCached reports whether name recently had no address.
func (d *Dialer) negativeCached(name string, search bool) bool {
	if d.negDnsCache == nil {
		return false
	}
	if _, err := d.negDnsCache.GetIFPresent(name); err == nil {
		return true
	}
	if search {
		if _, err := d.negDnsCache.GetIFPresent(negativeCacheKey(name, true)); err == nil {
			return true
		}
	}
	return false
}

// cacheNegative remembers that name recently had no address.
func (d *Dialer) cacheNegative(name string, search bool) {
	if d.negDnsCache != nil {
		_ = d.negDnsCache.Set(negativeCacheKey(name, search), struct{}{})
	}
}

// lookup asks the resolvers for the addresses of name, without search-domain
// expansion. search tells that name was built from a search domain.
func (d *Dialer) lookup(ctx context.Context, name string, search bool) (*retryabledns.DNSData, lookupResult, error) {
	if d.negativeCached(name, search) {
		return nil, lookupNegative, nil
	}

	if search {
		// a search candidate rarely exists (ndots:5 sends every external
		// name through them), so its A query goes first: NXDOMAIN ends
		// the lookup after one query
		client := d.dnsclient
		if d.sysClient != nil {
			client = d.sysClient
		}
		data, result, err := addrsResult(queryAddrs(ctx, client, name, nil))
		if result == lookupNegative {
			// search candidates go to the system resolvers only, so their
			// negative answer can't answer a direct lookup, which asks all
			d.cacheNegative(name, true)
		}
		return data, result, err
	}

	a, aaaa := resolveAddrs(ctx, d.dnsclient, name)
	data, result, err := addrsResult(a, aaaa)
	if result == lookupFound && !a.answered() {
		// the A query got no definitive answer, so an AAAA address alone
		// doesn't prove the name has no IPv4 address: don't cache it as
		// IPv6-only
		result = lookupFailed
		err = errors.Join(a.err, aaaa.err)
	}
	cacheNegative := true
	switch {
	case result == lookupNegative:
		found, check := d.checkNegative(ctx, name, a, aaaa)
		if check == lookupFound {
			return found, lookupFound, nil
		}
		// a resolver that may know the name didn't answer: the name may
		// exist, so it isn't cached as missing
		cacheNegative = check == lookupNegative
	case result == lookupFound && a.answered() && len(a.data.A) == 0:
		// the name has only an IPv6 address, by the word of the resolver
		// that answered the A query: check it with another, if there is
		// one, which costs a query only for names without an IPv4 address
		if again := queryType(ctx, d.dnsclient, name, dns.TypeA, a.data.Resolver); again.answered() && len(again.data.A) > 0 {
			data, _, _ = addrsResult(again, aaaa)
		}
	case result == lookupFound && aaaa.nxdomain():
		// the name has an IPv4 address, so the NXDOMAIN to the AAAA query
		// was wrong: ask another resolver for its IPv6 ones. An AAAA answer
		// without records isn't checked, most names have none.
		if again := queryType(ctx, d.dnsclient, name, dns.TypeAAAA, aaaa.data.Resolver); again.answered() && len(again.data.AAAA) > 0 {
			data, _, _ = addrsResult(a, again)
		}
	}
	if result == lookupNegative && cacheNegative {
		d.cacheNegative(name, false)
	}
	return data, result, err
}

// addrAnswer is the answer to the A or the AAAA query of a name.
type addrAnswer struct {
	data *retryabledns.DNSData
	err  error
}

// answered reports whether a resolver answered the query definitively.
func (a addrAnswer) answered() bool {
	return a.data != nil && a.data.StatusCode != ""
}

// nxdomain reports whether a resolver answered that the name doesn't exist.
func (a addrAnswer) nxdomain() bool {
	return a.answered() && a.data.StatusCodeRaw == dns.RcodeNameError
}

// queryType asks client for the records of type qtype of name, from a
// resolver not listed in except.
func queryType(ctx context.Context, client *retryabledns.Client, name string, qtype uint16, except []string) addrAnswer {
	data, err := client.QueryMultipleExceptContext(ctx, name, []uint16{qtype}, except)
	return addrAnswer{data: data, err: err}
}

// resolveAddrs asks client for the A and AAAA records of name at once. Both
// queries run to the end, even after an NXDOMAIN: they go to two resolvers in
// turn, so for a name that doesn't exist the answer to one confirms the other.
func resolveAddrs(ctx context.Context, client *retryabledns.Client, name string) (a, aaaa addrAnswer) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		aaaa = queryType(ctx, client, name, dns.TypeAAAA, nil)
	}()
	a = queryType(ctx, client, name, dns.TypeA, nil)
	wg.Wait()
	return a, aaaa
}

// queryAddrs asks client for the A and then the AAAA records of name, from
// resolvers not listed in except. AAAA isn't asked after NXDOMAIN, so a name
// that doesn't exist costs one query.
func queryAddrs(ctx context.Context, client *retryabledns.Client, name string, except []string) (a, aaaa addrAnswer) {
	a = queryType(ctx, client, name, dns.TypeA, except)
	if !a.answered() || a.nxdomain() {
		return a, addrAnswer{}
	}
	return a, queryType(ctx, client, name, dns.TypeAAAA, except)
}

// addrsResult merges the answers to the A and AAAA queries of a name, the
// AAAA one empty when it wasn't asked.
func addrsResult(a, aaaa addrAnswer) (*retryabledns.DNSData, lookupResult, error) {
	// a copy: the answers still tell which resolver answered which query
	data := &retryabledns.DNSData{}
	if a.data != nil {
		merged := *a.data
		merged.Resolver = slices.Clone(a.data.Resolver)
		merged.CNAME = slices.Clone(a.data.CNAME)
		merged.InternalIPs = slices.Clone(a.data.InternalIPs)
		data = &merged
	}
	if aaaa.data != nil {
		mergeAAAA(data, aaaa.data)
	}
	switch {
	case len(data.A)+len(data.AAAA) > 0:
		if len(data.A) == 0 && aaaa.answered() {
			// the addresses are the AAAA answer's, which an NXDOMAIN to
			// the A query can't stand for
			data.StatusCode, data.StatusCodeRaw = aaaa.data.StatusCode, aaaa.data.StatusCodeRaw
		}
		return data, lookupFound, nil
	case a.nxdomain():
		return data, lookupNegative, nil
	case aaaa.nxdomain():
		data.StatusCode, data.StatusCodeRaw = aaaa.data.StatusCode, aaaa.data.StatusCodeRaw
		return data, lookupNegative, nil
	case a.answered() && aaaa.answered():
		return data, lookupNegative, nil
	}
	return data, lookupFailed, errors.Join(a.err, aaaa.err)
}

// checkNegative checks the answer that name has no address, given by the
// answers a and aaaa, with resolvers that didn't give it. Sources can
// disagree, as with split-horizon DNS, and so can the resolvers of one source,
// when one of them filters names or is broken. The answer stands once every
// source and two resolvers gave it, or when no other resolver answers.
//
// It returns lookupFound and what the other resolvers found, lookupNegative
// when the answer is confirmed or there is no other resolver to ask, and
// lookupFailed when a resolver it asked gave no definitive answer: the answer
// then stands, but isn't confirmed.
func (d *Dialer) checkNegative(ctx context.Context, name string, a, aaaa addrAnswer) (*retryabledns.DNSData, lookupResult) {
	outcome := lookupNegative
	check := func(ca, caaaa addrAnswer) *retryabledns.DNSData {
		data, result, _ := addrsResult(ca, caaaa)
		if result == lookupFound {
			return data
		}
		if unanswered(ca) || unanswered(caaaa) {
			outcome = lookupFailed
		}
		return nil
	}
	deniers := deniersOf(nil, a, aaaa)
	if d.sysClient != nil {
		for _, source := range []struct {
			system bool
			client *retryabledns.Client
		}{{true, d.sysClient}, {false, d.baseClient}} {
			if slices.ContainsFunc(deniers, func(r string) bool { return d.isSystemResolver(r) == source.system }) {
				continue
			}
			sa, saaaa := queryAddrs(ctx, source.client, name, nil)
			if data := check(sa, saaaa); data != nil {
				return data, lookupFound
			}
			deniers = deniersOf(deniers, sa, saaaa)
		}
	}
	if len(deniers) == 1 {
		// one resolver's word: ask another, if there is one
		ca, caaaa := queryAddrs(ctx, d.dnsclient, name, deniers)
		if data := check(ca, caaaa); data != nil {
			return data, lookupFound
		}
	}
	return nil, outcome
}

// unanswered reports whether a query was asked of a resolver and got no
// definitive answer. A query that wasn't asked has neither data nor error.
func unanswered(answer addrAnswer) bool {
	asked := answer.data != nil || (answer.err != nil && !errors.Is(answer.err, retryabledns.ErrNoResolverLeft))
	return asked && !answer.answered()
}

// deniersOf adds to deniers the resolvers whose answers, a and aaaa, say
// that the name has no IPv4 address: an answer to the A query without
// records, or an NXDOMAIN to either query. An AAAA answer without records
// says nothing of the kind, most names have none.
func deniersOf(deniers []string, a, aaaa addrAnswer) []string {
	add := func(answer addrAnswer) {
		for _, resolver := range answer.data.Resolver {
			if !slices.Contains(deniers, resolver) {
				deniers = append(deniers, resolver)
			}
		}
	}
	if a.answered() && len(a.data.A) == 0 {
		add(a)
	}
	if aaaa.nxdomain() {
		add(aaaa)
	}
	return deniers
}

// isSystemResolver reports whether resolver, as DNSData.Resolver names it,
// is one of the system resolvers.
func (d *Dialer) isSystemResolver(resolver string) bool {
	_, ok := d.systemResolvers[resolver]
	return ok
}

// mergeAAAA adds the answer to an AAAA query to the answer to an A query.
func mergeAAAA(data, aaaa *retryabledns.DNSData) {
	data.AAAA = append(data.AAAA, aaaa.AAAA...)
	for _, cname := range aaaa.CNAME {
		if !slices.Contains(data.CNAME, cname) {
			data.CNAME = append(data.CNAME, cname)
		}
	}
	data.Resolver = append(data.Resolver, aaaa.Resolver...)
	data.InternalIPs = append(data.InternalIPs, aaaa.InternalIPs...)
	data.HasInternalIPs = data.HasInternalIPs || aaaa.HasInternalIPs
	if data.TTL == 0 || (aaaa.TTL != 0 && aaaa.TTL < data.TTL) {
		data.TTL = aaaa.TTL
	}
	if data.Host == "" {
		data.Host = aaaa.Host
	}
}

// trimDNSData returns the part of data the dialer and its callers use: the
// addresses, CNAMEs, resolvers and status. It leaves out the raw messages,
// which take most of the memory of a cache entry.
func trimDNSData(data *retryabledns.DNSData) *retryabledns.DNSData {
	return &retryabledns.DNSData{
		Host:           data.Host,
		TTL:            data.TTL,
		Resolver:       data.Resolver,
		A:              data.A,
		AAAA:           data.AAAA,
		CNAME:          data.CNAME,
		HasInternalIPs: data.HasInternalIPs,
		InternalIPs:    data.InternalIPs,
		StatusCode:     data.StatusCode,
		StatusCodeRaw:  data.StatusCodeRaw,
		Timestamp:      data.Timestamp,
		HostsFile:      data.HostsFile,
	}
}

// dnsResolveError returns the error of a resolution that got no definitive
// answer, caused by cause.
func dnsResolveError(cause error) error {
	if cause == nil {
		return ErrDNSResolveFailed
	}
	return errkit.Append(ErrDNSResolveFailed, cause)
}

// literalDNSData returns the answer for hostname when it is an ip address.
func literalDNSData(hostname string) (*retryabledns.DNSData, bool) {
	// support http://[::1] http://[::1]:8080
	// https://datatracker.ietf.org/doc/html/rfc2732
	// It defines a syntax
	// for IPv6 addresses and allows the use of "[" and "]" within a URI
	// explicitly for this reserved purpose.
	if strings.HasPrefix(hostname, "[") && strings.HasSuffix(hostname, "]") {
		ipv6host := hostname[1:strings.LastIndex(hostname, "]")]
		if ip := net.ParseIP(ipv6host); ip != nil {
			if ip.To16() != nil {
				return &retryabledns.DNSData{AAAA: []string{ip.To16().String()}}, true
			}
		}
	}
	if ip := net.ParseIP(hostname); ip != nil {
		if ip.To4() != nil {
			return &retryabledns.DNSData{A: []string{hostname}}, true
		}
		if ip.To16() != nil {
			return &retryabledns.DNSData{AAAA: []string{hostname}}, true
		}
	}
	return nil, false
}

// cachedDNSData returns the answer for hostname without asking a resolver:
// for an ip address, or from the hosts file or the cache.
func (d *Dialer) cachedDNSData(hostname string) (*retryabledns.DNSData, bool) {
	if data, ok := literalDNSData(hostname); ok {
		return data, true
	}
	if data, err := d.GetDNSDataFromCache(hostname); err == nil && data != nil {
		return data, true
	}
	return nil, false
}

// resolveAndCache resolves hostname and caches a name that has an address.
// Concurrent calls for one name share a resolution, see GetDNSData.
func (d *Dialer) resolveAndCache(hostname string) (*retryabledns.DNSData, error) {
	// shared by every lookup of the name, so not bound to the context of
	// any of them: each stops waiting for it when its own is done
	data, err := d.resolveWithSearch(context.Background(), hostname)
	if err != nil {
		return nil, err
	}
	data = trimDNSData(data)
	// normalize host to original input for caching/telemetry consistency.
	data.Host = hostname

	if d.mDnsCache != nil {
		if setErr := d.mDnsCache.Set(hostname, data); setErr != nil {
			return nil, setErr
		}
	}
	if d.hmDnsCache != nil {
		b, errX := data.Marshal()
		if errX != nil {
			return nil, errX
		}
		if setErr := d.hmDnsCache.Set(hostname, b); setErr != nil {
			return nil, setErr
		}
	}
	return data, nil
}

// resolve returns the addresses of hostname for a dial. It shares a
// resolution with the concurrent dials and GetDNSData calls for the name, and
// stops waiting for it when ctx is done.
func (d *Dialer) resolve(ctx context.Context, hostname string) (*retryabledns.DNSData, error) {
	if data, ok := d.cachedDNSData(hostname); ok {
		return data, nil
	}
	results := d.resolutionsGroup.DoChan(hostname, shareFlight(func() (any, error) {
		return d.resolveAndCache(hostname)
	}))
	select {
	case res := <-results:
		if res.Err != nil {
			return nil, res.Err
		}
		return flightValue(res.Val).(*retryabledns.DNSData), nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}
