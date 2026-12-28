package fastdialer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/fastdialer/fastdialer/utils"
	cryptoutil "github.com/projectdiscovery/utils/crypto"
	"github.com/projectdiscovery/utils/errkit"
	iputil "github.com/projectdiscovery/utils/ip"
	ptrutil "github.com/projectdiscovery/utils/ptr"
	utls "github.com/refraction-networking/utls"
	ztls "github.com/zmap/zcrypto/tls"
	"golang.org/x/net/proxy"
)

// this l4dialer interface is used to conditionally pass net.Dialer or its wrapper
type l4dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

var _ l4dialer = &utils.DialWrap{}

type proxyL4Dialer struct {
	dialer  proxy.Dialer
	timeout time.Duration
}

var _ l4dialer = &proxyL4Dialer{}

func (p *proxyL4Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if cd, ok := p.dialer.(proxy.ContextDialer); ok {
		if p.timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, p.timeout)
			defer cancel()
		}
		return cd.DialContext(ctx, network, address)
	}

	type dialResult struct {
		conn net.Conn
		err  error
	}
	// results is unbuffered so a conn that arrives after we gave up is seen by
	// the dialing goroutine, which closes it instead of leaking it
	results := make(chan dialResult)
	abandoned := make(chan struct{})
	defer close(abandoned)
	go func() {
		conn, err := p.dialer.Dial(network, address)
		select {
		case results <- dialResult{conn, err}:
		case <-abandoned:
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()

	timeout := p.timeout
	if deadline, ok := ctx.Deadline(); ok {
		ctxTimeout := time.Until(deadline)
		if timeout == 0 || (ctxTimeout > 0 && ctxTimeout < timeout) {
			timeout = ctxTimeout
		}
	}

	var timer *time.Timer
	if timeout > 0 {
		timer = time.NewTimer(timeout)
		defer timer.Stop()
	}

	var timerCh <-chan time.Time
	if timer != nil {
		timerCh = timer.C
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timerCh:
		return nil, fmt.Errorf("timeout after %v", timeout)
	case res := <-results:
		return res.conn, res.err
	}
}

type dialOptions struct {
	network             string
	address             string
	shouldUseTLS        bool
	shouldUseZTLS       bool
	tlsconfig           *tls.Config
	ztlsconfig          *ztls.Config
	impersonateStrategy impersonate.Strategy
	impersonateIdentity *impersonate.Identity

	// internally used in dialer_private
	ips      []string
	port     string
	hostname string
	fixedIP  string
	// key is connHash, computed once by parseAddress
	key string
}

// connHash returns a hash of the connection. The pinned ip is part of it, so
// dials of one address pinned to different ips never share a cached dialer.
func (d *dialOptions) connHash() string {
	if d.fixedIP != "" {
		return d.network + "-" + d.address + "-" + d.fixedIP
	}
	return d.network + "-" + d.address
}

// parseAddress splits the address into hostname and port and picks the ip the
// dial is pinned to, if any.
func (d *dialOptions) parseAddress(ctx context.Context) error {
	var hostname, port, fixedIP string
	if strings.HasPrefix(d.address, "[") {
		closeBracketIndex := strings.Index(d.address, "]")
		if closeBracketIndex == -1 {
			return MalformedIP6Error
		}
		hostname = d.address[1:closeBracketIndex]
		if len(d.address) < closeBracketIndex+2 {
			return NoPortSpecifiedError
		}
		port = d.address[closeBracketIndex+2:]
	} else {
		addressParts := strings.SplitN(d.address, ":", 3)
		if len(addressParts) < 2 {
			// no port => error
			return NoPortSpecifiedError
		}
		// ip|host:port
		hostname = addressParts[0]
		port = addressParts[1]
		// ip|host:port:ip => curl --resolve ip:port:ip
		var addressIP string
		if len(addressParts) > 2 {
			addressIP = addressParts[2]
		}
		fixedIP = pinnedIP(ctx, hostname, addressIP)
	}

	d.hostname = asAscii(hostname)
	d.port = port
	d.fixedIP = fixedIP
	d.key = d.connHash()
	return nil
}

// pinnedIP returns the ip a dial to hostname is pinned to, in order of
// precedence: the IP context option, the ip of a host:port:ip address and a
// resolve override.
func pinnedIP(ctx context.Context, hostname, addressIP string) string {
	if ctxIP := ctx.Value(IP); ctxIP != nil {
		return fmt.Sprint(ctxIP)
	}
	if addressIP != "" {
		return addressIP
	}
	return resolveOverride(ctx, hostname)
}

// logAddress returns the address to be logged in case of error
func (d *dialOptions) logAddress() string {
	logAddress := d.hostname
	if logAddress == "" {
		logAddress = d.ips[0]
	}
	return net.JoinHostPort(logAddress, d.port)
}

func (d *Dialer) dial(ctx context.Context, opts *dialOptions) (conn net.Conn, err error) {
	// add global timeout to context
	ctx, cancel := context.WithTimeoutCause(ctx, d.GetTimeout(), ErrDialTimeout)
	defer cancel()

	// the pinned ip is read before the cache lookup, as it is part of the key
	if err := opts.parseAddress(ctx); err != nil {
		return nil, err
	}
	hostname := opts.hostname

	var finalDialer l4dialer = d.dialer
	if d.proxyDialer != nil {
		finalDialer = &proxyL4Dialer{dialer: *d.proxyDialer, timeout: d.options.DialerTimeout}
	}

	if hostname != "" && d.proxyDialer == nil {
		// a host dialed directly goes through the DialWrap of its address,
		// which keeps its allowed ips and the result of its first dial
		dw, err := d.dialWrap(ctx, opts)
		if err != nil {
			return nil, err
		}
		finalDialer = dw
		// when using dw ip , network , port etc are preset
		// so get any one of them to avoid breaking further logic
		ip, port := dw.Address()
		opts.ips = []string{ip}
		opts.port = port
	} else {
		ips, err := d.allowedIPs(ctx, opts)
		if err != nil {
			return nil, err
		}
		opts.ips = ips
	}

	conn, err = d.dialIPS(ctx, finalDialer, opts)
	if err == nil && conn == nil {
		err = CouldNotConnectError
	} else if err == nil && conn.RemoteAddr() == nil {
		err = errkit.New("remote address is nil")
		conn = nil
	}
	if d.options.OnDialResult != nil {
		d.options.OnDialResult(ctx, hostname, opts.port, err)
	}
	if err != nil {
		return
	}
	if _, wrapped := finalDialer.(*utils.DialWrap); !wrapped && d.dialTimeoutErrors != nil {
		// a DialWrap reports its own dials, see recordDialAttempt
		d.dialTimeoutErrors.Remove(opts.key)
	}
	ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if d.dialerHistory != nil {
		// most dials of a host reach the ip of the one before
		if prev, getErr := d.dialerHistory.GetIFPresent(hostname); getErr != nil || prev != ip {
			_ = d.dialerHistory.Set(hostname, ip)
		}
	}
	if d.options.OnDialCallback != nil {
		d.options.OnDialCallback(hostname, ip)
	}
	if d.options.WithTLSData && opts.shouldUseTLS {
		if connTLS, ok := conn.(*tls.Conn); ok {
			var data bytes.Buffer
			connState := connTLS.ConnectionState()
			err := json.NewEncoder(&data).Encode(cryptoutil.TLSGrab(&connState))
			if err != nil {
				return nil, err
			}
			setErr := d.dialerTLSData.Set(hostname, data.Bytes())
			if setErr != nil {
				return nil, setErr
			}
		}
	}
	return
}

// dialWrap returns the DialWrap of the address of opts, cached or new.
// Concurrent dials of an address that isn't cached share one new DialWrap, so
// they all wait on its first connection instead of each dialing on its own:
// a burst of dials to a host that doesn't answer costs one timeout, not one
// per dial.
func (d *Dialer) dialWrap(ctx context.Context, opts *dialOptions) (*utils.DialWrap, error) {
	if dw, ok := d.cachedDialWrap(opts); ok {
		return dw, nil
	}
	flight := *opts
	results := d.wrapGroup.DoChan(opts.key, shareFlight(func() (any, error) {
		// shared by every dial in the flight, so not cancelled with the
		// dial that started it
		return d.newDialWrap(context.WithoutCancel(ctx), &flight)
	}))
	select {
	case res := <-results:
		if res.Err != nil {
			return nil, res.Err
		}
		return flightValue(res.Val).(*utils.DialWrap), nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

// cachedDialWrap returns the cached DialWrap of the address of opts, if it is
// still usable.
func (d *Dialer) cachedDialWrap(opts *dialOptions) (*utils.DialWrap, bool) {
	dw, err := d.dialCache.GetIFPresent(opts.key)
	if err != nil || dw == nil {
		return nil, false
	}
	if dw.Expired() {
		// the error of its first dial expired: resolve and dial anew. The
		// flight that does replaces it in the cache; removing it here could
		// remove the wrap another flight just cached instead.
		return nil, false
	}
	if d.resolutionExpired(opts, dw) {
		// the DNS answer the wrap was built from expired: resolve again
		// rather than dial the addresses it still holds
		return nil, false
	}
	// OnValidateTarget may reject a target it allowed when it was cached;
	// the uncached path filters the ips again and reports the invalid ones
	for ip := range dw.AllIPs() {
		if !d.isValidTarget(opts.hostname, ip, opts.port) {
			return nil, false
		}
	}
	return dw, true
}

// resolutionExpired reports whether a cached DialWrap must not be reused
// because Options.ResolutionCacheExpiry is set and the name no longer has a
// cached answer, or its cached answer no longer holds every address of dw.
// Literal addresses, pinned ips and hosts-file names do not expire this way.
func (d *Dialer) resolutionExpired(opts *dialOptions, dw *utils.DialWrap) bool {
	if d.options.ResolutionCacheExpiry <= 0 || opts.fixedIP != "" || opts.hostname == "" || iputil.IsIP(opts.hostname) {
		return false
	}
	data, ok := d.cachedDNSData(opts.hostname)
	if !ok {
		return true
	}
	// the wrap can outlive the answer it was built from: once the name was
	// resolved again, an address the new answer dropped must not be dialed
	for ip := range dw.AllIPs() {
		if !slices.Contains(data.A, ip) && !slices.Contains(data.AAAA, ip) {
			return true
		}
	}
	return false
}

// newDialWrap resolves the address of opts and caches a DialWrap for the ips
// it is allowed to dial.
func (d *Dialer) newDialWrap(ctx context.Context, opts *dialOptions) (*utils.DialWrap, error) {
	// a flight that ended just before this one started may have cached it
	if dw, ok := d.cachedDialWrap(opts); ok {
		return dw, nil
	}
	ips, err := d.allowedIPs(ctx, opts)
	if err != nil {
		return nil, err
	}
	dw, err := utils.NewDialWrap(d.dialer, ips, opts.network, opts.address, opts.port)
	if err != nil {
		return nil, errkit.Wrap(err, "could not create dialwrap")
	}
	dw.SetExpireConnAfter(d.options.ConnectionCacheExpiry)
	dw.SetErrorCacheTTL(d.dialErrorTTL)
	if d.dialTimeoutErrors != nil {
		key := opts.key
		dw.SetAttemptHook(func(err error) { d.recordDialAttempt(key, err) })
	}
	if err := d.dialCache.Set(opts.key, dw); err != nil {
		return nil, errkit.Wrap(err, "could not set dialwrap")
	}
	return dw, nil
}

// allowedIPs returns the ips the address of opts may be dialed at: the ip it
// is pinned to or the ips its host resolves to, less those the network policy,
// the port lists and OnValidateTarget reject, which are reported to
// OnInvalidTarget.
func (d *Dialer) allowedIPs(ctx context.Context, opts *dialOptions) ([]string, error) {
	hostname, port := opts.hostname, opts.port
	// hostname rules are regexes, which networkpolicy only applies to
	// hostnames, never to the resolved ips
	if hostname != "" && !iputil.IsIP(hostname) && !d.networkpolicy.Validate(hostname) {
		if d.options.OnInvalidTarget != nil {
			d.options.OnInvalidTarget(hostname, "", port)
		}
		return nil, NoAddressAllowedError
	}

	var ips []string
	if opts.fixedIP != "" {
		ips = []string{opts.fixedIP}
	} else {
		data, err := d.resolve(ctx, hostname)
		if err != nil {
			return nil, err
		}
		if len(data.A)+len(data.AAAA) == 0 {
			return nil, NoAddressFoundError
		}
		ips = make([]string, 0, len(data.A)+len(data.AAAA))
		ips = append(ips, data.A...)
		ips = append(ips, data.AAAA...)
	}

	filteredIPs := make([]string, 0, len(ips))
	for _, ip := range ips {
		if !d.isValidTarget(hostname, ip, port) {
			if d.options.OnInvalidTarget != nil {
				d.options.OnInvalidTarget(hostname, ip, port)
			}
			continue
		}
		if d.options.OnBeforeDial != nil {
			d.options.OnBeforeDial(hostname, ip, port)
		}
		filteredIPs = append(filteredIPs, ip)
	}
	if len(filteredIPs) == 0 {
		return nil, NoAddressAllowedError
	}
	return filteredIPs, nil
}

func (d *Dialer) dialIPS(ctx context.Context, l4 l4dialer, opts *dialOptions) (conn net.Conn, err error) {
	hostPort := net.JoinHostPort(opts.ips[0], opts.port)

	if opts.shouldUseTLS {
		tlsconfigCopy := opts.tlsconfig.Clone()
		if tlsconfigCopy.VerifyPeerCertificate != nil {
			// crypto/tls skips VerifyPeerCertificate on resumed sessions
			tlsconfigCopy.ClientSessionCache = nil
		}

		switch {
		case d.options.SNIName != "":
			tlsconfigCopy.ServerName = d.options.SNIName
		case ctx.Value(SniName) != nil:
			sniName := ctx.Value(SniName).(string)
			tlsconfigCopy.ServerName = sniName
		case !iputil.IsIP(opts.hostname):
			tlsconfigCopy.ServerName = opts.hostname
		}

		if opts.impersonateStrategy == impersonate.None {
			// DefaultTLSConfig's http/1.1 is the dialer's choice, which some
			// non-HTTP services reject, while a caller's own protocols,
			// Options.TLSConfig's included, are theirs to keep
			builtinConfig := opts.tlsconfig == DefaultTLSConfig
			defaultConfig := builtinConfig || opts.tlsconfig == d.defaultTLSConfig()
			// an address whose handshake needed a fallback before goes
			// straight to it, instead of failing the same handshakes again
			quirks := d.tlsQuirksOf(opts.key)
			if quirks&quirkNoALPN != 0 && builtinConfig {
				tlsconfigCopy.NextProtos = nil
			}
			if quirks&quirkZTLS != 0 && defaultConfig && d.ztlsAllowed(tlsconfigCopy) {
				ztlsConfig, err := fallbackZTLSConfig(tlsconfigCopy)
				if err != nil {
					return nil, err
				}
				l4Conn, err := l4.DialContext(ctx, opts.network, hostPort)
				if err != nil {
					// says nothing of the handshake of the address
					return nil, d.handleDialError(err, opts, l4)
				}
				ztlsConn, err := d.handshakeZTLS(ctx, l4Conn, ztlsConfig)
				if err == nil || ctx.Err() != nil {
					return ztlsConn, err
				}
				// it changed: start over with crypto/tls
				d.tlsQuirks.Remove(opts.key)
			}
			l4Conn, err := l4.DialContext(ctx, opts.network, hostPort)
			if err != nil {
				return nil, d.handleDialError(err, opts, l4)
			}
			TlsConn := tls.Client(l4Conn, tlsconfigCopy)
			clearDeadline := d.setHandshakeDeadline(ctx, l4Conn)
			if err := TlsConn.HandshakeContext(ctx); err != nil {
				_ = TlsConn.Close()
				if builtinConfig && len(tlsconfigCopy.NextProtos) > 0 && rejectedALPN(err) {
					retry := *opts
					retry.tlsconfig = opts.tlsconfig.Clone()
					retry.tlsconfig.NextProtos = nil
					conn, err := d.dialIPS(ctx, l4, &retry)
					if err == nil {
						d.addTLSQuirk(opts.key, quirkNoALPN)
					}
					return conn, err
				}
				if d.canFallbackToZTLS(ctx, tlsconfigCopy, err) {
					ztlsConn, ztlsErr := d.dialZTLSFallback(ctx, l4, opts, hostPort, tlsconfigCopy)
					if ztlsErr != nil {
						return nil, errkit.Join(errkit.Wrap(err, "could not tls handshake"), errkit.Wrap(ztlsErr, "ztls fallback failed"))
					}
					if defaultConfig {
						// remembered per address, so only for the dialer's
						// own config: another config may not need it
						d.addTLSQuirk(opts.key, quirkZTLS)
					}
					return ztlsConn, nil
				}
				return nil, errkit.Wrap(err, "could not tls handshake")
			}
			clearDeadline()
			conn = TlsConn
		} else {
			nativeConn, err := l4.DialContext(ctx, opts.network, hostPort)
			if err != nil {
				return nil, d.handleDialError(err, opts, l4)
			}
			uTLSConn, err := d.handshakeImpersonated(ctx, nativeConn, tlsconfigCopy, opts)
			if err != nil {
				_ = nativeConn.Close()
				return nil, err
			}
			conn = uTLSConn
		}
	} else if opts.shouldUseZTLS {
		ztlsconfigCopy := opts.ztlsconfig.Clone()
		switch {
		case d.options.SNIName != "":
			ztlsconfigCopy.ServerName = d.options.SNIName
		case ctx.Value(SniName) != nil:
			sniName := ctx.Value(SniName).(string)
			ztlsconfigCopy.ServerName = sniName
		case !iputil.IsIP(opts.hostname):
			ztlsconfigCopy.ServerName = opts.hostname
		}
		return d.dialZTLS(ctx, l4, opts, hostPort, ztlsconfigCopy)
	} else {
		conn, err = l4.DialContext(ctx, opts.network, hostPort)
		err = d.handleDialError(err, opts, l4)
	}
	return
}

// dialZTLS dials hostPort through l4 and runs a ztls client handshake with
// config. The connection is closed if the handshake fails.
func (d *Dialer) dialZTLS(ctx context.Context, l4 l4dialer, opts *dialOptions, hostPort string, config *ztls.Config) (net.Conn, error) {
	l4Conn, err := l4.DialContext(ctx, opts.network, hostPort)
	if err != nil {
		return nil, d.handleDialError(err, opts, l4)
	}
	return d.handshakeZTLS(ctx, l4Conn, config)
}

// handshakeZTLS runs a ztls client handshake over conn with config. The
// connection is closed if the handshake fails.
func (d *Dialer) handshakeZTLS(ctx context.Context, conn net.Conn, config *ztls.Config) (net.Conn, error) {
	ztlsConn := ztls.Client(conn, config)
	clearDeadline := d.setHandshakeDeadline(ctx, conn)
	if err := ztlsConn.Handshake(); err != nil {
		_ = ztlsConn.Close()
		return nil, err
	}
	clearDeadline()
	return ztlsConn, nil
}

// dialZTLSFallback dials hostPort through l4 and runs a ztls handshake with
// config and the cipher suites of Chrome, to reach a server that crypto/tls
// can't talk to (old versions, legacy ciphers).
func (d *Dialer) dialZTLSFallback(ctx context.Context, l4 l4dialer, opts *dialOptions, hostPort string, config *tls.Config) (net.Conn, error) {
	ztlsconfigCopy, err := fallbackZTLSConfig(config)
	if err != nil {
		return nil, err
	}
	return d.dialZTLS(ctx, l4, opts, hostPort, ztlsconfigCopy)
}

// fallbackZTLSConfig returns the ztls config of the fallback for config: its
// settings, with the cipher suites of Chrome.
func fallbackZTLSConfig(config *tls.Config) (*ztls.Config, error) {
	ztlsconfigCopy, err := AsZTLSConfig(config)
	if err != nil {
		return nil, errkit.Wrap(err, "could not convert tls config to ztls config")
	}
	ztlsconfigCopy.CipherSuites = ztls.ChromeCiphers
	return ztlsconfigCopy, nil
}

// tlsQuirk is what the TLS handshake with an address needed to succeed.
type tlsQuirk uint8

const (
	// quirkNoALPN means the server rejected the ALPN protocols of the
	// default config.
	quirkNoALPN tlsQuirk = 1 << iota
	// quirkZTLS means crypto/tls could not complete the handshake and ztls
	// could.
	quirkZTLS
)

// tlsQuirksOf returns the quirks recorded for the address with the given key.
func (d *Dialer) tlsQuirksOf(key string) tlsQuirk {
	if d.tlsQuirks == nil {
		return 0
	}
	quirks, err := d.tlsQuirks.GetIFPresent(key)
	if err != nil {
		return 0
	}
	return quirks
}

// addTLSQuirk records that the address with the given key needed quirk.
func (d *Dialer) addTLSQuirk(key string, quirk tlsQuirk) {
	if d.tlsQuirks == nil {
		return
	}
	_ = d.tlsQuirks.Set(key, d.tlsQuirksOf(key)|quirk)
}

// handshakeImpersonated runs a utls client handshake over conn with config and
// the ClientHello of opts.impersonateStrategy. When it fails, closing conn is
// left to the caller that dialed it.
func (d *Dialer) handshakeImpersonated(ctx context.Context, conn net.Conn, config *tls.Config, opts *dialOptions) (*utls.UConn, error) {
	uTLSConfig := asUTLSConfig(config)
	var uTLSConn *utls.UConn
	switch opts.impersonateStrategy {
	case impersonate.Random:
		uTLSConn = utls.UClient(conn, uTLSConfig, randomClientHelloID())
	case impersonate.Custom:
		spec, ownSession := newClientHelloSpec(opts.impersonateIdentity)
		// utls panics when it loads a cached session into an
		// extension that already holds one
		if ownSession {
			uTLSConfig.ClientSessionCache = nil
		}
		uTLSConn = utls.UClient(conn, uTLSConfig, utls.HelloCustom)
		if err := uTLSConn.ApplyPreset(spec); err != nil {
			return nil, err
		}
	case impersonate.Chrome:
		uTLSConn = utls.UClient(conn, uTLSConfig, utls.HelloChrome_106_Shuffle)
	}
	if len(config.NextProtos) > 0 {
		if err := setALPN(uTLSConn, config.NextProtos); err != nil {
			return nil, err
		}
	}
	clearDeadline := d.setHandshakeDeadline(ctx, conn)
	if err := uTLSConn.Handshake(); err != nil {
		return nil, err
	}
	clearDeadline()
	return uTLSConn, nil
}

// canFallbackToZTLS reports whether a failed crypto/tls handshake (handshakeErr,
// made with config) may be retried once with ztls and ztls.ChromeCiphers, to
// reach servers that crypto/tls refuses to talk to (old versions, legacy
// ciphers). The fallback can be disabled with Options.DisableZtlsFallback or
// the DISABLE_ZTLS_FALLBACK environment variable.
//
// Only a handshake failure of a plain crypto/tls dial falls back; dial errors
// (including proxy errors), impersonated and ztls dials do not. The fallback is
// refused when a retry can't reach more servers: the context is done, the
// handshake timed out, the server doesn't speak TLS, the server rejected the
// ALPN protocols, which ztls offers too, or config requires TLS 1.3, which
// leaves no older version or cipher to retry with. It is also refused when
// config doesn't carry over to ztls, see [carriesOverToZTLS].
func (d *Dialer) canFallbackToZTLS(ctx context.Context, config *tls.Config, handshakeErr error) bool {
	if ctx.Err() != nil || errkit.Is(handshakeErr, os.ErrDeadlineExceeded) || rejectedALPN(handshakeErr) {
		return false
	}
	var recordErr tls.RecordHeaderError
	if errkit.As(handshakeErr, &recordErr) {
		return false
	}
	return d.ztlsAllowed(config)
}

// ztlsAllowed reports whether a dial with config may use ztls instead of
// crypto/tls: the fallback is enabled, config allows a version older than TLS
// 1.3, and it carries over to ztls.
func (d *Dialer) ztlsAllowed(config *tls.Config) bool {
	if d.options.DisableZtlsFallback || disableZTLSFallback {
		return false
	}
	return config.MinVersion < tls.VersionTLS13 && carriesOverToZTLS(config)
}

// rejectedALPN reports whether the server ended the handshake with a
// no_application_protocol alert. crypto/tls doesn't export the type of
// received alerts, so the alert is matched by its text.
func rejectedALPN(err error) bool {
	var opErr *net.OpError
	return errkit.As(err, &opErr) && opErr.Op == "remote error" && opErr.Err != nil &&
		opErr.Err.Error() == "tls: no application protocol"
}

// carriesOverToZTLS reports whether a ztls retry with AsZTLSConfig(config)
// keeps the server checks, client certificate and ECH settings of config.
// AsZTLSConfig copies Certificates. It can't carry RootCAs, the verification
// callbacks, GetClientCertificate, or the ECH settings, so the retry would
// verify the server differently, omit a certificate chosen by callback, or
// send the hidden server name in the clear.
func carriesOverToZTLS(config *tls.Config) bool {
	return config.InsecureSkipVerify &&
		config.VerifyPeerCertificate == nil && config.VerifyConnection == nil &&
		config.GetClientCertificate == nil &&
		config.EncryptedClientHelloConfigList == nil && config.EncryptedClientHelloRejectionVerify == nil
}

// randomClientHelloID is HelloRandomized with the hybrid group tied to its key
// share. utls cannot answer a HelloRetryRequest for X25519MLKEM768, so a hello
// that advertises that group without a share fails when the server asks for it.
func randomClientHelloID() utls.ClientHelloID {
	weights := utls.DefaultWeights
	weights.CurveIDs_Append_X25519 = 1
	weights.KeyShare_Append_RandomGroups = 1
	id := utls.HelloRandomized
	id.Weights = &weights
	return id
}

// newClientHelloSpec returns the spec of identity for one connection, and
// whether the identity sets its own session.
//
// utls stores the state of a connection in the extensions of its spec: the
// server name, GREASE values and key shares it fills in, the padding it
// computes, and the session it resumes. Callers share an identity across dials
// and goroutines, so the spec gets a copy of each extension, and a new
// extension for the session that utls resumes. Otherwise concurrent dials
// would race on the identity, and a later dial would keep the server name of
// an earlier one, reuse key shares without their private keys, and fail or
// panic on a stored session.
//
// The spec keeps a server name or session ticket that the identity sets
// itself, and session extensions of other types, such as the
// FakePreSharedKeyExtension of ja3.ParseWithRaw. utls can't put a cached
// session in those.
func newClientHelloSpec(identity *impersonate.Identity) (spec *utls.ClientHelloSpec, ownSession bool) {
	s := utls.ClientHelloSpec(ptrutil.Safe(identity))
	s.Extensions = slices.Clone(s.Extensions)
	for i, ext := range s.Extensions {
		switch ext := ext.(type) {
		case *utls.SessionTicketExtension:
			if !ext.Initialized {
				s.Extensions[i] = &utls.SessionTicketExtension{}
				continue
			}
			ownSession = true
		case *utls.UtlsPreSharedKeyExtension:
			s.Extensions[i] = &utls.UtlsPreSharedKeyExtension{}
			continue
		case utls.ISessionTicketExtension, utls.PreSharedKeyExtension:
			ownSession = true
		}
		s.Extensions[i] = copyExtension(ext)
	}
	return &s, ownSession
}

// copyExtension returns a copy of ext that utls can fill in for one connection.
// utls assigns to the fields of an extension, and in place to the elements of
// some of its exported slices, such as the GREASE placeholders among the curves
// and versions, so the copy gets its own struct and exported slices. Any type
// is copied this way, since utls doesn't document which ones it writes to. An
// extension that isn't a pointer to a struct is returned as is.
func copyExtension(ext utls.TLSExtension) utls.TLSExtension {
	v := reflect.ValueOf(ext)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return ext
	}
	c := reflect.New(v.Elem().Type()).Elem()
	c.Set(v.Elem())
	for i := range c.NumField() {
		if f := c.Field(i); f.Kind() == reflect.Slice && f.CanSet() && !f.IsNil() {
			f.Set(reflect.AppendSlice(reflect.MakeSlice(f.Type(), 0, f.Len()), f))
		}
	}
	return c.Addr().Interface().(utls.TLSExtension)
}

// setALPN makes conn advertise protos as its ALPN protocols.
//
// Parroted and custom ClientHello specs carry their own ALPN extension, which
// overrides Config.NextProtos, so setALPN replaces that extension. A spec
// without ALPN stays without it, keeping its extension set.
func setALPN(conn *utls.UConn, protos []string) error {
	if err := conn.BuildHandshakeState(); err != nil {
		return err
	}
	for i, ext := range conn.Extensions {
		if _, ok := ext.(*utls.ALPNExtension); ok {
			conn.Extensions[i] = &utls.ALPNExtension{AlpnProtocols: protos}
		}
	}
	return nil
}

// handleDialError adds the address to the error of a dial through l4 and
// marks a timeout as temporary, or as permanent once the address has timed
// out more than MaxTemporaryErrors times in a row, see recordDialAttempt.
func (d *Dialer) handleDialError(err error, opts *dialOptions, l4 l4dialer) error {
	if err == nil {
		return nil
	}
	errx := errkit.FromError(err)
	errx = errx.SetAttr(slog.Any("address", opts.logAddress())) //nolint (ref https://github.com/projectdiscovery/utils/issues/657)

	if !utils.IsTimeout(err) || errx.Kind() == errkit.ErrKindNetworkPermanent {
		return errx
	}
	if errx.Kind() == errkit.ErrKindUnknown {
		// mark timeout errors as temporary
		errx = errx.SetKind(errkit.ErrKindNetworkTemporary)
	}
	if d.dialTimeoutErrors == nil {
		return errx
	}
	if _, wrapped := l4.(*utils.DialWrap); !wrapped {
		// a DialWrap reports the dials it makes itself, and returns the
		// error of its first dial to later dials without dialing
		d.recordDialAttempt(opts.key, err)
	}
	if count, getErr := d.dialTimeoutErrors.GetIFPresent(opts.key); getErr == nil && count.Load() > uint32(d.options.MaxTemporaryErrors) {
		// timed out too many times in a row, each within
		// MaxTemporaryToPermanentDuration of the last
		errx = errx.ResetKind().SetKind(errkit.ErrKindNetworkPermanent)
	}
	return errx
}

// recordDialAttempt counts the dial timeouts of the address with the given
// key. A successful dial resets the count. It is called only for dials that
// were made, so an error returned from a cache is not counted again.
func (d *Dialer) recordDialAttempt(key string, err error) {
	switch {
	case err == nil:
		d.dialTimeoutErrors.Remove(key)
	case errkit.Is(err, utils.ErrInflightCancel):
		// the caller gave up: says nothing about the address
	case utils.IsTimeout(err):
		count, getErr := d.dialTimeoutErrors.GetIFPresent(key)
		if getErr != nil {
			count = &atomic.Uint32{}
		}
		count.Add(1)
		_ = d.dialTimeoutErrors.Set(key, count)
	}
}

// setHandshakeDeadline bounds a TLS handshake by setting an absolute deadline on
// the underlying connection, derived from the dialer timeout and any earlier
// deadline already carried by ctx. It returns a function that clears the deadline
// once the handshake succeeds. Using the connection deadline avoids spawning a
// watchdog goroutine per handshake.
func (d *Dialer) setHandshakeDeadline(ctx context.Context, conn net.Conn) func() {
	deadline := time.Now().Add(d.GetTimeout())
	if cd, ok := ctx.Deadline(); ok && cd.Before(deadline) {
		deadline = cd
	}
	_ = conn.SetDeadline(deadline)
	return func() { _ = conn.SetDeadline(time.Time{}) }
}

// isValidTarget reports whether the network policy, the port lists and
// OnValidateTarget allow dialing ip.
func (d *Dialer) isValidTarget(hostname, ip, port string) bool {
	portInt, _ := strconv.Atoi(port)
	// Options.NetworkPolicy doesn't carry the port lists of Options, so both are checked
	if !d.networkpolicy.Validate(ip) || !d.networkpolicy.ValidatePort(portInt) || !d.validatePort(portInt) {
		return false
	}
	return d.options.OnValidateTarget == nil || d.options.OnValidateTarget(hostname, ip, port) == nil
}

func (d *Dialer) validatePort(port int) bool {
	for _, p := range d.options.DenyPortList {
		if p == port {
			return false
		}
	}
	if len(d.options.AllowPortList) > 0 {
		for _, p := range d.options.AllowPortList {
			if p == port {
				return true
			}
		}
		return false
	}
	return true
}

// flightPanic carries a panic out of the function of a shared flight.
// singleflight's DoChan runs the function in a goroutine of its own and
// re-raises a panic there, where no caller can recover it.
type flightPanic struct{ value any }

// shareFlight wraps fn, the function of a shared flight, so that a panic in
// it, of a callback for example, is handed to every caller of the flight.
func shareFlight(fn func() (any, error)) func() (any, error) {
	return func() (v any, err error) {
		defer func() {
			if r := recover(); r != nil {
				v, err = flightPanic{value: r}, nil
			}
		}()
		return fn()
	}
}

// flightValue returns the value of a shared flight, re-raising in the
// caller's goroutine a panic of its function.
func flightValue(v any) any {
	if p, ok := v.(flightPanic); ok {
		panic(p.value)
	}
	return v
}
