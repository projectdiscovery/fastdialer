package utils

import (
	"context"
	"errors"
	"iter"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/utils/errkit"
	iputil "github.com/projectdiscovery/utils/ip"
)

// == DialWrap =====
// DialWrap is a net dialer wrapper optimized for dialing hostnames with multiple IPs.
// It attempts the first dial in parallel, blocking all other dials until this first dial is complete.
// If multiple connections are established during this first parallel dial, they are randomly distributed to
// all paused dials. If the first dial was successful, or failed for a reason that says nothing about the
// target (the dial was cancelled, or the local machine ran out of file descriptors or ports), new connections
// are created as needed. If the target refused or did not answer, that error is returned to later dials,
// without dialing, until it expires (see SetErrorCacheTTL).
//
// when dialing new connections after first dial, a happy eyeballs algorithm is used to establish new connections
// Happy Eyeballs Algo =
// Ips are split into Ipv4 and Ipv6
// Ipv6 are first dialed in serial and after fallback delay (300ms) Ipv4 are dialed in parallel
// whichever returns first is used while the other is cancelled
// stdlib dialer uses the same approach
//
// Note:
// Earlier we had tried to reuse connections by always dialing in parallel,
// but that resulted in `use of closed network connection` error. which happens
// when tcp keep alive is disabled / not supported or the connection was used when it was expired(keep alive timeout)
// i.e why we have fallen back to use happy eyeballs algorithm.

// Error constants
var (
	// errGotConnection has already been established
	ErrInflightCancel = errkit.New("context cancelled before establishing connection")
	ErrNoIPs          = errkit.New("no ips provided in dialWrap")
	// ErrPortClosedOrFiltered is the error of a first dial that every ip of
	// the target refused or had no route to. Despite its name, it is not
	// returned for a target that did not answer, see ErrPortFiltered.
	ErrPortClosedOrFiltered = errkit.New("port closed or filtered").SetKind(errkit.ErrKindNetworkPermanent)
	// ErrPortFiltered is the error of a first dial that did not get an
	// answer, such as a timeout. It is temporary: the target may answer later.
	ErrPortFiltered = errkit.New("port filtered or not responding").SetKind(errkit.ErrKindNetworkTemporary)

	// ExpireConnAfter is the default duration after which a cached connection
	// expires.
	//
	// Deprecated: use [DefaultConnExpiry] instead.
	ExpireConnAfter = time.Duration(5) * time.Second
)

const (
	// DefaultConnExpiry is the default duration after which a cached
	// connection expires.
	//
	// This is used when Options.ConnectionCacheExpiry is not set.
	// Use the SetExpireConnAfter method to adjust.
	DefaultConnExpiry = time.Duration(10) * time.Second

	// DefaultErrorCacheTTL is the default duration for which the error of
	// the first dial is returned to later dials. Use the SetErrorCacheTTL
	// method to adjust.
	DefaultErrorCacheTTL = 30 * time.Second
)

// dialResult represents the result of a dial operation
type dialResult struct {
	net.Conn
	error
	primary bool
	done    bool
	expiry  time.Time
}

// DialWrap wraps the net dialer taking in and only dials
// to given ips. This implementation retains the original
// Happy Eyeballs algorithm and dual stack support.
type DialWrap struct {
	dialer *net.Dialer
	ips    []net.IP
	// ipStrs are the ips as strings, and the addrs* the ip:port addresses
	// dialed, all computed once so a dial doesn't format them again
	ipStrs    []string
	addrs     []string
	addrsIPv4 []string
	addrsIPv6 []string
	network   string
	address   string
	port      string

	// expireConnAfter is the duration after which a cached connection expires.
	expireConnAfter time.Duration
	// errTTL is how long the error of the first connection is returned to
	// later dials; zero or negative means never.
	errTTL time.Duration
	// errUntil is when the cached error of the first connection expires, in
	// unix nanoseconds, or 0 when no error is cached.
	errUntil atomic.Int64
	// onAttempt is called with the result of each dial the wrap makes.
	onAttempt func(error)

	// all connections blocks until a first connection is established
	// subsequent calls will behave upon first result
	busyFirstConnection      *atomic.Bool
	completedFirstConnection *atomic.Bool
	firstConnectionDuration  time.Duration
	mu                       sync.RWMutex
	// firstDone is closed once the first connection completed.
	firstDone chan struct{}
	// firstDeadline is when the first connection gives up, in unix
	// nanoseconds, or 0 when it has no deadline.
	firstDeadline atomic.Int64
	// errMu guards err, the error returned by first connection
	errMu sync.Mutex
	err   error
}

// NewDialWrap creates a new dial wrap instance and returns it.
func NewDialWrap(dialer *net.Dialer, ips []string, network, address, port string) (*DialWrap, error) {
	d := &DialWrap{
		dialer:                   dialer,
		expireConnAfter:          DefaultConnExpiry,
		errTTL:                   DefaultErrorCacheTTL,
		completedFirstConnection: &atomic.Bool{},
		busyFirstConnection:      &atomic.Bool{},
		network:                  network,
		address:                  address,
		port:                     port,
		firstDone:                make(chan struct{}),
	}
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		ipStr := parsed.String()
		addr := net.JoinHostPort(ipStr, port)
		d.ips = append(d.ips, parsed)
		d.ipStrs = append(d.ipStrs, ipStr)
		d.addrs = append(d.addrs, addr)
		if iputil.IsIPv4(ip) {
			d.addrsIPv4 = append(d.addrsIPv4, addr)
		} else {
			d.addrsIPv6 = append(d.addrsIPv6, addr)
		}
	}
	if len(d.ips) == 0 {
		return nil, ErrNoIPs
	}
	return d, nil
}

// DialContext is the main entry point for dialing
func (d *DialWrap) DialContext(ctx context.Context, _ string, _ string) (net.Conn, error) {
	// Once the first connection completed, a dial needs no coordination with
	// it.
	if d.completedFirstConnection.Load() {
		return d.dialAfterFirst(ctx)
	}
	// The caller that starts the first connection waits for it alone. Its
	// completion is signalled before the connection is handed over, so also
	// waiting on that signal could dial again and leak the first connection.
	// It waits even once ctx is done: the dial stops with ctx, and only its
	// result tells a timeout of the address from a caller that gave up.
	if first := d.doFirstConnection(ctx); first != nil {
		res, ok := <-first
		if !ok {
			return d.dialAfterFirst(ctx)
		}
		if res.Conn != nil {
			// check expiry
			if res.expiry.Before(time.Now()) {
				_ = res.Close()
				return d.dialAfterFirst(ctx)
			}
			return res.Conn, nil
		}
		// the error of this caller's own first dial
		return nil, res.error
	}
	if err := d.waitFirstConnection(ctx); err != nil {
		return nil, err
	}
	return d.dialAfterFirst(ctx)
}

// waitFirstConnection waits for the first connection to complete. A caller
// whose ctx is done gives up, unless the first connection has completed or
// gives up by the deadline of ctx: its result is then this caller's too,
// rather than a cancellation that depends on which one was seen first.
func (d *DialWrap) waitFirstConnection(ctx context.Context) error {
	select {
	case <-d.firstDone:
		return nil
	case <-ctx.Done():
	}
	if !d.completedFirstConnection.Load() && !d.firstEndsBy(ctx) {
		return errkit.Append(ErrInflightCancel, ctx.Err())
	}
	<-d.firstDone
	return nil
}

// firstEndsBy reports whether ctx ended at its deadline and the first
// connection gives up no later than that deadline.
func (d *DialWrap) firstEndsBy(ctx context.Context) bool {
	first := d.firstDeadline.Load()
	deadline, ok := ctx.Deadline()
	return first != 0 && ok && errors.Is(ctx.Err(), context.DeadlineExceeded) && first <= deadline.UnixNano()
}

// dialAfterFirst dials once the first connection has completed. While the
// error of the first connection is cached it returns that error instead.
func (d *DialWrap) dialAfterFirst(ctx context.Context) (net.Conn, error) {
	if err := d.cachedErr(); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		// gave up while waiting for the first connection: nothing was dialed
		return nil, errkit.Append(ErrInflightCancel, ctx.Err())
	}
	start := time.Now()
	conn, err := d.dial(ctx)
	switch {
	case err == nil:
	case gaveUp(ctx, start):
		err = errkit.Append(ErrInflightCancel, ctx.Err())
	default:
		// the same error a first dial failing this way returns
		err, _ = dialError(addressErrors(ctx, []error{err}))
	}
	d.reportAttempt(err)
	return conn, err
}

// cachedErr returns the error of the first connection while it is cached.
func (d *DialWrap) cachedErr() error {
	until := d.errUntil.Load()
	if until == 0 || time.Now().UnixNano() >= until {
		return nil
	}
	d.errMu.Lock()
	defer d.errMu.Unlock()
	return d.err
}

// Expired reports whether the first connection failed and the error it
// cached has expired. A dialer that keeps wraps should then replace this one,
// so the next dial resolves and connects anew.
func (d *DialWrap) Expired() bool {
	until := d.errUntil.Load()
	return until != 0 && time.Now().UnixNano() >= until
}

// reportAttempt passes the result of a dial the wrap made to the attempt
// hook.
func (d *DialWrap) reportAttempt(err error) {
	if d.onAttempt != nil {
		d.onAttempt(err)
	}
}

func (d *DialWrap) doFirstConnection(ctx context.Context) chan *dialResult {
	// Claim the first dial in one atomic step; a separate Load and Store would
	// let two callers both see false and each start a first dial (#666).
	if !d.busyFirstConnection.CompareAndSwap(false, true) {
		return nil
	}
	now := time.Now()
	deadline := d.deadline(ctx, now)
	if !deadline.IsZero() {
		d.firstDeadline.Store(deadline.UnixNano())
	}

	size := len(d.addrs)
	ch := make(chan *dialResult, size)

	// dial parallel
	go func() {
		defer close(ch)

		conns, cache, err := d.dialAllParallel(ctx, deadline)
		// before completion, so every caller handed the result of this
		// dial finds it counted by the attempt hook
		d.reportAttempt(err)

		d.errMu.Lock()
		d.SetFirstConnectionDuration(time.Since(now))
		d.err = err
		if err != nil && cache && d.errTTL > 0 {
			// stored before the completion flag, which the fast path of
			// DialContext reads without the lock
			d.errUntil.Store(time.Now().Add(d.errTTL).UnixNano())
		}
		d.completedFirstConnection.Store(true)
		close(d.firstDone)
		d.errMu.Unlock()

		if err != nil {
			ch <- &dialResult{error: err}
			return
		}
		for _, conn := range conns {
			ch <- conn
		}
	}()
	return ch
}

// dialAllParallel connects to all the given addresses in parallel, by
// deadline unless it is zero, returning immediately when the first successful
// connection is established. Remaining dial attempts are canceled to avoid
// unnecessary delays.
//
// When every dial fails, it reports whether later dials may be answered with
// the error: not when the dial was cancelled or the local machine ran out of
// a resource, since that says nothing about the target.
func (d *DialWrap) dialAllParallel(ctx context.Context, deadline time.Time) ([]*dialResult, bool, error) {
	callerCtx, start := ctx, time.Now()
	if !deadline.IsZero() {
		if d, ok := ctx.Deadline(); !ok || deadline.Before(d) {
			subCtx, cancel := context.WithDeadline(ctx, deadline)
			defer cancel()
			ctx = subCtx
		}
	}

	dialCtx, dialCancel := context.WithCancel(ctx)
	defer dialCancel()

	numIPs := len(d.addrs)
	rec := make(chan *dialResult, numIPs)

	for _, addr := range d.addrs {
		go func(addr string) {
			select {
			case <-dialCtx.Done():
				rec <- &dialResult{error: errkit.Append(ErrInflightCancel, dialCtx.Err())}
			default:
				c, err := d.dialer.DialContext(dialCtx, d.network, addr)
				rec <- &dialResult{Conn: c, error: err, expiry: time.Now().Add(d.expireConnAfter)}
			}
		}(addr)
	}

	var conns []*dialResult
	var errs []error
	received := 0

	// Every result is read, rather than returning when ctx is done: the
	// timeout of the dialer is the deadline of ctx, so a dial that timed out
	// would otherwise look like one the caller gave up on, and a connection
	// that arrived meanwhile would be left open. The dials stop with dialCtx,
	// a child of ctx, so this returns promptly once ctx is done.
	for received < numIPs {
		result := <-rec
		received++
		if result.Conn != nil {
			conns = append(conns, result)

			dialCancel()
			go func() {
				for i := received; i < numIPs; i++ {
					if r := <-rec; r.Conn != nil {
						_ = r.Close()
					}
				}
			}()

			return conns, false, nil
		}
		errs = append(errs, result.error)
	}

	if gaveUp(callerCtx, start) {
		// the dial says nothing about the address
		return nil, false, errkit.Append(ErrInflightCancel, callerCtx.Err())
	}
	err, cache := dialError(addressErrors(callerCtx, errs))
	return nil, cache, err
}

// minTimeoutBudget is the least time a dial must have had for its deadline
// to say that the address doesn't answer. It is below the shortest timeout of
// fastdialer's Dialer, one second, whose deadline is set a moment before the
// dial starts.
const minTimeoutBudget = 500 * time.Millisecond

// gaveUp reports whether ctx ended a dial started at start for a reason that
// says nothing about the address: a cancel, or a deadline that left the dial
// less than minTimeoutBudget, as when the caller had spent its time on
// something else. The timeout of a dial is often the deadline of ctx, set by
// the caller or by fastdialer's Dialer, so a deadline the dial had time for
// is a timeout like any other.
func gaveUp(ctx context.Context, start time.Time) bool {
	if err := ctx.Err(); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	deadline, ok := ctx.Deadline()
	if !ok || deadline.Sub(start) >= minTimeoutBudget {
		return false
	}
	// A short deadline: the dial gave up if it ran into it. The socket
	// times out at the deadline of ctx, at times a moment before ctx is
	// done, so the clock tells rather than ctx.Err.
	return !time.Now().Before(deadline.Add(-time.Millisecond))
}

// addressErrors returns errs, the errors of dials that ended with ctx done
// when the caller didn't give up, as the timeouts they are: a dial stopped by
// the deadline of ctx may have been reported as cancelled.
func addressErrors(ctx context.Context, errs []error) []error {
	if ctx.Err() == nil {
		return errs
	}
	timeouts := make([]error, 0, len(errs)+1)
	for _, err := range errs {
		if !errkit.Is(err, ErrInflightCancel) && !errors.Is(err, context.Canceled) {
			timeouts = append(timeouts, err)
		}
	}
	return append(timeouts, context.DeadlineExceeded)
}

// dialError returns the error of a dial whose attempts failed with errs, and
// whether it says something about the target, so that later dials may be
// answered with it: a refused connection or a missing route on every ip is
// ErrPortClosedOrFiltered, any other failure ErrPortFiltered, while a
// cancelled dial or a failure of the local machine is returned as it is.
func dialError(errs []error) (error, bool) {
	var finalErr error
	for _, err := range errs {
		finalErr = errkit.Append(finalErr, err)
	}
	switch classifyDialErrors(errs) {
	case dialErrCanceled:
		if finalErr == nil {
			return ErrInflightCancel, false
		}
		return errkit.Append(ErrInflightCancel, finalErr), false
	case dialErrLocal:
		return finalErr, false
	case dialErrClosed:
		return errkit.Append(ErrPortClosedOrFiltered, finalErr), true
	default:
		return errkit.Append(ErrPortFiltered, finalErr), true
	}
}

// dial is the main dialing function
func (d *DialWrap) dial(ctx context.Context) (net.Conn, error) {
	deadline := d.deadline(ctx, time.Now())
	if !deadline.IsZero() {
		if d, ok := ctx.Deadline(); !ok || deadline.Before(d) {
			subCtx, cancel := context.WithDeadline(ctx, deadline)
			defer cancel()
			ctx = subCtx
		}
	}

	if d.network == "tcp" && d.dualStack() && len(d.addrsIPv4) > 0 && len(d.addrsIPv6) > 0 {
		return d.dialParallel(ctx, d.addrsIPv4, d.addrsIPv6, d.network)
	}
	return d.dialSerial(ctx, d.addrs, d.network)
}

// deadline returns the earliest of:
//   - now+Timeout
//   - d.Deadline
//   - the context's deadline
//
// Or zero, if none of Timeout, Deadline, or context's deadline is set.
func (d *DialWrap) deadline(ctx context.Context, now time.Time) (earliest time.Time) {
	// including negative, for historical reasons
	if d.dialer.Timeout != 0 {
		earliest = now.Add(d.dialer.Timeout + d.FirstConnectionTook())
	}
	if de, ok := ctx.Deadline(); ok {
		earliest = minNonzeroTime(earliest, de.Add(d.FirstConnectionTook()))
	}
	return earliest
}

// MultipathTCP is a getter for the MultipathTCP field
func (d *DialWrap) MultipathTCP() bool {
	return d.dialer.MultipathTCP()
}

// SetMultipathTCP is a setter for the MultipathTCP field
func (d *DialWrap) SetMultipathTCP(use bool) {
	d.dialer.SetMultipathTCP(use)
}

// dualStack is a getter for the dualStack field
func (d *DialWrap) dualStack() bool { return d.dialer.FallbackDelay >= 0 }

// fallbackDelay is a getter for the fallbackDelay field
func (d *DialWrap) fallbackDelay() time.Duration {
	if d.dialer.FallbackDelay > 0 {
		return d.dialer.FallbackDelay
	} else {
		return 300 * time.Millisecond
	}
}

// dialParallel races two copies of dialSerial, giving the first a
// head start. It returns the first established connection and
// closes the others. Otherwise it returns an error from the first
// primary address.
func (d *DialWrap) dialParallel(ctx context.Context, primaries, fallbacks []string, network string) (net.Conn, error) {
	if len(fallbacks) == 0 {
		return d.dialSerial(ctx, primaries, network)
	}

	returned := make(chan struct{})
	defer close(returned)

	results := make(chan dialResult) // unbuffered

	startRacer := func(ctx context.Context, primary bool) {
		ras := primaries
		if !primary {
			ras = fallbacks
		}
		c, err := d.dialSerial(ctx, ras, network)
		select {
		case results <- dialResult{Conn: c, error: err, primary: primary, done: true}:
		case <-returned:
			if c != nil {
				_ = c.Close()
			}
		}
	}

	var primary, fallback dialResult

	// Start the main racer.
	primaryCtx, primaryCancel := context.WithCancel(ctx)
	defer primaryCancel()
	go startRacer(primaryCtx, true)

	// Start the timer for the fallback racer.
	fallbackTimer := time.NewTimer(d.fallbackDelay())
	defer fallbackTimer.Stop()

	for {
		select {
		case <-fallbackTimer.C:
			fallbackCtx, fallbackCancel := context.WithCancel(ctx)
			defer fallbackCancel()
			go startRacer(fallbackCtx, false)

		case res := <-results:
			if res.error == nil {
				return res.Conn, nil
			}
			if res.primary {
				primary = res
			} else {
				fallback = res
			}
			if primary.done && fallback.done {
				return nil, primary.error
			}
			if res.primary && fallbackTimer.Stop() {
				// If we were able to stop the timer, that means it
				// was running (hadn't yet started the fallback), but
				// we just got an error on the primary path, so start
				// the fallback immediately (in 0 nanoseconds).
				fallbackTimer.Reset(0)
			}
		}
	}
}

// IPs returns the ips of the target
func (d *DialWrap) IPs() []net.IP {
	return slices.Clone(d.ips)
}

// AllIPs yields the ips of the target as strings, without copying them.
func (d *DialWrap) AllIPs() iter.Seq[string] {
	return slices.Values(d.ipStrs)
}

// Address returns ip and port of the target
// if multiple ips are present, it returns the first one
func (d *DialWrap) Address() (string, string) {
	if len(d.ipStrs) == 0 {
		return "", ""
	}
	return d.ipStrs[0], d.port
}

// dialSerial connects to a list of addresses in sequence, returning
// either the first successful connection, or the first error.
func (d *DialWrap) dialSerial(ctx context.Context, addrs []string, network string) (net.Conn, error) {
	var firstErr error // The error from the first address is most relevant.

	for _, addr := range addrs {
		select {
		case <-ctx.Done():
			// improve this error message
			return nil, ctx.Err()
		default:
		}

		c, err := d.dialer.DialContext(ctx, network, addr)
		if err == nil {
			return c, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}

	if firstErr == nil {
		firstErr = errkit.Wrap(net.UnknownNetworkError(network), "dialSerial")
	}
	return nil, firstErr
}

func minNonzeroTime(a, b time.Time) time.Time {
	if a.IsZero() {
		return b
	}
	if b.IsZero() || a.Before(b) {
		return a
	}
	return b
}

func (d *DialWrap) FirstConnectionTook() time.Duration {
	d.mu.RLock()
	defer d.mu.RUnlock()

	return d.firstConnectionDuration
}

func (d *DialWrap) SetFirstConnectionDuration(dur time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.firstConnectionDuration = dur
}

// SetExpireConnAfter sets the duration after which a cached connection expires.
// If dur is 0, [DefaultConnExpiry] is used.
func (d *DialWrap) SetExpireConnAfter(dur time.Duration) {
	if dur == 0 {
		dur = DefaultConnExpiry
	}

	d.expireConnAfter = dur
}

// SetErrorCacheTTL sets how long the error of a failed first connection is
// returned to later dials without dialing. If dur is 0,
// [DefaultErrorCacheTTL] is used; if it is negative, every dial is attempted.
// It must be called before the first dial.
func (d *DialWrap) SetErrorCacheTTL(dur time.Duration) {
	if dur == 0 {
		dur = DefaultErrorCacheTTL
	}
	d.errTTL = dur
}

// SetAttemptHook sets a function called with the result of each dial the wrap
// makes, nil on success. It is not called for the errors the wrap returns
// without dialing. It must be called before the first dial.
func (d *DialWrap) SetAttemptHook(fn func(err error)) {
	d.onAttempt = fn
}
