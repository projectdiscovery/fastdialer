package utils

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"

	"github.com/projectdiscovery/utils/errkit"
)

// dialErrClass is what the failure of a dial says about the address dialed.
type dialErrClass uint8

const (
	// dialErrOther is any other failure, a timeout included: the address did
	// not answer this time.
	dialErrOther dialErrClass = iota
	// dialErrClosed is a refused connection or a missing route: nothing
	// listens there.
	dialErrClosed
	// dialErrLocal is a failure of the dialing machine, such as running out
	// of file descriptors or local ports. It says nothing about the address.
	dialErrLocal
	// dialErrCanceled is a dial the caller gave up on.
	dialErrCanceled
)

// classifyDialError returns what err, the failure of one dial, says about the
// address dialed.
func classifyDialError(err error) dialErrClass {
	switch {
	case err == nil:
		return dialErrOther
	case errkit.Is(err, ErrInflightCancel) || errors.Is(err, context.Canceled):
		return dialErrCanceled
	case hasErrno(err, localErrnos):
		return dialErrLocal
	case hasErrno(err, closedErrnos):
		return dialErrClosed
	}
	return dialErrOther
}

// classifyDialErrors returns what the failures of dials to every ip of an
// address say about it. One failure of the dialing machine, or one dial the
// caller gave up on, makes the whole attempt say nothing about the address,
// and the address is closed only when every ip refused or had no route.
func classifyDialErrors(errs []error) dialErrClass {
	if len(errs) == 0 {
		return dialErrCanceled
	}
	closed := true
	for _, err := range errs {
		switch classifyDialError(err) {
		case dialErrLocal:
			return dialErrLocal
		case dialErrCanceled:
			return dialErrCanceled
		case dialErrClosed:
		default:
			closed = false
		}
	}
	if closed {
		return dialErrClosed
	}
	return dialErrOther
}

// hasErrno reports whether err wraps one of errnos.
func hasErrno(err error, errnos []syscall.Errno) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	for _, e := range errnos {
		if errno == e {
			return true
		}
	}
	return false
}

// IsTimeout reports whether err is a timeout: a deadline passed or a network
// operation timed out.
func IsTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
