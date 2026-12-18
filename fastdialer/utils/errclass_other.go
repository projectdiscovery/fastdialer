//go:build !unix && !windows

package utils

import "syscall"

// Other platforms report dial errors without the errnos below, so a failure
// is never taken as a closed port or a local resource failure there.
var (
	closedErrnos []syscall.Errno
	localErrnos  []syscall.Errno
)
