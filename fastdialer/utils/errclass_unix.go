//go:build unix

package utils

import "syscall"

// closedErrnos say that nothing listens on the address dialed.
var closedErrnos = []syscall.Errno{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH}

// localErrnos say that the dialing machine ran out of a resource.
var localErrnos = []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.EADDRNOTAVAIL, syscall.ENOBUFS, syscall.EADDRINUSE}
