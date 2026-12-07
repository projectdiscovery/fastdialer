//go:build windows

package utils

import "syscall"

// Winsock error codes (winsock2.h). Dials report them as is, and the syscall
// package's ECONNREFUSED and the like are invented values that never match.
const (
	wsaEMFILE        syscall.Errno = 10024
	wsaEADDRINUSE    syscall.Errno = 10048
	wsaEADDRNOTAVAIL syscall.Errno = 10049
	wsaENETUNREACH   syscall.Errno = 10051
	wsaENOBUFS       syscall.Errno = 10055
	wsaECONNREFUSED  syscall.Errno = 10061
	wsaEHOSTUNREACH  syscall.Errno = 10065
)

// closedErrnos say that nothing listens on the address dialed.
var closedErrnos = []syscall.Errno{wsaECONNREFUSED, wsaEHOSTUNREACH, wsaENETUNREACH}

// localErrnos say that the dialing machine ran out of a resource.
var localErrnos = []syscall.Errno{wsaEMFILE, wsaENOBUFS, wsaEADDRNOTAVAIL, wsaEADDRINUSE}
