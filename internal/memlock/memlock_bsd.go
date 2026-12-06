//go:build darwin || freebsd || netbsd || openbsd

// Package memlock keeps key material out of swap and core dumps.
package memlock

import "golang.org/x/sys/unix"

// Supported reports whether memory locking is implemented on this OS.
const Supported = true

// Harden disables core dumps and locks memory where the OS allows it.
func Harden() error {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	return unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE)
}
