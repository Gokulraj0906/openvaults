//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd

// Package memlock keeps key material out of swap and core dumps.
package memlock

import "errors"

// Supported reports whether memory locking is implemented on this OS.
const Supported = false

// Harden is not available on this OS (for example Windows). On Windows,
// protect the host with BitLocker and disable crash dumps for the service
// account; OpenVault still zeroes keys on seal.
func Harden() error {
	return errors.New("memory locking is not supported on this OS")
}
