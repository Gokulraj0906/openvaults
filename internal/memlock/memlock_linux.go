//go:build linux

// Package memlock keeps key material out of swap and core dumps.
package memlock

import "syscall"

const prSetDumpable = 4

// Supported reports whether memory locking is implemented on this OS.
const Supported = true

// Harden locks all current and future pages in RAM (no swap) and disables
// core dumps. Requires CAP_IPC_LOCK or LimitMEMLOCK=infinity.
func Harden() error {
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
	return syscall.Mlockall(syscall.MCL_CURRENT | syscall.MCL_FUTURE)
}
