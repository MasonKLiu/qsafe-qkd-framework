//go:build !windows

package memsec

import "syscall"

func lockMemory(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	return syscall.Mlock(b) == nil
}

func unlockMemory(b []byte) {
	if len(b) == 0 {
		return
	}
	_ = syscall.Munlock(b)
}
