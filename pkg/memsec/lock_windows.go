//go:build windows

package memsec

import (
	"syscall"
	"unsafe"
)

var (
	kernel32        = syscall.NewLazyDLL("kernel32.dll")
	procVirtualLock = kernel32.NewProc("VirtualLock")
	procVirtualUnlk = kernel32.NewProc("VirtualUnlock")
)

func lockMemory(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	r1, _, _ := procVirtualLock.Call(
		uintptr(unsafe.Pointer(&b[0])),
		uintptr(len(b)),
	)
	return r1 != 0
}

func unlockMemory(b []byte) {
	if len(b) == 0 {
		return
	}
	_, _, _ = procVirtualUnlk.Call(
		uintptr(unsafe.Pointer(&b[0])),
		uintptr(len(b)),
	)
}
