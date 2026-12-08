//go:build windows

package clipboard

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

const (
	gmemMoveable  = 0x0002
	cfUnicodeText = 13
)

var (
	user32               = syscall.NewLazyDLL("user32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procOpenClipboard    = user32.NewProc("OpenClipboard")
	procCloseClipboard   = user32.NewProc("CloseClipboard")
	procEmptyClipboard   = user32.NewProc("EmptyClipboard")
	procSetClipboardData = user32.NewProc("SetClipboardData")
	procGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	procGlobalFree       = kernel32.NewProc("GlobalFree")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	procRtlMoveMemory    = kernel32.NewProc("RtlMoveMemory")
)

func writeAllOS(text string) error {
	utf16Units, err := syscall.UTF16FromString(text)
	if err != nil {
		return fmt.Errorf("encode clipboard text: %w", err)
	}
	defer clear(utf16Units)

	sizeBytes := uintptr(len(utf16Units) * 2)
	hMem, _, allocErr := procGlobalAlloc.Call(gmemMoveable, sizeBytes)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc failed: %w", allocErr)
	}
	ownedByCaller := true
	defer func() {
		if ownedByCaller {
			_, _, _ = procGlobalFree.Call(hMem)
		}
	}()

	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return fmt.Errorf("GlobalLock failed: %w", lockErr)
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&utf16Units[0])), sizeBytes)
	_, _, _ = procGlobalUnlock.Call(hMem)

	if err := openClipboardWithRetry(); err != nil {
		return err
	}
	defer func() {
		_, _, _ = procCloseClipboard.Call()
	}()

	if ok, _, emptyErr := procEmptyClipboard.Call(); ok == 0 {
		return fmt.Errorf("EmptyClipboard failed: %w", emptyErr)
	}

	if handle, _, setErr := procSetClipboardData.Call(cfUnicodeText, hMem); handle == 0 {
		return fmt.Errorf("SetClipboardData failed: %w", setErr)
	}
	ownedByCaller = false
	return nil
}

func openClipboardWithRetry() error {
	var lastErr error
	for range 5 {
		ok, _, err := procOpenClipboard.Call(0)
		if ok != 0 {
			return nil
		}
		lastErr = err
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("OpenClipboard failed: %w", lastErr)
}
