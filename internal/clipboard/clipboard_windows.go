//go:build windows

package clipboard

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	gmemMoveable  = 0x0002
	cfUnicodeText = 13

	fmtExcludeFromMonitor = "ExcludeClipboardContentFromMonitorProcessing"
	fmtIncludeInHistory   = "CanIncludeInClipboardHistory"
	fmtUploadToCloud      = "CanUploadToCloudClipboard"
)

var (
	user32                         = windows.NewLazySystemDLL("user32.dll")
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procOpenClipboard              = user32.NewProc("OpenClipboard")
	procCloseClipboard             = user32.NewProc("CloseClipboard")
	procEmptyClipboard             = user32.NewProc("EmptyClipboard")
	procSetClipboardData           = user32.NewProc("SetClipboardData")
	procRegisterClipboardFormatW   = user32.NewProc("RegisterClipboardFormatW")
	procGetClipboardSequenceNumber = user32.NewProc("GetClipboardSequenceNumber")
	procIsClipboardFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")
	procGlobalAlloc                = kernel32.NewProc("GlobalAlloc")
	procGlobalFree                 = kernel32.NewProc("GlobalFree")
	procGlobalLock                 = kernel32.NewProc("GlobalLock")
	procGlobalUnlock               = kernel32.NewProc("GlobalUnlock")
	procRtlMoveMemory              = kernel32.NewProc("RtlMoveMemory")
)

func writeOS(value []byte, sensitive bool) (ClearFunc, error) {
	utf16Units, err := encodeUTF16NullTerminated(value)
	if err != nil {
		return nil, fmt.Errorf("encode clipboard text: %w", err)
	}
	defer clear(utf16Units[:cap(utf16Units)])

	sizeBytes := uintptr(len(utf16Units) * 2)
	hMem, _, allocErr := procGlobalAlloc.Call(gmemMoveable, sizeBytes)
	if hMem == 0 {
		return nil, fmt.Errorf("GlobalAlloc failed: %w", allocErr)
	}
	ownedByCaller := true
	defer func() {
		if ownedByCaller {
			zeroGlobalMem(hMem, sizeBytes)
			_, _, _ = procGlobalFree.Call(hMem)
		}
	}()

	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return nil, fmt.Errorf("GlobalLock failed: %w", lockErr)
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&utf16Units[0])), sizeBytes)
	runtime.KeepAlive(utf16Units)
	_, _, _ = procGlobalUnlock.Call(hMem)

	if err := openClipboardWithRetry(); err != nil {
		return nil, err
	}
	clipboardOpen := true
	closeClipboard := func() {
		if clipboardOpen {
			clipboardOpen = false
			_, _, _ = procCloseClipboard.Call()
		}
	}
	defer closeClipboard()

	if ok, _, emptyErr := procEmptyClipboard.Call(); ok == 0 {
		return nil, fmt.Errorf("EmptyClipboard failed: %w", emptyErr)
	}

	if sensitive {
		// Set concealment formats before CF_UNICODETEXT so a partial failure never commits unconcealed plaintext.
		for _, formatName := range []string{fmtExcludeFromMonitor, fmtIncludeInHistory, fmtUploadToCloud} {
			if err := setDWORDClipboardFormat(formatName, 0); err != nil {
				_, _, _ = procEmptyClipboard.Call()
				return nil, err
			}
		}
	}

	if handle, _, setErr := procSetClipboardData.Call(cfUnicodeText, hMem); handle == 0 {
		_, _, _ = procEmptyClipboard.Call()
		return nil, fmt.Errorf("SetClipboardData failed: %w", setErr)
	}
	ownedByCaller = false

	// CloseClipboard commits synthesized text formats and increments the sequence number,
	// so capture the sequence number immediately after closing.
	closeClipboard()
	seqBefore := clipboardSequenceNumber()
	return func() (bool, error) {
		return clearWindowsClipboardIfUnchanged(seqBefore)
	}, nil
}

func clearWindowsClipboardIfUnchanged(seqBefore uint32) (bool, error) {
	if clipboardSequenceNumber() != seqBefore {
		return false, nil
	}
	if err := openClipboardWithRetry(); err != nil {
		return false, err
	}
	defer func() {
		_, _, _ = procCloseClipboard.Call()
	}()
	if clipboardSequenceNumber() != seqBefore {
		return false, nil
	}
	if ok, _, emptyErr := procEmptyClipboard.Call(); ok == 0 {
		return false, fmt.Errorf("EmptyClipboard failed: %w", emptyErr)
	}
	return true, nil
}

func registerClipboardFormat(name string) (uintptr, error) {
	utf16Name, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, fmt.Errorf("encode clipboard format %q: %w", name, err)
	}
	fmtID, _, regErr := procRegisterClipboardFormatW.Call(uintptr(unsafe.Pointer(utf16Name)))
	runtime.KeepAlive(utf16Name)
	if fmtID == 0 {
		return 0, fmt.Errorf("RegisterClipboardFormatW(%q) failed: %w", name, regErr)
	}
	return fmtID, nil
}

func setDWORDClipboardFormat(name string, value uint32) error {
	fmtID, err := registerClipboardFormat(name)
	if err != nil {
		return err
	}
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], value)

	hMem, _, allocErr := procGlobalAlloc.Call(gmemMoveable, uintptr(len(raw)))
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc(%s) failed: %w", name, allocErr)
	}
	ownedByCaller := true
	defer func() {
		if ownedByCaller {
			_, _, _ = procGlobalFree.Call(hMem)
		}
	}()

	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return fmt.Errorf("GlobalLock(%s) failed: %w", name, lockErr)
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)))
	runtime.KeepAlive(raw)
	_, _, _ = procGlobalUnlock.Call(hMem)

	if handle, _, setErr := procSetClipboardData.Call(fmtID, hMem); handle == 0 {
		return fmt.Errorf("SetClipboardData(%s) failed: %w", name, setErr)
	}
	ownedByCaller = false
	return nil
}

func clipboardSequenceNumber() uint32 {
	seq, _, _ := procGetClipboardSequenceNumber.Call()
	return uint32(seq)
}

func isClipboardFormatAvailable(fmtID uintptr) bool {
	ok, _, _ := procIsClipboardFormatAvailable.Call(fmtID)
	return ok != 0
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

func encodeUTF16NullTerminated(value []byte) ([]uint16, error) {
	if bytes.IndexByte(value, 0) >= 0 {
		return nil, syscall.EINVAL
	}
	out := make([]uint16, 0, len(value)+1)
	for len(value) > 0 {
		r, width := utf8.DecodeRune(value)
		out = utf16.AppendRune(out, r)
		value = value[width:]
	}
	out = append(out, 0)
	return out, nil
}

func zeroGlobalMem(hMem, sizeBytes uintptr) {
	if hMem == 0 || sizeBytes == 0 {
		return
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return
	}
	defer func() {
		_, _, _ = procGlobalUnlock.Call(hMem)
	}()
	var zeroes [256]byte
	for off := uintptr(0); off < sizeBytes; {
		n := min(uintptr(len(zeroes)), sizeBytes-off)
		_, _, _ = procRtlMoveMemory.Call(ptr+off, uintptr(unsafe.Pointer(&zeroes[0])), n)
		off += n
	}
	runtime.KeepAlive(&zeroes)
}
