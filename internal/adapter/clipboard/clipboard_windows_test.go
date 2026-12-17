//go:build windows

package clipboard

import (
	"errors"
	"slices"
	"syscall"
	"testing"
	"unicode/utf16"
	"unsafe"
)

func TestWindowsClipboard_ConcealedFormatsAndConditionalClear(t *testing.T) {
	c := NewOS()

	// 1. Sensitive write registers and publishes all three Windows concealment formats.
	clearSensitive, err := c.Write([]byte("nook-test-sensitive-value"), true)
	if err != nil {
		t.Skipf("Windows desktop clipboard unavailable in this environment: %v", err)
	}

	for _, name := range []string{fmtExcludeFromMonitor, fmtIncludeInHistory, fmtUploadToCloud} {
		fmtID, err := registerClipboardFormat(name)
		if err != nil {
			t.Fatalf("registerClipboardFormat(%q): %v", name, err)
		}
		if !isClipboardFormatAvailable(fmtID) {
			t.Fatalf("expected concealment format %q to be present on sensitive clipboard write", name)
		}
	}

	// Clearing while unchanged succeeds and empties the clipboard.
	cleared, err := clearSensitive()
	if err != nil {
		t.Fatalf("clearSensitive failed: %v", err)
	}
	if !cleared {
		t.Fatal("expected unchanged sensitive clipboard to be cleared")
	}

	// 2. Non-sensitive write does NOT publish concealment formats.
	clearPlain, err := c.Write([]byte("nook-test-plain-value"), false)
	if err != nil {
		t.Fatalf("non-sensitive Write failed: %v", err)
	}
	for _, name := range []string{fmtExcludeFromMonitor, fmtIncludeInHistory, fmtUploadToCloud} {
		fmtID, err := registerClipboardFormat(name)
		if err != nil {
			t.Fatalf("registerClipboardFormat(%q): %v", name, err)
		}
		if isClipboardFormatAvailable(fmtID) {
			t.Fatalf("expected concealment format %q to be absent on non-sensitive write", name)
		}
	}

	// 3. Another write invalidates the earlier ClearFunc so it skips clearing.
	clearSecond, err := c.Write([]byte("nook-test-newer-value"), false)
	if err != nil {
		t.Fatalf("second Write failed: %v", err)
	}
	cleared, err = clearPlain()
	if err != nil {
		t.Fatalf("clearPlain after external change failed: %v", err)
	}
	if cleared {
		t.Fatal("expected clearPlain to skip clearing after clipboard sequence number changed")
	}

	// Clean up clipboard after test.
	_, _ = clearSecond()
}

func TestWindowsClipboard_EncodeUTF16AndZeroGlobalMem(t *testing.T) {
	// Rejects embedded NUL bytes identically to syscall.UTF16FromString.
	if _, err := encodeUTF16NullTerminated([]byte("abc\x00def")); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("expected EINVAL for embedded NUL, got %v", err)
	}

	// Encodes ASCII + multi-byte UTF-8 + non-BMP emoji surrogate pairs directly from []byte.
	sample := []byte("p@ss-é-😀")
	got, err := encodeUTF16NullTerminated(sample)
	if err != nil {
		t.Fatalf("encodeUTF16NullTerminated: %v", err)
	}
	want := append(utf16.Encode([]rune(string(sample))), 0)
	if !slices.Equal(got, want) {
		t.Fatalf("encodeUTF16NullTerminated = %v, want %v", got, want)
	}

	// zeroGlobalMem scrubs GlobalAlloc memory spanning multiple 256-byte chunks before freeing.
	payload := make([]byte, 600)
	for i := range payload {
		payload[i] = byte(i%251 + 1)
	}
	sizeBytes := uintptr(len(payload))
	hMem, _, allocErr := procGlobalAlloc.Call(gmemMoveable, sizeBytes)
	if hMem == 0 {
		t.Fatalf("GlobalAlloc: %v", allocErr)
	}
	defer func() {
		_, _, _ = procGlobalFree.Call(hMem)
	}()

	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		t.Fatalf("GlobalLock: %v", lockErr)
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&payload[0])), sizeBytes)
	_, _, _ = procGlobalUnlock.Call(hMem)

	zeroGlobalMem(hMem, sizeBytes)

	readBack := make([]byte, len(payload))
	ptr2, _, lockErr2 := procGlobalLock.Call(hMem)
	if ptr2 == 0 {
		t.Fatalf("GlobalLock 2: %v", lockErr2)
	}
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&readBack[0])), ptr2, sizeBytes)
	_, _, _ = procGlobalUnlock.Call(hMem)

	for i, b := range readBack {
		if b != 0 {
			t.Fatalf("zeroGlobalMem left byte %d = %d", i, b)
		}
	}
}
