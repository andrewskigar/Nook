//go:build windows

package clipboard

import "testing"

func TestWindowsClipboard_ConcealedFormatsAndConditionalClear(t *testing.T) {
	c := NewOS()

	// 1. Sensitive write registers and publishes all three Windows concealment formats.
	clearSensitive, err := c.Write("nook-test-sensitive-value", true)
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
	clearPlain, err := c.Write("nook-test-plain-value", false)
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
	clearSecond, err := c.Write("nook-test-newer-value", false)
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
