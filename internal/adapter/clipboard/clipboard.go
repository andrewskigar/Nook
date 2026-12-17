package clipboard

// ClearFunc clears the OS clipboard only if its contents still match the write that returned it.
// Returning cleared=false with a nil error means the clipboard changed externally and was left untouched.
type ClearFunc = func() (cleared bool, err error)

// OSClipboard writes text to the host operating system clipboard without cgo.
type OSClipboard struct{}

// NewOS returns a concrete OSClipboard adapter.
func NewOS() *OSClipboard {
	return &OSClipboard{}
}

// Write copies value into the system clipboard without retaining the slice. When sensitive is true, supported
// platforms mark the clipboard entry to exclude it from clipboard history, cloud sync, and monitors. The returned
// ClearFunc wipes the clipboard only if its contents have not changed since this write.
func (c *OSClipboard) Write(value []byte, sensitive bool) (ClearFunc, error) {
	return writeOS(value, sensitive)
}
