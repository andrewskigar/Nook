package clipboard

// OSClipboard writes text to the host operating system clipboard without cgo.
type OSClipboard struct{}

// NewOS returns a concrete OSClipboard adapter.
func NewOS() *OSClipboard {
	return &OSClipboard{}
}

// WriteAll copies text into the system clipboard.
func (c *OSClipboard) WriteAll(text string) error {
	return writeAllOS(text)
}
