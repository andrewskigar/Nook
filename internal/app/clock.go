package app

import "time"

// Clock is the narrow consumer-defined port providing UTC wall-clock timestamps.
type Clock interface {
	Now() time.Time
}

// SystemClock returns the host operating system's current UTC time.
type SystemClock struct{}

// Now returns time.Now().UTC().
func (SystemClock) Now() time.Time {
	return time.Now().UTC()
}
