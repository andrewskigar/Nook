//go:build !unix

package childprocess_test

import "os"

func runPlatformHelper(string) { os.Exit(3) }
