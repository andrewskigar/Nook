//go:build !windows

package identityfile

func isSharingViolation(error) bool {
	return false
}
