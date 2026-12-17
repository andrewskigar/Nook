package secret_test

import (
	"errors"
	"testing"

	"github.com/andrewskigar/nook/internal/domain/secret"
)

func TestSizeLimit_CheckStatesTheLimit(t *testing.T) {
	const limit = secret.SizeLimit(4)
	for _, value := range []*secret.Bytes{nil, secret.NewString(""), secret.NewString("1234")} {
		if err := limit.Check(value); err != nil {
			t.Errorf("%d bytes: %v", value.Len(), err)
		}
	}
	err := limit.Check(secret.NewString("12345"))
	if !errors.Is(err, secret.ErrTooLarge) || err.Error() != "input exceeds maximum allowed size (limit 4 bytes)" {
		t.Fatalf("over the limit: err = %v", err)
	}
}
