// Package vaulttest builds Vault domain values for tests.
package vaulttest

import (
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

// MasterPassword returns s as a Master Password, panicking if it is not a valid one.
func MasterPassword(s string) vault.MasterPassword { return TakeMasterPassword([]byte(s)) }

// TakeMasterPassword is MasterPassword over the caller's own buffer, so that a test can check it gets wiped.
func TakeMasterPassword(raw []byte) vault.MasterPassword {
	p, err := vault.NewMasterPassword(secret.TakeBytes(raw))
	if err != nil {
		panic(err)
	}
	return p
}
