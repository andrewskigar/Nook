package sshkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"math/big"
	"testing"

	"golang.org/x/crypto/ssh"
)

// parse returns key as ParsePrivateKey would see it.
func parse[T any](t *testing.T, key any) T {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ssh.ParseRawPrivateKey(pem.EncodeToMemory(block))
	if err != nil {
		t.Fatal(err)
	}
	parsed, ok := raw.(T)
	if !ok {
		t.Fatalf("parsed a %T", raw)
	}
	return parsed
}

func requireZero(t *testing.T, name string, n *big.Int) {
	t.Helper()
	for _, word := range n.Bits() {
		if word != 0 {
			t.Fatalf("%s was not wiped", name)
		}
	}
}

func TestWipeParsedKey_Ed25519(t *testing.T) {
	_, generated, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := parse[*ed25519.PrivateKey](t, generated)
	wipeParsedKey(key)
	if !bytes.Equal(*key, make([]byte, ed25519.PrivateKeySize)) {
		t.Fatal("private key was not wiped")
	}
}

func TestWipeParsedKey_RSA(t *testing.T) {
	generated, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key := parse[*rsa.PrivateKey](t, generated)
	wipeParsedKey(key)
	requireZero(t, "D", key.D)
	requireZero(t, "P", key.Primes[0])
	requireZero(t, "Q", key.Primes[1])
	requireZero(t, "Dp", key.Precomputed.Dp)
	requireZero(t, "Dq", key.Precomputed.Dq)
	requireZero(t, "Qinv", key.Precomputed.Qinv)
}

func TestWipeParsedKey_ECDSAWithoutTouchingTheSharedCurve(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			generated, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			want := *curve.Params()
			order, prime := new(big.Int).Set(want.N), new(big.Int).Set(want.P)

			key := parse[*ecdsa.PrivateKey](t, generated)
			wipeParsedKey(key)
			if scalar, err := key.Bytes(); err == nil && !bytes.Equal(scalar, make([]byte, len(scalar))) {
				t.Fatal("private scalar was not wiped")
			}

			if got := curve.Params(); got.N.Cmp(order) != 0 || got.P.Cmp(prime) != 0 {
				t.Fatal("the curve that every key shares was wiped")
			}
			digest := make([]byte, 32)
			sig, err := ecdsa.SignASN1(rand.Reader, generated, digest)
			if err != nil || !ecdsa.VerifyASN1(&generated.PublicKey, digest, sig) {
				t.Fatalf("another key on the same curve stopped working: %v", err)
			}
		})
	}
}

// nestedKey has the parts that common keys leave empty: multi-prime RSA keeps numbers in a slice of structs.
type nestedKey struct {
	X      *big.Int
	Absent *big.Int
	Extra  []struct{ Exp *big.Int }
	hidden *big.Int
}

func TestWipeParsedKey_NestedAndMissingNumbers(t *testing.T) {
	key := &nestedKey{X: big.NewInt(7), Extra: []struct{ Exp *big.Int }{{big.NewInt(8)}, {nil}}, hidden: big.NewInt(9)}
	wipeParsedKey(key)
	requireZero(t, "X", key.X)
	requireZero(t, "Extra[0].Exp", key.Extra[0].Exp)
	if key.hidden.Int64() != 9 {
		t.Fatal("unexported fields must be left alone")
	}

	wipeParsedKey(nil)
	wipeParsedKey((*nestedKey)(nil))
}
