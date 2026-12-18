package sshkey

import (
	"math/big"
	"reflect"
)

// wipeParsedKey overwrites every number and byte slice in the exported fields of key, a private key that
// x/crypto/ssh parsed. The public parts go with the rest: key must not be used afterwards.
//
// It walks the fields instead of naming them, because the standard library marks some of them as deprecated although its
// parsers still fill them in. What it keeps in unexported fields, such as a second copy of an RSA key, is out of reach.
func wipeParsedKey(key any) {
	if key != nil {
		wipeValue(reflect.ValueOf(key))
	}
}

func wipeValue(v reflect.Value) {
	if n, ok := reflect.TypeAssert[*big.Int](v); ok {
		if n != nil {
			clear(n.Bits())
		}
		return
	}
	// Interfaces are not followed: an ECDSA key's Curve is shared by the whole process.
	switch kind := v.Kind(); {
	case kind == reflect.Pointer && !v.IsNil():
		wipeValue(v.Elem())
	case kind == reflect.Struct:
		for field, value := range v.Fields() {
			if field.IsExported() {
				wipeValue(value)
			}
		}
	case kind == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8:
		clear(v.Bytes())
	case kind == reflect.Slice:
		for i := range v.Len() {
			wipeValue(v.Index(i))
		}
	}
}
