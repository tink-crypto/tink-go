// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package aessiv_test

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/tink-crypto/tink-go/v2/daead/aessiv"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func mustNewTestKey(t *testing.T) *aessiv.Key {
	t.Helper()
	p, err := aessiv.NewParameters(64, aessiv.VariantNoPrefix)
	if err != nil {
		t.Fatalf("aessiv.NewParameters() err = %v, want nil", err)
	}
	key, err := aessiv.NewKey(secretdata.NewBytesFromData(mustHexDecode(t, aesSIVKeyHex), insecuresecretdataaccess.Token{}), 0, p)
	if err != nil {
		t.Fatalf("aessiv.NewKey() err = %v, want nil", err)
	}
	return key
}

func TestRegisterPrimitiveConstructor_FailsIfNoPrimitiveConstructorRegistered(t *testing.T) {
	key := mustNewTestKey(t)
	b := config.NewBuilder()
	configWithoutAESSIV := b.Build()
	if _, err := configWithoutAESSIV.PrimitiveFromKey(key, reflect.TypeFor[tink.DeterministicAEAD](), internalapi.Token{}); err == nil {
		t.Errorf("configWithoutAESSIV.PrimitiveFromKey(%v, %v, %v) err = nil, want error", key, reflect.TypeFor[tink.DeterministicAEAD](), internalapi.Token{})
	}
}

func TestRegisterPrimitiveConstructor(t *testing.T) {
	key := mustNewTestKey(t)
	b := config.NewBuilder()
	if err := aessiv.RegisterPrimitiveConstructor(b, internalapi.Token{}); err != nil {
		t.Fatalf("aessiv.RegisterPrimitiveConstructor() err = %v, want nil", err)
	}
	configWithAESSIV := b.Build()

	daeadType := reflect.TypeFor[tink.DeterministicAEAD]()
	p, err := configWithAESSIV.PrimitiveFromKey(key, daeadType, internalapi.Token{})
	if err != nil {
		t.Fatalf("configWithAESSIV.PrimitiveFromKey(%v, %v) err = %v, want nil", key, daeadType, err)
	}
	d, ok := p.(tink.DeterministicAEAD)
	if !ok {
		t.Fatalf("p was of type %v, want tink.DeterministicAEAD", reflect.TypeOf(p))
	}
	got, err := d.DecryptDeterministically(mustHexDecode(t, aesSIVCiphertextHex), mustHexDecode(t, aesSIVAad))
	if err != nil {
		t.Fatalf("d.DecryptDeterministically() err = %v, want nil", err)
	}
	if !bytes.Equal(got, mustHexDecode(t, aesSIVMsgHex)) {
		t.Errorf("d.DecryptDeterministically() = %v, want %v", got, mustHexDecode(t, aesSIVMsgHex))
	}

	aeadType := reflect.TypeFor[tink.AEAD]()
	if _, err := configWithAESSIV.PrimitiveFromKey(key, aeadType, internalapi.Token{}); err == nil {
		t.Errorf("configWithAESSIV.PrimitiveFromKey(%v, %v) err = nil, want error", key, aeadType)
	}
}
