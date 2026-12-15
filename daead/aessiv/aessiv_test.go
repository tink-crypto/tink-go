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

func TestRegisterKeyCreator(t *testing.T) {
	b := config.NewBuilder()
	if err := aessiv.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("aessiv.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	params, err := aessiv.NewParameters(64, aessiv.VariantTink)
	if err != nil {
		t.Fatalf("aessiv.NewParameters(64, aessiv.VariantTink) err = %v, want nil", err)
	}
	const wantID = uint32(0x1234)
	k, err := cfg.KeyFromParameters(params, wantID, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) err = %v, want nil", params, wantID, err)
	}
	gotKey, ok := k.(*aessiv.Key)
	if !ok {
		t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) returned type %T, want *aessiv.Key", params, wantID, k)
	}
	if !gotKey.Parameters().Equal(params) {
		t.Errorf("gotKey.Parameters() = %v, want %v", gotKey.Parameters(), params)
	}
	if gotID, hasID := gotKey.IDRequirement(); !hasID || gotID != wantID {
		t.Errorf("gotKey.IDRequirement() = (%d, %v), want (%d, true)", gotID, hasID, wantID)
	}
	if got, want := gotKey.KeyBytes().Len(), params.KeySizeInBytes(); got != want {
		t.Errorf("gotKey.KeyBytes().Len() = %d, want %d", got, want)
	}
}

func TestRegisterProtoSerialization(t *testing.T) {
	b := config.NewBuilder()
	if err := aessiv.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("aessiv.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	params, err := aessiv.NewParameters(64, aessiv.VariantTink)
	if err != nil {
		t.Fatalf("aessiv.NewParameters(64, aessiv.VariantTink) err = %v, want nil", err)
	}
	keyBytes, err := secretdata.NewBytesFromRand(64)
	if err != nil {
		t.Fatalf("secretdata.NewBytesFromRand(64) err = %v, want nil", err)
	}
	wantKey, err := aessiv.NewKey(keyBytes, 0x1234, params)
	if err != nil {
		t.Fatalf("aessiv.NewKey(keyBytes, 0x1234, %v) err = %v, want nil", params, err)
	}

	ks, err := cfg.SerializeKey(wantKey, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.SerializeKey(%v, internalapi.Token{}) err = %v, want nil", wantKey, err)
	}
	gotKey, err := cfg.ParseKey(ks, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.ParseKey(%v, internalapi.Token{}) err = %v, want nil", ks, err)
	}
	if !gotKey.Equal(wantKey) {
		t.Errorf("cfg.ParseKey(%v, internalapi.Token{}) = %v, want %v", ks, gotKey, wantKey)
	}

	ps, err := cfg.SerializeParameters(params, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.SerializeParameters(%v, internalapi.Token{}) err = %v, want nil", params, err)
	}
	gotParams, err := cfg.ParseParameters(ps, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.ParseParameters(%v, internalapi.Token{}) err = %v, want nil", ps, err)
	}
	if !gotParams.Equal(params) {
		t.Errorf("cfg.ParseParameters(%v, internalapi.Token{}) = %v, want %v", ps, gotParams, params)
	}
}

func TestRegisterKeyCreatorAndProtoSerialization_FailsWithNilBuilder(t *testing.T) {
	for _, tc := range []struct {
		name     string
		register func(*config.Builder, internalapi.Token) error
	}{
		{name: "RegisterKeyCreator", register: aessiv.RegisterKeyCreator},
		{name: "RegisterProtoSerialization", register: aessiv.RegisterProtoSerialization},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.register(nil, internalapi.Token{}); err == nil {
				t.Errorf("%s(nil, internalapi.Token{}) err = nil, want error", tc.name)
			}
		})
	}
}

func TestRegisterKeyCreatorAndProtoSerialization_FailsIfCalledTwice(t *testing.T) {
	for _, tc := range []struct {
		name     string
		register func(*config.Builder, internalapi.Token) error
	}{
		{name: "RegisterKeyCreator", register: aessiv.RegisterKeyCreator},
		{name: "RegisterProtoSerialization", register: aessiv.RegisterProtoSerialization},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := config.NewBuilder()
			if err := tc.register(b, internalapi.Token{}); err != nil {
				t.Fatalf("first %s(b, internalapi.Token{}) err = %v, want nil", tc.name, err)
			}
			if err := tc.register(b, internalapi.Token{}); err == nil {
				t.Errorf("second %s(b, internalapi.Token{}) err = nil, want error", tc.name)
			}
		})
	}
}
