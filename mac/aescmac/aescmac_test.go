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

package aescmac_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/tink-crypto/tink-go/v2/core/cryptofmt"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/mac/aescmac"
	"github.com/tink-crypto/tink-go/v2/mac"
	"github.com/tink-crypto/tink-go/v2/secretdata"
)

func TestAESCMACKeyetGenerationFromParams(t *testing.T) {
	opts := aescmac.ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 16,
		Variant:        aescmac.VariantNoPrefix,
	}
	params, err := aescmac.NewParameters(opts)
	if err != nil {
		t.Fatalf("aescmac.NewKeyParams(%v) err = %v, want nil", opts, err)
	}

	km := keyset.NewManager()
	keyID, err := km.AddNewKeyFromParameters(params)
	if err != nil {
		t.Fatalf("km.AddNewKeyFromParameters() err = %v, want nil", err)
	}
	if err := km.SetPrimary(keyID); err != nil {
		t.Fatalf("km.SetPrimary() err = %v, want nil", err)
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}

	m, err := mac.New(handle)
	if err != nil {
		t.Fatalf("mac.New() err = %v, want nil", err)
	}
	data := []byte("data")
	tag, err := m.ComputeMAC(data)
	if err != nil {
		t.Fatalf("m.ComputeMAC() err = %v, want nil", err)
	}
	if got, want := len(tag), opts.TagSizeInBytes; got != want {
		t.Errorf("len(tag) = %d, want %d", got, want)
	}
}

func TestAESCMACKeysetGenerationFromKey(t *testing.T) {
	opts := aescmac.ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 16,
		Variant:        aescmac.VariantTink,
	}
	params, err := aescmac.NewParameters(opts)
	if err != nil {
		t.Fatalf("aescmac.NewKeyParams(%v) err = %v, want nil", opts, err)
	}
	// https://github.com/C2SP/wycheproof/blob/cd27d6419bedd83cbd24611ec54b6d4bfdb0cdca/testvectors/aes_cmac_test.json#L1860
	keyBytes := mustHexDecode(t, "e754076ceab3fdaf4f9bcab7d4f0df0cbbafbc87731b8f9b7cd2166472e8eebc")
	wantTag := slices.Concat([]byte{cryptofmt.TinkStartByte, 0x01, 0x02, 0x03, 0x04}, mustHexDecode(t, "9d47482c2d9252bace43a75a8335b8b8"))
	data := mustHexDecode(t, "40")

	key, err := aescmac.NewKey(secretdata.NewBytesFromData(keyBytes, insecuresecretdataaccess.Token{}), params, 0x01020304)
	if err != nil {
		t.Fatalf("aescmac.NewKey() err = %v, want nil", err)
	}

	km := keyset.NewManager()
	keyID, err := km.AddKey(key)
	if err != nil {
		t.Fatalf("km.AddKey() err = %v, want nil", err)
	}
	if err := km.SetPrimary(keyID); err != nil {
		t.Fatalf("km.SetPrimary() err = %v, want nil", err)
	}
	// Add non-primary key.
	if _, err = km.AddNewKeyFromParameters(params); err != nil {
		t.Fatalf("km.AddNewKeyFromParameters() err = %v, want nil", err)
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	m, err := mac.New(handle)
	if err != nil {
		t.Fatalf("mac.New() err = %v, want nil", err)
	}
	tag, err := m.ComputeMAC(data)
	if err != nil {
		t.Fatalf("m.ComputeMAC() err = %v, want nil", err)
	}
	if got, want := tag, wantTag; !bytes.Equal(got, want) {
		t.Errorf("tag = %x, want %x", got, want)
	}
}

func TestRegisterKeyCreator(t *testing.T) {
	b := config.NewBuilder()
	if err := aescmac.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("aescmac.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	opts := aescmac.ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 16,
		Variant:        aescmac.VariantTink,
	}
	params, err := aescmac.NewParameters(opts)
	if err != nil {
		t.Fatalf("aescmac.NewParameters(%v) err = %v, want nil", opts, err)
	}
	const wantID = uint32(0x1234)
	k, err := cfg.KeyFromParameters(params, wantID, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) err = %v, want nil", params, wantID, err)
	}
	gotKey, ok := k.(*aescmac.Key)
	if !ok {
		t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) returned type %T, want *aescmac.Key", params, wantID, k)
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
	if err := aescmac.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("aescmac.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	opts := aescmac.ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 16,
		Variant:        aescmac.VariantTink,
	}
	params, err := aescmac.NewParameters(opts)
	if err != nil {
		t.Fatalf("aescmac.NewParameters(%v) err = %v, want nil", opts, err)
	}
	keyBytes, err := secretdata.NewBytesFromRand(32)
	if err != nil {
		t.Fatalf("secretdata.NewBytesFromRand(32) err = %v, want nil", err)
	}
	wantKey, err := aescmac.NewKey(keyBytes, params, 0x1234)
	if err != nil {
		t.Fatalf("aescmac.NewKey(keyBytes, %v, 0x1234) err = %v, want nil", params, err)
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
		{name: "RegisterKeyCreator", register: aescmac.RegisterKeyCreator},
		{name: "RegisterProtoSerialization", register: aescmac.RegisterProtoSerialization},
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
		{name: "RegisterKeyCreator", register: aescmac.RegisterKeyCreator},
		{name: "RegisterProtoSerialization", register: aescmac.RegisterProtoSerialization},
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
