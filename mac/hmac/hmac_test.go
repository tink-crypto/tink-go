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

package hmac_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/tink-crypto/tink-go/v2/core/cryptofmt"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/mac/hmac"
	"github.com/tink-crypto/tink-go/v2/mac"
	"github.com/tink-crypto/tink-go/v2/secretdata"
)

func TestHMACKeyetGenerationFromParams(t *testing.T) {
	opts := hmac.ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 16,
		Variant:        hmac.VariantNoPrefix,
		HashType:       hmac.SHA256,
	}
	params, err := hmac.NewParameters(opts)
	if err != nil {
		t.Fatalf("hmac.NewKeyParams(%v) err = %v, want nil", opts, err)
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

func TestHMACKeysetGenerationFromKey(t *testing.T) {
	opts := hmac.ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 20,
		Variant:        hmac.VariantTink,
		HashType:       hmac.SHA256,
	}
	params, err := hmac.NewParameters(opts)
	if err != nil {
		t.Fatalf("hmac.NewKeyParams(%v) err = %v, want nil", opts, err)
	}
	// https://github.com/C2SP/wycheproof/blob/cd27d6419bedd83cbd24611ec54b6d4bfdb0cdca/testvectors/hmac_sha256_test.json#L37
	keyBytes := mustHexDecode(t, "85a7cbaae825bb82c9b6f6c5c2af5ac03d1f6daa63d2a93c189948ec41b9ded9")
	wantTag := slices.Concat([]byte{cryptofmt.TinkStartByte, 0x01, 0x02, 0x03, 0x04}, mustHexDecode(t, "0fe2f13bba2198f6dda1a084be928e304e9cb16a56bc0b7b939a073280244373")[:opts.TagSizeInBytes])
	data := mustHexDecode(t, "a59b")

	key, err := hmac.NewKey(secretdata.NewBytesFromData(keyBytes, insecuresecretdataaccess.Token{}), params, 0x01020304)
	if err != nil {
		t.Fatalf("hmac.NewKey() err = %v, want nil", err)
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
	if err := hmac.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("hmac.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	opts := hmac.ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 16,
		HashType:       hmac.SHA256,
		Variant:        hmac.VariantTink,
	}
	params, err := hmac.NewParameters(opts)
	if err != nil {
		t.Fatalf("hmac.NewParameters(%v) err = %v, want nil", opts, err)
	}
	const wantID = uint32(0x1234)
	k, err := cfg.KeyFromParameters(params, wantID, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) err = %v, want nil", params, wantID, err)
	}
	gotKey, ok := k.(*hmac.Key)
	if !ok {
		t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) returned type %T, want *hmac.Key", params, wantID, k)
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
	if err := hmac.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("hmac.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	opts := hmac.ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 16,
		HashType:       hmac.SHA256,
		Variant:        hmac.VariantTink,
	}
	params, err := hmac.NewParameters(opts)
	if err != nil {
		t.Fatalf("hmac.NewParameters(%v) err = %v, want nil", opts, err)
	}
	keyBytes, err := secretdata.NewBytesFromRand(32)
	if err != nil {
		t.Fatalf("secretdata.NewBytesFromRand(32) err = %v, want nil", err)
	}
	wantKey, err := hmac.NewKey(keyBytes, params, 0x1234)
	if err != nil {
		t.Fatalf("hmac.NewKey(keyBytes, %v, 0x1234) err = %v, want nil", params, err)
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
		{name: "RegisterKeyCreator", register: hmac.RegisterKeyCreator},
		{name: "RegisterProtoSerialization", register: hmac.RegisterProtoSerialization},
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
		{name: "RegisterKeyCreator", register: hmac.RegisterKeyCreator},
		{name: "RegisterProtoSerialization", register: hmac.RegisterProtoSerialization},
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
