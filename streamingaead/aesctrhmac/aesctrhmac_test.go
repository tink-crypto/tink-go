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

package aesctrhmac_test

import (
	"reflect"
	"testing"

	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/streamingaead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func TestRegisterPrimitiveConstructor(t *testing.T) {
	aesCTRHMACParams, err := aesctrhmac.NewParameters(aesctrhmac.ParametersOpts{
		KeySizeInBytes:        32,
		HkdfHashType:          aesctrhmac.SHA256,
		DerivedKeySizeInBytes: 32,
		HmacHashType:          aesctrhmac.SHA256,
		HmacTagSizeInBytes:    16,
		SegmentSizeInBytes:    1024,
	})
	if err != nil {
		t.Fatalf("aesctrhmac.NewParameters() err = %v, want nil", err)
	}
	keyMaterialCTRHMAC := secretdata.NewBytesFromData([]byte("12345678901234567890123456789012"), insecuresecretdataaccess.Token{})
	aesCTRHMACKey, err := aesctrhmac.NewKey(aesCTRHMACParams, keyMaterialCTRHMAC)
	if err != nil {
		t.Fatalf("aesctrhmac.NewKey() err = %v, want nil", err)
	}

	b := config.NewBuilder()
	configWithoutAESCTRHMAC := b.Build()

	// Should fail because aesctrhmac.RegisterPrimitiveConstructor() was not called.
	if _, err := configWithoutAESCTRHMAC.PrimitiveFromKey(aesCTRHMACKey, reflect.TypeFor[tink.StreamingAEAD](), internalapi.Token{}); err == nil {
		t.Fatalf("configWithoutAESCTRHMAC.PrimitiveFromKey() err = nil, want error")
	}

	// Register aesctrhmac.RegisterPrimitiveConstructor() and check that it now works.
	if err := aesctrhmac.RegisterPrimitiveConstructor(b, internalapi.Token{}); err != nil {
		t.Fatalf("aesctrhmac.RegisterPrimitiveConstructor() err = %v, want nil", err)
	}
	configWithAESCTRHMAC := b.Build()
	p, err := configWithAESCTRHMAC.PrimitiveFromKey(aesCTRHMACKey, reflect.TypeFor[tink.StreamingAEAD](), internalapi.Token{})
	if err != nil {
		t.Fatalf("configWithAESCTRHMAC.PrimitiveFromKey() err = %v, want nil", err)
	}

	if _, ok := p.(tink.StreamingAEAD); !ok {
		t.Fatalf("p was of type %v, want tink.StreamingAEAD", reflect.TypeOf(p))
	}
}

func TestRegisterKeyCreator(t *testing.T) {
	params, err := aesctrhmac.NewParameters(aesctrhmac.ParametersOpts{
		KeySizeInBytes:        32,
		HkdfHashType:          aesctrhmac.SHA256,
		DerivedKeySizeInBytes: 32,
		HmacHashType:          aesctrhmac.SHA256,
		HmacTagSizeInBytes:    16,
		SegmentSizeInBytes:    1024,
	})
	if err != nil {
		t.Fatalf("aesctrhmac.NewParameters() err = %v, want nil", err)
	}

	b := config.NewBuilder()
	emptyCfg := b.Build()
	if _, err := emptyCfg.KeyFromParameters(params, 0, internalapi.Token{}); err == nil {
		t.Fatalf("emptyCfg.KeyFromParameters(%v, 0, internalapi.Token{}) err = nil, want error", params)
	}

	if err := aesctrhmac.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("aesctrhmac.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()
	got, err := cfg.KeyFromParameters(params, 0, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.KeyFromParameters(%v, 0, internalapi.Token{}) err = %v, want nil", params, err)
	}
	gotKey, ok := got.(*aesctrhmac.Key)
	if !ok {
		t.Fatalf("cfg.KeyFromParameters(%v, 0, internalapi.Token{}) returned %T, want *aesctrhmac.Key", params, got)
	}
	if !gotKey.Parameters().Equal(params) {
		t.Errorf("gotKey.Parameters() = %v, want %v", gotKey.Parameters(), params)
	}
	if gotLen := gotKey.KeyBytes().Len(); gotLen != params.KeySizeInBytes() {
		t.Errorf("gotKey.KeyBytes().Len() = %d, want %d", gotLen, params.KeySizeInBytes())
	}
	gotID, gotRequired := gotKey.IDRequirement()
	if gotID != 0 || gotRequired {
		t.Errorf("gotKey.IDRequirement() = (%d, %v), want (0, false)", gotID, gotRequired)
	}
}

func TestRegisterProtoSerialization(t *testing.T) {
	params, err := aesctrhmac.NewParameters(aesctrhmac.ParametersOpts{
		KeySizeInBytes:        32,
		HkdfHashType:          aesctrhmac.SHA256,
		DerivedKeySizeInBytes: 32,
		HmacHashType:          aesctrhmac.SHA256,
		HmacTagSizeInBytes:    16,
		SegmentSizeInBytes:    1024,
	})
	if err != nil {
		t.Fatalf("aesctrhmac.NewParameters() err = %v, want nil", err)
	}
	keyMaterial := secretdata.NewBytesFromData([]byte("12345678901234567890123456789012"), insecuresecretdataaccess.Token{})
	k, err := aesctrhmac.NewKey(params, keyMaterial)
	if err != nil {
		t.Fatalf("aesctrhmac.NewKey() err = %v, want nil", err)
	}

	b := config.NewBuilder()
	emptyCfg := b.Build()
	if err := aesctrhmac.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("aesctrhmac.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	if _, err := emptyCfg.SerializeKey(k, internalapi.Token{}); err == nil {
		t.Errorf("emptyCfg.SerializeKey(k, internalapi.Token{}) err = nil, want error")
	}
	keySer, err := cfg.SerializeKey(k, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.SerializeKey(k, internalapi.Token{}) err = %v, want nil", err)
	}
	if _, err := emptyCfg.ParseKey(keySer, internalapi.Token{}); err == nil {
		t.Errorf("emptyCfg.ParseKey(keySer, internalapi.Token{}) err = nil, want error")
	}
	gotKey, err := cfg.ParseKey(keySer, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.ParseKey(keySer, internalapi.Token{}) err = %v, want nil", err)
	}
	if !gotKey.Equal(k) {
		t.Errorf("cfg.ParseKey(keySer, internalapi.Token{}) = %v, want %v", gotKey, k)
	}

	if _, err := emptyCfg.SerializeParameters(params, internalapi.Token{}); err == nil {
		t.Errorf("emptyCfg.SerializeParameters(params, internalapi.Token{}) err = nil, want error")
	}
	paramsSer, err := cfg.SerializeParameters(params, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.SerializeParameters(params, internalapi.Token{}) err = %v, want nil", err)
	}
	if _, err := emptyCfg.ParseParameters(paramsSer, internalapi.Token{}); err == nil {
		t.Errorf("emptyCfg.ParseParameters(paramsSer, internalapi.Token{}) err = nil, want error")
	}
	gotParams, err := cfg.ParseParameters(paramsSer, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.ParseParameters(paramsSer, internalapi.Token{}) err = %v, want nil", err)
	}
	if !gotParams.Equal(params) {
		t.Errorf("cfg.ParseParameters(paramsSer, internalapi.Token{}) = %v, want %v", gotParams, params)
	}
}

func TestRegister_FailsWithNilBuilder(t *testing.T) {
	for _, tc := range []struct {
		name     string
		register func(*config.Builder, internalapi.Token) error
	}{
		{name: "RegisterKeyCreator", register: aesctrhmac.RegisterKeyCreator},
		{name: "RegisterProtoSerialization", register: aesctrhmac.RegisterProtoSerialization},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.register(nil, internalapi.Token{}); err == nil {
				t.Errorf("%s(nil, internalapi.Token{}) err = nil, want error", tc.name)
			}
		})
	}
}

func TestRegister_FailsIfCalledTwice(t *testing.T) {
	for _, tc := range []struct {
		name     string
		register func(*config.Builder, internalapi.Token) error
	}{
		{name: "RegisterKeyCreator", register: aesctrhmac.RegisterKeyCreator},
		{name: "RegisterProtoSerialization", register: aesctrhmac.RegisterProtoSerialization},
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
