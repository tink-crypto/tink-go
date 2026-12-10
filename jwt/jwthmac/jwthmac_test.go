// Copyright 2026 Google LLC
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

package jwthmac_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/jwt/jwthmac"
	"github.com/tink-crypto/tink-go/v2/secretdata"
)

func TestRegisterKeyCreator(t *testing.T) {
	b := config.NewBuilder()
	if err := jwthmac.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwthmac.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	for _, tc := range []struct {
		name          string
		keySize       int
		kidStrategy   jwthmac.KIDStrategy
		algorithm     jwthmac.Algorithm
		idRequirement uint32
	}{
		{
			name:          "HS256_TINK",
			keySize:       32,
			kidStrategy:   jwthmac.Base64EncodedKeyIDAsKID,
			algorithm:     jwthmac.HS256,
			idRequirement: 0x01020304,
		},
		{
			name:          "HS384_RAW",
			keySize:       48,
			kidStrategy:   jwthmac.IgnoredKID,
			algorithm:     jwthmac.HS384,
			idRequirement: 0,
		},
		{
			name:          "HS512_TINK",
			keySize:       64,
			kidStrategy:   jwthmac.Base64EncodedKeyIDAsKID,
			algorithm:     jwthmac.HS512,
			idRequirement: 0x01020304,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := mustCreateParameters(t, tc.keySize, tc.kidStrategy, tc.algorithm)
			k, err := cfg.KeyFromParameters(params, tc.idRequirement, internalapi.Token{})
			if err != nil {
				t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) err = %v, want nil", params, tc.idRequirement, err)
			}
			got, ok := k.(*jwthmac.Key)
			if !ok {
				t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) returned key of type %T, want %T", params, tc.idRequirement, k, (*jwthmac.Key)(nil))
			}
			if !got.Parameters().Equal(params) {
				t.Errorf("got.Parameters() = %v, want %v", got.Parameters(), params)
			}
			gotID, hasID := got.IDRequirement()
			if gotID != tc.idRequirement || hasID != params.HasIDRequirement() {
				t.Errorf("got.IDRequirement() = (%v, %v), want (%v, %v)", gotID, hasID, tc.idRequirement, params.HasIDRequirement())
			}
			if got.KeyBytes().Len() != tc.keySize {
				t.Errorf("got.KeyBytes().Len() = %d, want %d", got.KeyBytes().Len(), tc.keySize)
			}
		})
	}
}

func TestRegisterKeyCreator_FailsWithNilBuilder(t *testing.T) {
	if err := jwthmac.RegisterKeyCreator(nil, internalapi.Token{}); err == nil {
		t.Errorf("jwthmac.RegisterKeyCreator(nil, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterKeyCreator_FailsIfCalledTwice(t *testing.T) {
	b := config.NewBuilder()
	if err := jwthmac.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("first jwthmac.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := jwthmac.RegisterKeyCreator(b, internalapi.Token{}); err == nil {
		t.Errorf("second jwthmac.RegisterKeyCreator(b, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization_ParametersRoundTrip(t *testing.T) {
	b := config.NewBuilder()
	if err := jwthmac.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwthmac.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	for _, tc := range []struct {
		name   string
		params *jwthmac.Parameters
	}{
		{
			name:   "HS256_TINK",
			params: mustCreateParameters(t, 32, jwthmac.Base64EncodedKeyIDAsKID, jwthmac.HS256),
		},
		{
			name:   "HS384_RAW",
			params: mustCreateParameters(t, 48, jwthmac.IgnoredKID, jwthmac.HS384),
		},
		{
			name:   "HS512_TINK",
			params: mustCreateParameters(t, 64, jwthmac.Base64EncodedKeyIDAsKID, jwthmac.HS512),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps, err := cfg.SerializeParameters(tc.params, internalapi.Token{})
			if err != nil {
				t.Fatalf("cfg.SerializeParameters(%v, internalapi.Token{}) err = %v, want nil", tc.params, err)
			}
			got, err := cfg.ParseParameters(ps, internalapi.Token{})
			if err != nil {
				t.Fatalf("cfg.ParseParameters(%v, internalapi.Token{}) err = %v, want nil", ps, err)
			}
			if !got.Equal(tc.params) {
				t.Errorf("cfg.ParseParameters(%v, internalapi.Token{}) = %v, want %v", ps, got, tc.params)
			}
		})
	}
}

func TestRegisterProtoSerialization_KeyRoundTrip(t *testing.T) {
	b := config.NewBuilder()
	if err := jwthmac.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwthmac.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	keyBytes32 := secretdata.NewBytesFromData([]byte("01234567890123456789012345678901"), insecuresecretdataaccess.Token{})
	keyBytes48 := secretdata.NewBytesFromData([]byte("012345678901234567890123456789012345678901234567"), insecuresecretdataaccess.Token{})
	keyBytes64 := secretdata.NewBytesFromData([]byte("0123456789012345678901234567890123456789012345678901234567890123"), insecuresecretdataaccess.Token{})

	for _, tc := range []struct {
		name string
		key  *jwthmac.Key
	}{
		{
			name: "HS256_TINK",
			key: mustCreateKey(t, jwthmac.KeyOpts{
				Parameters:    mustCreateParameters(t, 32, jwthmac.Base64EncodedKeyIDAsKID, jwthmac.HS256),
				KeyBytes:      keyBytes32,
				IDRequirement: 0x01020304,
			}),
		},
		{
			name: "HS384_RAW",
			key: mustCreateKey(t, jwthmac.KeyOpts{
				Parameters: mustCreateParameters(t, 48, jwthmac.IgnoredKID, jwthmac.HS384),
				KeyBytes:   keyBytes48,
			}),
		},
		{
			name: "HS512_CustomKID",
			key: mustCreateKey(t, jwthmac.KeyOpts{
				Parameters:   mustCreateParameters(t, 64, jwthmac.CustomKID, jwthmac.HS512),
				KeyBytes:     keyBytes64,
				CustomKID:    "custom_kid",
				HasCustomKID: true,
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ks, err := cfg.SerializeKey(tc.key, internalapi.Token{})
			if err != nil {
				t.Fatalf("cfg.SerializeKey(%v, internalapi.Token{}) err = %v, want nil", tc.key, err)
			}
			got, err := cfg.ParseKey(ks, internalapi.Token{})
			if err != nil {
				t.Fatalf("cfg.ParseKey(%v, internalapi.Token{}) err = %v, want nil", ks, err)
			}
			if !got.Equal(tc.key) {
				t.Errorf("cfg.ParseKey(%v, internalapi.Token{}) = %v, want %v", ks, got, tc.key)
			}
		})
	}
}

func TestRegisterProtoSerialization_FailsWithNilBuilder(t *testing.T) {
	if err := jwthmac.RegisterProtoSerialization(nil, internalapi.Token{}); err == nil {
		t.Errorf("jwthmac.RegisterProtoSerialization(nil, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization_FailsIfCalledTwice(t *testing.T) {
	b := config.NewBuilder()
	if err := jwthmac.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("first jwthmac.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := jwthmac.RegisterProtoSerialization(b, internalapi.Token{}); err == nil {
		t.Errorf("second jwthmac.RegisterProtoSerialization(b, internalapi.Token{}) err = nil, want error")
	}
}
