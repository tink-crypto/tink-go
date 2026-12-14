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

package jwtecdsa_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtecdsa"
	"github.com/tink-crypto/tink-go/v2/key"
)

func TestRegisterKeyCreator(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtecdsa.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtecdsa.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	for _, tc := range []struct {
		name          string
		kidStrategy   jwtecdsa.KIDStrategy
		algorithm     jwtecdsa.Algorithm
		idRequirement uint32
	}{
		{
			name:          "ES256_TINK",
			kidStrategy:   jwtecdsa.Base64EncodedKeyIDAsKID,
			algorithm:     jwtecdsa.ES256,
			idRequirement: 0x01020304,
		},
		{
			name:          "ES384_RAW",
			kidStrategy:   jwtecdsa.IgnoredKID,
			algorithm:     jwtecdsa.ES384,
			idRequirement: 0,
		},
		{
			name:          "ES512_TINK",
			kidStrategy:   jwtecdsa.Base64EncodedKeyIDAsKID,
			algorithm:     jwtecdsa.ES512,
			idRequirement: 0x01020304,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := mustCreateParameters(t, tc.kidStrategy, tc.algorithm)
			k, err := cfg.KeyFromParameters(params, tc.idRequirement, internalapi.Token{})
			if err != nil {
				t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) err = %v, want nil", params, tc.idRequirement, err)
			}
			got, ok := k.(*jwtecdsa.PrivateKey)
			if !ok {
				t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) returned key of type %T, want %T", params, tc.idRequirement, k, (*jwtecdsa.PrivateKey)(nil))
			}
			if !got.Parameters().Equal(params) {
				t.Errorf("got.Parameters() = %v, want %v", got.Parameters(), params)
			}
			gotID, hasID := got.IDRequirement()
			if gotID != tc.idRequirement || hasID != params.HasIDRequirement() {
				t.Errorf("got.IDRequirement() = (%v, %v), want (%v, %v)", gotID, hasID, tc.idRequirement, params.HasIDRequirement())
			}
		})
	}
}

func TestRegisterKeyCreator_FailsWithNilBuilder(t *testing.T) {
	if err := jwtecdsa.RegisterKeyCreator(nil, internalapi.Token{}); err == nil {
		t.Errorf("jwtecdsa.RegisterKeyCreator(nil, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterKeyCreator_FailsIfCalledTwice(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtecdsa.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("first jwtecdsa.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := jwtecdsa.RegisterKeyCreator(b, internalapi.Token{}); err == nil {
		t.Errorf("second jwtecdsa.RegisterKeyCreator(b, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization_ParametersRoundTrip(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtecdsa.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtecdsa.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	for _, tc := range []struct {
		name   string
		params *jwtecdsa.Parameters
	}{
		{
			name:   "ES256_TINK",
			params: mustCreateParameters(t, jwtecdsa.Base64EncodedKeyIDAsKID, jwtecdsa.ES256),
		},
		{
			name:   "ES384_RAW",
			params: mustCreateParameters(t, jwtecdsa.IgnoredKID, jwtecdsa.ES384),
		},
		{
			name:   "ES512_TINK",
			params: mustCreateParameters(t, jwtecdsa.Base64EncodedKeyIDAsKID, jwtecdsa.ES512),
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
	if err := jwtecdsa.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtecdsa.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	type roundTripCase struct {
		name string
		key  key.Key
	}
	var testCases []roundTripCase
	for _, priv := range []struct {
		name string
		key  *jwtecdsa.PrivateKey
	}{
		{
			name: "ES256_TINK",
			key: mustCreatePrivateKey(t, mustHexDecode(t, p256PrivateKeyHex), jwtecdsa.PublicKeyOpts{
				PublicPoint:   mustHexDecode(t, p256PublicKeyPointHex),
				IDRequirement: 0x01020304,
				Parameters:    mustCreateParameters(t, jwtecdsa.Base64EncodedKeyIDAsKID, jwtecdsa.ES256),
			}),
		},
		{
			name: "ES384_RAW",
			key: mustCreatePrivateKey(t, mustHexDecode(t, p384PrivateKeyHex), jwtecdsa.PublicKeyOpts{
				PublicPoint: mustHexDecode(t, p384PublicKeyPointHex),
				Parameters:  mustCreateParameters(t, jwtecdsa.IgnoredKID, jwtecdsa.ES384),
			}),
		},
		{
			name: "ES512_CustomKID",
			key: mustCreatePrivateKey(t, mustHexDecode(t, p521PrivateKeyHex), jwtecdsa.PublicKeyOpts{
				PublicPoint:  mustHexDecode(t, p521PublicKeyPointHex),
				CustomKID:    "custom_kid",
				HasCustomKID: true,
				Parameters:   mustCreateParameters(t, jwtecdsa.CustomKID, jwtecdsa.ES512),
			}),
		},
	} {
		pub, err := priv.key.PublicKey()
		if err != nil {
			t.Fatalf("(%v).PublicKey() err = %v, want nil", priv.key, err)
		}
		testCases = append(testCases,
			roundTripCase{name: "private_" + priv.name, key: priv.key},
			roundTripCase{name: "public_" + priv.name, key: pub},
		)
	}

	for _, tc := range testCases {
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
	if err := jwtecdsa.RegisterProtoSerialization(nil, internalapi.Token{}); err == nil {
		t.Errorf("jwtecdsa.RegisterProtoSerialization(nil, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization_FailsIfCalledTwice(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtecdsa.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("first jwtecdsa.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := jwtecdsa.RegisterProtoSerialization(b, internalapi.Token{}); err == nil {
		t.Errorf("second jwtecdsa.RegisterProtoSerialization(b, internalapi.Token{}) err = nil, want error")
	}
}
