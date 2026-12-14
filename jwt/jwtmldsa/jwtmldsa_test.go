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

package jwtmldsa_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtmldsa"
	"github.com/tink-crypto/tink-go/v2/key"
)

func TestRegisterKeyCreator(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtmldsa.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtmldsa.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	for _, tc := range []struct {
		name          string
		kidStrategy   jwtmldsa.KIDStrategy
		algorithm     jwtmldsa.Algorithm
		idRequirement uint32
	}{
		{
			name:          "MLDSA44_TINK",
			kidStrategy:   jwtmldsa.Base64EncodedKeyIDAsKID,
			algorithm:     jwtmldsa.MLDSA44,
			idRequirement: 0x01020304,
		},
		{
			name:          "MLDSA65_RAW",
			kidStrategy:   jwtmldsa.IgnoredKID,
			algorithm:     jwtmldsa.MLDSA65,
			idRequirement: 0,
		},
		{
			name:          "MLDSA87_TINK",
			kidStrategy:   jwtmldsa.Base64EncodedKeyIDAsKID,
			algorithm:     jwtmldsa.MLDSA87,
			idRequirement: 0x01020304,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := mustCreateParameters(t, tc.kidStrategy, tc.algorithm)
			k, err := cfg.KeyFromParameters(params, tc.idRequirement, internalapi.Token{})
			if err != nil {
				t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) err = %v, want nil", params, tc.idRequirement, err)
			}
			got, ok := k.(*jwtmldsa.PrivateKey)
			if !ok {
				t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) returned key of type %T, want %T", params, tc.idRequirement, k, (*jwtmldsa.PrivateKey)(nil))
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
	if err := jwtmldsa.RegisterKeyCreator(nil, internalapi.Token{}); err == nil {
		t.Errorf("jwtmldsa.RegisterKeyCreator(nil, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterKeyCreator_FailsIfCalledTwice(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtmldsa.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("first jwtmldsa.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := jwtmldsa.RegisterKeyCreator(b, internalapi.Token{}); err == nil {
		t.Errorf("second jwtmldsa.RegisterKeyCreator(b, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization_ParametersRoundTrip(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtmldsa.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtmldsa.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	for _, tc := range []struct {
		name   string
		params *jwtmldsa.Parameters
	}{
		{
			name:   "MLDSA44_TINK",
			params: mustCreateParameters(t, jwtmldsa.Base64EncodedKeyIDAsKID, jwtmldsa.MLDSA44),
		},
		{
			name:   "MLDSA65_RAW",
			params: mustCreateParameters(t, jwtmldsa.IgnoredKID, jwtmldsa.MLDSA65),
		},
		{
			name:   "MLDSA87_TINK",
			params: mustCreateParameters(t, jwtmldsa.Base64EncodedKeyIDAsKID, jwtmldsa.MLDSA87),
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
	if err := jwtmldsa.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtmldsa.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	type roundTripCase struct {
		name string
		key  key.Key
	}
	var testCases []roundTripCase
	for _, priv := range []struct {
		name string
		key  *jwtmldsa.PrivateKey
	}{
		{
			name: "MLDSA44_TINK",
			key: mustCreatePrivateKey(t, mldsa44SeedHex, mldsa44PublicKeyHex, jwtmldsa.PublicKeyOpts{
				IDRequirement: 0x01020304,
				Parameters:    mustCreateParameters(t, jwtmldsa.Base64EncodedKeyIDAsKID, jwtmldsa.MLDSA44),
			}),
		},
		{
			name: "MLDSA65_RAW",
			key: mustCreatePrivateKey(t, mldsa65SeedHex, mldsa65PublicKeyHex, jwtmldsa.PublicKeyOpts{
				Parameters: mustCreateParameters(t, jwtmldsa.IgnoredKID, jwtmldsa.MLDSA65),
			}),
		},
		{
			name: "MLDSA87_CustomKID",
			key: mustCreatePrivateKey(t, mldsa87SeedHex, mldsa87PublicKeyHex, jwtmldsa.PublicKeyOpts{
				CustomKID:    "custom_kid",
				HasCustomKID: true,
				Parameters:   mustCreateParameters(t, jwtmldsa.CustomKID, jwtmldsa.MLDSA87),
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
	if err := jwtmldsa.RegisterProtoSerialization(nil, internalapi.Token{}); err == nil {
		t.Errorf("jwtmldsa.RegisterProtoSerialization(nil, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization_FailsIfCalledTwice(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtmldsa.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("first jwtmldsa.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := jwtmldsa.RegisterProtoSerialization(b, internalapi.Token{}); err == nil {
		t.Errorf("second jwtmldsa.RegisterProtoSerialization(b, internalapi.Token{}) err = nil, want error")
	}
}
