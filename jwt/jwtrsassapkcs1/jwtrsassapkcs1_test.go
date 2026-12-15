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

package jwtrsassapkcs1_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/secretdata"
)

func TestRegisterKeyCreator(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtrsassapkcs1.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtrsassapkcs1.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	for _, tc := range []struct {
		name          string
		kidStrategy   jwtrsassapkcs1.KIDStrategy
		algorithm     jwtrsassapkcs1.Algorithm
		idRequirement uint32
	}{
		{
			name:          "RS256_2048_TINK",
			kidStrategy:   jwtrsassapkcs1.Base64EncodedKeyIDAsKID,
			algorithm:     jwtrsassapkcs1.RS256,
			idRequirement: 0x01020304,
		},
		{
			name:          "RS256_2048_RAW",
			kidStrategy:   jwtrsassapkcs1.IgnoredKID,
			algorithm:     jwtrsassapkcs1.RS256,
			idRequirement: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := mustCreateParameters(t, tc.kidStrategy, tc.algorithm, 2048)
			k, err := cfg.KeyFromParameters(params, tc.idRequirement, internalapi.Token{})
			if err != nil {
				t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) err = %v, want nil", params, tc.idRequirement, err)
			}
			got, ok := k.(*jwtrsassapkcs1.PrivateKey)
			if !ok {
				t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) returned key of type %T, want %T", params, tc.idRequirement, k, (*jwtrsassapkcs1.PrivateKey)(nil))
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
	if err := jwtrsassapkcs1.RegisterKeyCreator(nil, internalapi.Token{}); err == nil {
		t.Errorf("jwtrsassapkcs1.RegisterKeyCreator(nil, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterKeyCreator_FailsIfCalledTwice(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtrsassapkcs1.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("first jwtrsassapkcs1.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := jwtrsassapkcs1.RegisterKeyCreator(b, internalapi.Token{}); err == nil {
		t.Errorf("second jwtrsassapkcs1.RegisterKeyCreator(b, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization_ParametersRoundTrip(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtrsassapkcs1.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtrsassapkcs1.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	for _, tc := range []struct {
		name   string
		params *jwtrsassapkcs1.Parameters
	}{
		{
			name:   "RS256_2048_TINK",
			params: mustCreateParameters(t, jwtrsassapkcs1.Base64EncodedKeyIDAsKID, jwtrsassapkcs1.RS256, 2048),
		},
		{
			name:   "RS384_2048_RAW",
			params: mustCreateParameters(t, jwtrsassapkcs1.IgnoredKID, jwtrsassapkcs1.RS384, 2048),
		},
		{
			name:   "RS512_2048_TINK",
			params: mustCreateParameters(t, jwtrsassapkcs1.Base64EncodedKeyIDAsKID, jwtrsassapkcs1.RS512, 2048),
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
	if err := jwtrsassapkcs1.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtrsassapkcs1.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	modulus := mustBase64Decode(t, n2048Base64)
	d := secretdata.NewBytesFromData(mustBase64Decode(t, d2048Base64), insecuresecretdataaccess.Token{})
	p := secretdata.NewBytesFromData(mustBase64Decode(t, p2048Base64), insecuresecretdataaccess.Token{})
	q := secretdata.NewBytesFromData(mustBase64Decode(t, q2048Base64), insecuresecretdataaccess.Token{})

	type roundTripCase struct {
		name string
		key  key.Key
	}
	var testCases []roundTripCase
	for _, priv := range []struct {
		name string
		key  *jwtrsassapkcs1.PrivateKey
	}{
		{
			name: "RS256_2048_TINK",
			key: mustCreatePrivateKey(t, jwtrsassapkcs1.PrivateKeyOpts{
				PublicKey: mustCreatePublicKey(t, jwtrsassapkcs1.PublicKeyOpts{
					Modulus:       modulus,
					IDRequirement: 0x01020304,
					Parameters:    mustCreateParameters(t, jwtrsassapkcs1.Base64EncodedKeyIDAsKID, jwtrsassapkcs1.RS256, 2048),
				}),
				D: d,
				P: p,
				Q: q,
			}),
		},
		{
			name: "RS384_2048_RAW",
			key: mustCreatePrivateKey(t, jwtrsassapkcs1.PrivateKeyOpts{
				PublicKey: mustCreatePublicKey(t, jwtrsassapkcs1.PublicKeyOpts{
					Modulus:    modulus,
					Parameters: mustCreateParameters(t, jwtrsassapkcs1.IgnoredKID, jwtrsassapkcs1.RS384, 2048),
				}),
				D: d,
				P: p,
				Q: q,
			}),
		},
		{
			name: "RS512_2048_CustomKID",
			key: mustCreatePrivateKey(t, jwtrsassapkcs1.PrivateKeyOpts{
				PublicKey: mustCreatePublicKey(t, jwtrsassapkcs1.PublicKeyOpts{
					Modulus:      modulus,
					CustomKID:    "custom_kid",
					HasCustomKID: true,
					Parameters:   mustCreateParameters(t, jwtrsassapkcs1.CustomKID, jwtrsassapkcs1.RS512, 2048),
				}),
				D: d,
				P: p,
				Q: q,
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
	if err := jwtrsassapkcs1.RegisterProtoSerialization(nil, internalapi.Token{}); err == nil {
		t.Errorf("jwtrsassapkcs1.RegisterProtoSerialization(nil, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization_FailsIfCalledTwice(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtrsassapkcs1.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("first jwtrsassapkcs1.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := jwtrsassapkcs1.RegisterProtoSerialization(b, internalapi.Token{}); err == nil {
		t.Errorf("second jwtrsassapkcs1.RegisterProtoSerialization(b, internalapi.Token{}) err = nil, want error")
	}
}
