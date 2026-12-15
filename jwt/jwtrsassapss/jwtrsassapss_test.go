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

package jwtrsassapss_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapss"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/secretdata"
)

func TestRegisterKeyCreator(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtrsassapss.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtrsassapss.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	for _, tc := range []struct {
		name          string
		kidStrategy   jwtrsassapss.KIDStrategy
		algorithm     jwtrsassapss.Algorithm
		idRequirement uint32
	}{
		{
			name:          "PS256_2048_TINK",
			kidStrategy:   jwtrsassapss.Base64EncodedKeyIDAsKID,
			algorithm:     jwtrsassapss.PS256,
			idRequirement: 0x01020304,
		},
		{
			name:          "PS256_2048_RAW",
			kidStrategy:   jwtrsassapss.IgnoredKID,
			algorithm:     jwtrsassapss.PS256,
			idRequirement: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := mustCreateParameters(t, tc.kidStrategy, tc.algorithm, 2048)
			k, err := cfg.KeyFromParameters(params, tc.idRequirement, internalapi.Token{})
			if err != nil {
				t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) err = %v, want nil", params, tc.idRequirement, err)
			}
			got, ok := k.(*jwtrsassapss.PrivateKey)
			if !ok {
				t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) returned key of type %T, want %T", params, tc.idRequirement, k, (*jwtrsassapss.PrivateKey)(nil))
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
	if err := jwtrsassapss.RegisterKeyCreator(nil, internalapi.Token{}); err == nil {
		t.Errorf("jwtrsassapss.RegisterKeyCreator(nil, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterKeyCreator_FailsIfCalledTwice(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtrsassapss.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("first jwtrsassapss.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := jwtrsassapss.RegisterKeyCreator(b, internalapi.Token{}); err == nil {
		t.Errorf("second jwtrsassapss.RegisterKeyCreator(b, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization_ParametersRoundTrip(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtrsassapss.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtrsassapss.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	for _, tc := range []struct {
		name   string
		params *jwtrsassapss.Parameters
	}{
		{
			name:   "PS256_2048_TINK",
			params: mustCreateParameters(t, jwtrsassapss.Base64EncodedKeyIDAsKID, jwtrsassapss.PS256, 2048),
		},
		{
			name:   "PS384_2048_RAW",
			params: mustCreateParameters(t, jwtrsassapss.IgnoredKID, jwtrsassapss.PS384, 2048),
		},
		{
			name:   "PS512_2048_TINK",
			params: mustCreateParameters(t, jwtrsassapss.Base64EncodedKeyIDAsKID, jwtrsassapss.PS512, 2048),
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
	if err := jwtrsassapss.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("jwtrsassapss.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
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
		key  *jwtrsassapss.PrivateKey
	}{
		{
			name: "PS256_2048_TINK",
			key: mustCreatePrivateKey(t, jwtrsassapss.PrivateKeyOpts{
				PublicKey: mustCreatePublicKey(t, jwtrsassapss.PublicKeyOpts{
					Modulus:       modulus,
					IDRequirement: 0x01020304,
					Parameters:    mustCreateParameters(t, jwtrsassapss.Base64EncodedKeyIDAsKID, jwtrsassapss.PS256, 2048),
				}),
				D: d,
				P: p,
				Q: q,
			}),
		},
		{
			name: "PS384_2048_RAW",
			key: mustCreatePrivateKey(t, jwtrsassapss.PrivateKeyOpts{
				PublicKey: mustCreatePublicKey(t, jwtrsassapss.PublicKeyOpts{
					Modulus:    modulus,
					Parameters: mustCreateParameters(t, jwtrsassapss.IgnoredKID, jwtrsassapss.PS384, 2048),
				}),
				D: d,
				P: p,
				Q: q,
			}),
		},
		{
			name: "PS512_2048_CustomKID",
			key: mustCreatePrivateKey(t, jwtrsassapss.PrivateKeyOpts{
				PublicKey: mustCreatePublicKey(t, jwtrsassapss.PublicKeyOpts{
					Modulus:      modulus,
					CustomKID:    "custom_kid",
					HasCustomKID: true,
					Parameters:   mustCreateParameters(t, jwtrsassapss.CustomKID, jwtrsassapss.PS512, 2048),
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
	if err := jwtrsassapss.RegisterProtoSerialization(nil, internalapi.Token{}); err == nil {
		t.Errorf("jwtrsassapss.RegisterProtoSerialization(nil, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization_FailsIfCalledTwice(t *testing.T) {
	b := config.NewBuilder()
	if err := jwtrsassapss.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("first jwtrsassapss.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := jwtrsassapss.RegisterProtoSerialization(b, internalapi.Token{}); err == nil {
		t.Errorf("second jwtrsassapss.RegisterProtoSerialization(b, internalapi.Token{}) err = nil, want error")
	}
}
