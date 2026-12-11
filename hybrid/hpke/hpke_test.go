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

package hpke_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/tink-crypto/tink-go/v2/hybrid/hpke"
	"github.com/tink-crypto/tink-go/v2/hybrid"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/secretdata"
)

func TestEncryptDecryptFromWithKeysetFromParameters(t *testing.T) {
	params, err := hpke.NewParameters(hpke.ParametersOpts{
		KEMID:   hpke.DHKEM_P256_HKDF_SHA256,
		KDFID:   hpke.HKDFSHA256,
		AEADID:  hpke.AES256GCM,
		Variant: hpke.VariantTink,
	})
	if err != nil {
		t.Fatalf("hpke.NewParameters() err = %v, want nil", err)
	}

	km := keyset.NewManager()
	keyID, err := km.AddNewKeyFromParameters(params)
	if err != nil {
		t.Fatalf("km.AddNewKeyFromParameters() err = %v, want nil", err)
	}
	if err := km.SetPrimary(keyID); err != nil {
		t.Fatalf("km.SetPrimary() err = %v, want nil", err)
	}
	privateKeyHandle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}

	publicKeyHandle, err := privateKeyHandle.Public()
	if err != nil {
		t.Fatalf("privateKeyHandle.Public() err = %v, want nil", err)
	}

	encrypter, err := hybrid.NewHybridEncrypt(publicKeyHandle)
	if err != nil {
		t.Fatalf("hybrid.NewHybridEncrypt() err = %v, want nil", err)
	}
	decrypter, err := hybrid.NewHybridDecrypt(privateKeyHandle)
	if err != nil {
		t.Fatalf("hybrid.NewHybridDecrypt() err = %v, want nil", err)
	}

	plaintext := []byte("plaintext")
	contextInfo := []byte("contextInfo")

	ciphertext, err := encrypter.Encrypt(plaintext, contextInfo)
	if err != nil {
		t.Fatalf("encrypter.Encrypt() err = %v, want nil", err)
	}
	gotDecrypted, err := decrypter.Decrypt(ciphertext, contextInfo)
	if err != nil {
		t.Fatalf("decrypter.Decrypt() err = %v, want nil", err)
	}
	if diff := cmp.Diff(gotDecrypted, plaintext); diff != "" {
		t.Errorf("decrypter.Decrypt() returned unexpected diff (-want +got):\n%s", diff)
	}
}

func TestRegisterKeyCreator(t *testing.T) {
	params, err := hpke.NewParameters(hpke.ParametersOpts{
		KEMID:   hpke.DHKEM_P256_HKDF_SHA256,
		KDFID:   hpke.HKDFSHA256,
		AEADID:  hpke.AES256GCM,
		Variant: hpke.VariantTink,
	})
	if err != nil {
		t.Fatalf("hpke.NewParameters() err = %v, want nil", err)
	}

	const idReq uint32 = 0x1234
	b := config.NewBuilder()
	emptyCfg := b.Build()
	if _, err := emptyCfg.KeyFromParameters(params, idReq, internalapi.Token{}); err == nil {
		t.Fatalf("emptyCfg.KeyFromParameters(%v, %d, internalapi.Token{}) err = nil, want error", params, idReq)
	}

	if err := hpke.RegisterKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("hpke.RegisterKeyCreator(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()
	got, err := cfg.KeyFromParameters(params, idReq, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) err = %v, want nil", params, idReq, err)
	}
	gotKey, ok := got.(*hpke.PrivateKey)
	if !ok {
		t.Fatalf("cfg.KeyFromParameters(%v, %d, internalapi.Token{}) returned %T, want *hpke.PrivateKey", params, idReq, got)
	}
	if !gotKey.Parameters().Equal(params) {
		t.Errorf("gotKey.Parameters() = %v, want %v", gotKey.Parameters(), params)
	}
	gotID, gotRequired := gotKey.IDRequirement()
	if gotID != idReq || !gotRequired {
		t.Errorf("gotKey.IDRequirement() = (%d, %v), want (%d, true)", gotID, gotRequired, idReq)
	}
}

func TestRegisterProtoSerialization(t *testing.T) {
	params, err := hpke.NewParameters(hpke.ParametersOpts{
		KEMID:   hpke.DHKEM_P256_HKDF_SHA256,
		KDFID:   hpke.HKDFSHA256,
		AEADID:  hpke.AES256GCM,
		Variant: hpke.VariantTink,
	})
	if err != nil {
		t.Fatalf("hpke.NewParameters() err = %v, want nil", err)
	}
	privKey, err := hpke.NewPrivateKey(
		secretdata.NewBytesFromData(mustHexDecode(t, p256SHA256PrivateKeyBytesHex), insecuresecretdataaccess.Token{}),
		0x1234,
		params,
	)
	if err != nil {
		t.Fatalf("hpke.NewPrivateKey() err = %v, want nil", err)
	}
	pubKey, err := privKey.PublicKey()
	if err != nil {
		t.Fatalf("privKey.PublicKey() err = %v, want nil", err)
	}

	b := config.NewBuilder()
	emptyCfg := b.Build()
	if err := hpke.RegisterProtoSerialization(b, internalapi.Token{}); err != nil {
		t.Fatalf("hpke.RegisterProtoSerialization(b, internalapi.Token{}) err = %v, want nil", err)
	}
	cfg := b.Build()

	if _, err := emptyCfg.SerializeKey(privKey, internalapi.Token{}); err == nil {
		t.Errorf("emptyCfg.SerializeKey(privKey, internalapi.Token{}) err = nil, want error")
	}
	privSer, err := cfg.SerializeKey(privKey, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.SerializeKey(privKey, internalapi.Token{}) err = %v, want nil", err)
	}
	if _, err := emptyCfg.ParseKey(privSer, internalapi.Token{}); err == nil {
		t.Errorf("emptyCfg.ParseKey(privSer, internalapi.Token{}) err = nil, want error")
	}
	gotPrivKey, err := cfg.ParseKey(privSer, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.ParseKey(privSer, internalapi.Token{}) err = %v, want nil", err)
	}
	if !gotPrivKey.Equal(privKey) {
		t.Errorf("cfg.ParseKey(privSer, internalapi.Token{}) = %v, want %v", gotPrivKey, privKey)
	}

	if _, err := emptyCfg.SerializeKey(pubKey, internalapi.Token{}); err == nil {
		t.Errorf("emptyCfg.SerializeKey(pubKey, internalapi.Token{}) err = nil, want error")
	}
	pubSer, err := cfg.SerializeKey(pubKey, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.SerializeKey(pubKey, internalapi.Token{}) err = %v, want nil", err)
	}
	if _, err := emptyCfg.ParseKey(pubSer, internalapi.Token{}); err == nil {
		t.Errorf("emptyCfg.ParseKey(pubSer, internalapi.Token{}) err = nil, want error")
	}
	gotPubKey, err := cfg.ParseKey(pubSer, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.ParseKey(pubSer, internalapi.Token{}) err = %v, want nil", err)
	}
	if !gotPubKey.Equal(pubKey) {
		t.Errorf("cfg.ParseKey(pubSer, internalapi.Token{}) = %v, want %v", gotPubKey, pubKey)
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
		{name: "RegisterKeyCreator", register: hpke.RegisterKeyCreator},
		{name: "RegisterProtoSerialization", register: hpke.RegisterProtoSerialization},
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
		{name: "RegisterKeyCreator", register: hpke.RegisterKeyCreator},
		{name: "RegisterProtoSerialization", register: hpke.RegisterProtoSerialization},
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
