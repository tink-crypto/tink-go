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

package compositemldsa_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keygenregistry"
	"github.com/tink-crypto/tink-go/v2/internal/primitiveregistry"
	"github.com/tink-crypto/tink-go/v2/signature/compositemldsa"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func TestInitRegistersPrimitiveConstructors(t *testing.T) {
	params, err := compositemldsa.NewParameters(compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantNoPrefix)
	if err != nil {
		t.Fatalf("compositemldsa.NewParameters(%v, %v, %v) err = %v, want nil", compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantNoPrefix, err)
	}
	createdKey, err := keygenregistry.CreateKey(params, 0)
	if err != nil {
		t.Fatalf("keygenregistry.CreateKey(%v, 0) err = %v, want nil", params, err)
	}
	privateKey, ok := createdKey.(*compositemldsa.PrivateKey)
	if !ok {
		t.Fatalf("keygenregistry.CreateKey(%v, 0) = %T, want *compositemldsa.PrivateKey", params, createdKey)
	}
	publicKey, err := privateKey.PublicKey()
	if err != nil {
		t.Fatalf("privateKey.PublicKey() err = %v, want nil", err)
	}

	signerType := reflect.TypeFor[tink.Signer]()
	verifierType := reflect.TypeFor[tink.Verifier]()

	signerPrimitive, err := primitiveregistry.PrimitiveFromKey(privateKey, signerType)
	if err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%T, %v) err = %v, want nil", privateKey, signerType, err)
	}
	signer, ok := signerPrimitive.(tink.Signer)
	if !ok {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%T, %v) = %T, want tink.Signer", privateKey, signerType, signerPrimitive)
	}

	verifierPrimitive, err := primitiveregistry.PrimitiveFromKey(publicKey, verifierType)
	if err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%T, %v) err = %v, want nil", publicKey, verifierType, err)
	}
	verifier, ok := verifierPrimitive.(tink.Verifier)
	if !ok {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%T, %v) = %T, want tink.Verifier", publicKey, verifierType, verifierPrimitive)
	}

	data := []byte("data")
	sig, err := signer.Sign(data)
	if err != nil {
		t.Fatalf("signer.Sign(%q) err = %v, want nil", data, err)
	}
	if err := verifier.Verify(sig, data); err != nil {
		t.Errorf("verifier.Verify(%x, %q) err = %v, want nil", sig, data, err)
	}

	if _, err := primitiveregistry.PrimitiveFromKey(privateKey, verifierType); !errors.Is(err, primitiveregistry.ErrNoPrimitiveConstructor) {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%T, %v) err = %v, want %v", privateKey, verifierType, err, primitiveregistry.ErrNoPrimitiveConstructor)
	}
	if _, err := primitiveregistry.PrimitiveFromKey(publicKey, signerType); !errors.Is(err, primitiveregistry.ErrNoPrimitiveConstructor) {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%T, %v) err = %v, want %v", publicKey, signerType, err, primitiveregistry.ErrNoPrimitiveConstructor)
	}
}

func TestRegisterPrimitiveConstructor(t *testing.T) {
	token := internalapi.Token{}
	b := config.NewBuilder()
	if err := compositemldsa.RegisterPrimitiveConstructor(b, token); err != nil {
		t.Fatalf("compositemldsa.RegisterPrimitiveConstructor(b, token) err = %v, want nil", err)
	}
	cfg := b.Build()

	params, err := compositemldsa.NewParameters(compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantTink)
	if err != nil {
		t.Fatalf("compositemldsa.NewParameters(%v, %v, %v) err = %v, want nil", compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantTink, err)
	}
	const idReq = uint32(0x01020304)
	createdKey, err := keygenregistry.CreateKey(params, idReq)
	if err != nil {
		t.Fatalf("keygenregistry.CreateKey(%v, %#x) err = %v, want nil", params, idReq, err)
	}
	privKey, ok := createdKey.(*compositemldsa.PrivateKey)
	if !ok {
		t.Fatalf("keygenregistry.CreateKey(%v, %#x) = %T, want *compositemldsa.PrivateKey", params, idReq, createdKey)
	}
	pubKey, err := privKey.PublicKey()
	if err != nil {
		t.Fatalf("privKey.PublicKey() err = %v, want nil", err)
	}

	signerType := reflect.TypeFor[tink.Signer]()
	verifierType := reflect.TypeFor[tink.Verifier]()

	signerPrim, err := cfg.PrimitiveFromKey(privKey, signerType, token)
	if err != nil {
		t.Fatalf("cfg.PrimitiveFromKey(%T, %v) err = %v, want nil", privKey, signerType, err)
	}
	signer, ok := signerPrim.(tink.Signer)
	if !ok {
		t.Fatalf("cfg.PrimitiveFromKey(%T, %v) = %T, want tink.Signer", privKey, signerType, signerPrim)
	}
	verifierPrim, err := cfg.PrimitiveFromKey(pubKey, verifierType, token)
	if err != nil {
		t.Fatalf("cfg.PrimitiveFromKey(%T, %v) err = %v, want nil", pubKey, verifierType, err)
	}
	verifier, ok := verifierPrim.(tink.Verifier)
	if !ok {
		t.Fatalf("cfg.PrimitiveFromKey(%T, %v) = %T, want tink.Verifier", pubKey, verifierType, verifierPrim)
	}

	data := []byte("data")
	sig, err := signer.Sign(data)
	if err != nil {
		t.Fatalf("signer.Sign(%q) err = %v, want nil", data, err)
	}
	if err := verifier.Verify(sig, data); err != nil {
		t.Errorf("verifier.Verify(%x, %q) err = %v, want nil", sig, data, err)
	}
	if _, err := cfg.PrimitiveFromKey(privKey, verifierType, token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%T, %v) err = nil, want error", privKey, verifierType)
	}
	if _, err := cfg.PrimitiveFromKey(pubKey, signerType, token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%T, %v) err = nil, want error", pubKey, signerType)
	}
}

func TestRegisterPrimitiveConstructorFails(t *testing.T) {
	token := internalapi.Token{}
	if err := compositemldsa.RegisterPrimitiveConstructor(nil, token); err == nil {
		t.Errorf("compositemldsa.RegisterPrimitiveConstructor(nil, token) err = nil, want error")
	}
	b := config.NewBuilder()
	if err := compositemldsa.RegisterPrimitiveConstructor(b, token); err != nil {
		t.Fatalf("first compositemldsa.RegisterPrimitiveConstructor(b, token) err = %v, want nil", err)
	}
	if err := compositemldsa.RegisterPrimitiveConstructor(b, token); err == nil {
		t.Errorf("second compositemldsa.RegisterPrimitiveConstructor(b, token) err = nil, want error")
	}
}

func TestRegisterKeyCreator(t *testing.T) {
	token := internalapi.Token{}
	b := config.NewBuilder()
	if err := compositemldsa.RegisterKeyCreator(b, token); err != nil {
		t.Fatalf("compositemldsa.RegisterKeyCreator(b, token) err = %v, want nil", err)
	}
	cfg := b.Build()

	params, err := compositemldsa.NewParameters(compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantTink)
	if err != nil {
		t.Fatalf("compositemldsa.NewParameters(%v, %v, %v) err = %v, want nil", compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantTink, err)
	}
	const idReq = uint32(0x01020304)
	k, err := cfg.KeyFromParameters(params, idReq, token)
	if err != nil {
		t.Fatalf("cfg.KeyFromParameters(%v, %#x) err = %v, want nil", params, idReq, err)
	}
	privKey, ok := k.(*compositemldsa.PrivateKey)
	if !ok {
		t.Fatalf("cfg.KeyFromParameters(%v, %#x) = %T, want *compositemldsa.PrivateKey", params, idReq, k)
	}
	if !privKey.Parameters().Equal(params) {
		t.Errorf("privKey.Parameters() = %v, want %v", privKey.Parameters(), params)
	}
	if gotID, gotRequired := privKey.IDRequirement(); gotID != idReq || !gotRequired {
		t.Errorf("privKey.IDRequirement() = (%#x, %v), want (%#x, true)", gotID, gotRequired, idReq)
	}
}

func TestRegisterKeyCreatorFails(t *testing.T) {
	token := internalapi.Token{}
	if err := compositemldsa.RegisterKeyCreator(nil, token); err == nil {
		t.Errorf("compositemldsa.RegisterKeyCreator(nil, token) err = nil, want error")
	}
	b := config.NewBuilder()
	if err := compositemldsa.RegisterKeyCreator(b, token); err != nil {
		t.Fatalf("first compositemldsa.RegisterKeyCreator(b, token) err = %v, want nil", err)
	}
	if err := compositemldsa.RegisterKeyCreator(b, token); err == nil {
		t.Errorf("second compositemldsa.RegisterKeyCreator(b, token) err = nil, want error")
	}
}

func TestRegisterProtoSerialization(t *testing.T) {
	token := internalapi.Token{}
	b := config.NewBuilder()
	if err := compositemldsa.RegisterProtoSerialization(b, token); err != nil {
		t.Fatalf("compositemldsa.RegisterProtoSerialization(b, token) err = %v, want nil", err)
	}
	cfg := b.Build()

	params, err := compositemldsa.NewParameters(compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantTink)
	if err != nil {
		t.Fatalf("compositemldsa.NewParameters(%v, %v, %v) err = %v, want nil", compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantTink, err)
	}
	const idReq = uint32(0x01020304)
	createdKey, err := keygenregistry.CreateKey(params, idReq)
	if err != nil {
		t.Fatalf("keygenregistry.CreateKey(%v, %#x) err = %v, want nil", params, idReq, err)
	}
	privKey, ok := createdKey.(*compositemldsa.PrivateKey)
	if !ok {
		t.Fatalf("keygenregistry.CreateKey(%v, %#x) = %T, want *compositemldsa.PrivateKey", params, idReq, createdKey)
	}
	pubKey, err := privKey.PublicKey()
	if err != nil {
		t.Fatalf("privKey.PublicKey() err = %v, want nil", err)
	}

	privSer, err := cfg.SerializeKey(privKey, token)
	if err != nil {
		t.Fatalf("cfg.SerializeKey(privKey) err = %v, want nil", err)
	}
	gotPrivKey, err := cfg.ParseKey(privSer, token)
	if err != nil {
		t.Fatalf("cfg.ParseKey(privSer) err = %v, want nil", err)
	}
	if !gotPrivKey.Equal(privKey) {
		t.Errorf("cfg.ParseKey(privSer) = %v, want %v", gotPrivKey, privKey)
	}

	pubSer, err := cfg.SerializeKey(pubKey, token)
	if err != nil {
		t.Fatalf("cfg.SerializeKey(pubKey) err = %v, want nil", err)
	}
	gotPubKey, err := cfg.ParseKey(pubSer, token)
	if err != nil {
		t.Fatalf("cfg.ParseKey(pubSer) err = %v, want nil", err)
	}
	if !gotPubKey.Equal(pubKey) {
		t.Errorf("cfg.ParseKey(pubSer) = %v, want %v", gotPubKey, pubKey)
	}

	paramsSer, err := cfg.SerializeParameters(params, token)
	if err != nil {
		t.Fatalf("cfg.SerializeParameters(%v) err = %v, want nil", params, err)
	}
	gotParams, err := cfg.ParseParameters(paramsSer, token)
	if err != nil {
		t.Fatalf("cfg.ParseParameters(paramsSer) err = %v, want nil", err)
	}
	if !gotParams.Equal(params) {
		t.Errorf("cfg.ParseParameters(paramsSer) = %v, want %v", gotParams, params)
	}
}

func TestRegisterProtoSerializationFails(t *testing.T) {
	token := internalapi.Token{}
	if err := compositemldsa.RegisterProtoSerialization(nil, token); err == nil {
		t.Errorf("compositemldsa.RegisterProtoSerialization(nil, token) err = nil, want error")
	}
	b := config.NewBuilder()
	if err := compositemldsa.RegisterProtoSerialization(b, token); err != nil {
		t.Fatalf("first compositemldsa.RegisterProtoSerialization(b, token) err = %v, want nil", err)
	}
	if err := compositemldsa.RegisterProtoSerialization(b, token); err == nil {
		t.Errorf("second compositemldsa.RegisterProtoSerialization(b, token) err = nil, want error")
	}
}
