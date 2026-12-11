// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package slhdsa_test

import (
	"reflect"
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keygenregistry"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/signature"
	"github.com/tink-crypto/tink-go/v2/signature/slhdsa"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func TestCreateKeysetHandleFromParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hashType slhdsa.HashType
		keySize  int
		sigType  slhdsa.SignatureType
	}{
		{
			name:     "SLH-DSA-SHA2-128s",
			hashType: slhdsa.SHA2,
			keySize:  64,
			sigType:  slhdsa.SmallSignature,
		},
		{
			name:     "SLH-DSA-SHAKE-256f",
			hashType: slhdsa.SHAKE,
			keySize:  128,
			sigType:  slhdsa.FastSigning,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params, err := slhdsa.NewParameters(tc.hashType, tc.keySize, tc.sigType, slhdsa.VariantNoPrefix)
			if err != nil {
				t.Fatalf("slhdsa.NewParameters(%v, %v, %v, slhdsa.VariantNoPrefix) err = %v, want nil", tc.hashType, tc.keySize, tc.sigType, err)
			}

			manager := keyset.NewManager()
			keyID, err := manager.AddNewKeyFromParameters(params)
			if err != nil {
				t.Fatalf("manager.AddNewKeyFromParameters(%v) err = %v, want nil", params, err)
			}
			manager.SetPrimary(keyID)
			handle, err := manager.Handle()
			if err != nil {
				t.Fatalf("manager.Handle() err = %v, want nil", err)
			}

			// Make sure that we can sign and verify with the generated key.
			signer, err := signature.NewSigner(handle)
			if err != nil {
				t.Fatalf("signature.NewSigner(handle) err = %v, want nil", err)
			}
			message := []byte("message")
			signatureBytes, err := signer.Sign(message)
			if err != nil {
				t.Fatalf("signer.Sign(%v) err = %v, want nil", message, err)
			}
			publicHandle, err := handle.Public()
			if err != nil {
				t.Fatalf("handle.Public() err = %v, want nil", err)
			}
			verifier, err := signature.NewVerifier(publicHandle)
			if err != nil {
				t.Fatalf("signature.NewVerifier(handle) err = %v, want nil", err)
			}
			if err := verifier.Verify(signatureBytes, message); err != nil {
				t.Fatalf("verifier.Verify(%v, %v) err = %v, want nil", signatureBytes, message, err)
			}

			// Create another keyset handle from the same parameters.
			anotherManager := keyset.NewManager()
			keyID, err = anotherManager.AddNewKeyFromParameters(params)
			if err != nil {
				t.Fatalf("anotherManager.AddNewKeyFromParameters(%v) err = %v, want nil", params, err)
			}
			anotherManager.SetPrimary(keyID)
			anotherHandle, err := anotherManager.Handle()
			if err != nil {
				t.Fatalf("anotherManager.Handle() err = %v, want nil", err)
			}
			anotherPublicHandle, err := anotherHandle.Public()
			if err != nil {
				t.Fatalf("anotherHandle.Public() err = %v, want nil", err)
			}

			// Get the primary key entry from both keyset handles.
			entry, err := handle.Primary()
			if err != nil {
				t.Fatalf("handle.Primary() err = %v, want nil", err)
			}
			anotherEntry, err := anotherHandle.Primary()
			if err != nil {
				t.Fatalf("anotherHandle.Primary() err = %v, want nil", err)
			}

			// Make sure that keys are different.
			if entry.KeyID() == anotherEntry.KeyID() {
				t.Fatalf("entry.KeyID() = %v, want different from anotherEntry.KeyID() = %v", entry.KeyID(), anotherEntry.KeyID())
			}
			if entry.Key().Equal(anotherEntry.Key()) {
				t.Fatalf("entry.Key().Equal(anotherEntry.Key()) = true, want false")
			}
			publicEntry, err := publicHandle.Primary()
			if err != nil {
				t.Fatalf("handle.Primary() err = %v, want nil", err)
			}
			anotherPublicEntry, err := anotherHandle.Primary()
			if err != nil {
				t.Fatalf("anotherHandle.Primary() err = %v, want nil", err)
			}
			if publicEntry.KeyID() == anotherPublicEntry.KeyID() {
				t.Fatalf("publicEntry.KeyID() = %v, want different from anotherPublicEntry.KeyID() = %v", publicEntry.KeyID(), anotherPublicEntry.KeyID())
			}
			if publicEntry.Key().Equal(anotherPublicEntry.Key()) {
				t.Fatalf("publicEntry.Key().Equal(anotherPublicEntry.Key()) = true, want false")
			}

			// Make sure that a different generated key cannot verify the signature.
			anotherVerifier, err := signature.NewVerifier(anotherPublicHandle)
			if err != nil {
				t.Fatalf("signature.NewVerifier(anotherHandle) err = %v, want nil", err)
			}
			if err := anotherVerifier.Verify(signatureBytes, message); err == nil {
				t.Fatalf("anotherVerifier.Verify(%v, %v) err = nil, want error", signatureBytes, message)
			}
		})
	}
}

func TestRegisterPrimitiveConstructor(t *testing.T) {
	token := internalapi.Token{}
	b := config.NewBuilder()
	if err := slhdsa.RegisterPrimitiveConstructor(b, token); err != nil {
		t.Fatalf("slhdsa.RegisterPrimitiveConstructor(b, token) err = %v, want nil", err)
	}
	cfg := b.Build()

	params, err := slhdsa.NewParameters(slhdsa.SHA2, 64, slhdsa.FastSigning, slhdsa.VariantTink)
	if err != nil {
		t.Fatalf("slhdsa.NewParameters(%v, 64, %v, %v) err = %v, want nil", slhdsa.SHA2, slhdsa.FastSigning, slhdsa.VariantTink, err)
	}
	const idReq = uint32(0x01020304)
	createdKey, err := keygenregistry.CreateKey(params, idReq)
	if err != nil {
		t.Fatalf("keygenregistry.CreateKey(%v, %#x) err = %v, want nil", params, idReq, err)
	}
	privKey, ok := createdKey.(*slhdsa.PrivateKey)
	if !ok {
		t.Fatalf("keygenregistry.CreateKey(%v, %#x) = %T, want *slhdsa.PrivateKey", params, idReq, createdKey)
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
	if err := slhdsa.RegisterPrimitiveConstructor(nil, token); err == nil {
		t.Errorf("slhdsa.RegisterPrimitiveConstructor(nil, token) err = nil, want error")
	}
	b := config.NewBuilder()
	if err := slhdsa.RegisterPrimitiveConstructor(b, token); err != nil {
		t.Fatalf("first slhdsa.RegisterPrimitiveConstructor(b, token) err = %v, want nil", err)
	}
	if err := slhdsa.RegisterPrimitiveConstructor(b, token); err == nil {
		t.Errorf("second slhdsa.RegisterPrimitiveConstructor(b, token) err = nil, want error")
	}
}

func TestRegisterKeyCreator(t *testing.T) {
	token := internalapi.Token{}
	b := config.NewBuilder()
	if err := slhdsa.RegisterKeyCreator(b, token); err != nil {
		t.Fatalf("slhdsa.RegisterKeyCreator(b, token) err = %v, want nil", err)
	}
	cfg := b.Build()

	params, err := slhdsa.NewParameters(slhdsa.SHA2, 64, slhdsa.FastSigning, slhdsa.VariantTink)
	if err != nil {
		t.Fatalf("slhdsa.NewParameters(%v, 64, %v, %v) err = %v, want nil", slhdsa.SHA2, slhdsa.FastSigning, slhdsa.VariantTink, err)
	}
	const idReq = uint32(0x01020304)
	k, err := cfg.KeyFromParameters(params, idReq, token)
	if err != nil {
		t.Fatalf("cfg.KeyFromParameters(%v, %#x) err = %v, want nil", params, idReq, err)
	}
	privKey, ok := k.(*slhdsa.PrivateKey)
	if !ok {
		t.Fatalf("cfg.KeyFromParameters(%v, %#x) = %T, want *slhdsa.PrivateKey", params, idReq, k)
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
	if err := slhdsa.RegisterKeyCreator(nil, token); err == nil {
		t.Errorf("slhdsa.RegisterKeyCreator(nil, token) err = nil, want error")
	}
	b := config.NewBuilder()
	if err := slhdsa.RegisterKeyCreator(b, token); err != nil {
		t.Fatalf("first slhdsa.RegisterKeyCreator(b, token) err = %v, want nil", err)
	}
	if err := slhdsa.RegisterKeyCreator(b, token); err == nil {
		t.Errorf("second slhdsa.RegisterKeyCreator(b, token) err = nil, want error")
	}
}

func TestRegisterProtoSerialization(t *testing.T) {
	token := internalapi.Token{}
	b := config.NewBuilder()
	if err := slhdsa.RegisterProtoSerialization(b, token); err != nil {
		t.Fatalf("slhdsa.RegisterProtoSerialization(b, token) err = %v, want nil", err)
	}
	cfg := b.Build()

	params, err := slhdsa.NewParameters(slhdsa.SHA2, 64, slhdsa.FastSigning, slhdsa.VariantTink)
	if err != nil {
		t.Fatalf("slhdsa.NewParameters(%v, 64, %v, %v) err = %v, want nil", slhdsa.SHA2, slhdsa.FastSigning, slhdsa.VariantTink, err)
	}
	const idReq = uint32(0x01020304)
	createdKey, err := keygenregistry.CreateKey(params, idReq)
	if err != nil {
		t.Fatalf("keygenregistry.CreateKey(%v, %#x) err = %v, want nil", params, idReq, err)
	}
	privKey, ok := createdKey.(*slhdsa.PrivateKey)
	if !ok {
		t.Fatalf("keygenregistry.CreateKey(%v, %#x) = %T, want *slhdsa.PrivateKey", params, idReq, createdKey)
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
	if err := slhdsa.RegisterProtoSerialization(nil, token); err == nil {
		t.Errorf("slhdsa.RegisterProtoSerialization(nil, token) err = nil, want error")
	}
	b := config.NewBuilder()
	if err := slhdsa.RegisterProtoSerialization(b, token); err != nil {
		t.Fatalf("first slhdsa.RegisterProtoSerialization(b, token) err = %v, want nil", err)
	}
	if err := slhdsa.RegisterProtoSerialization(b, token); err == nil {
		t.Errorf("second slhdsa.RegisterProtoSerialization(b, token) err = nil, want error")
	}
}
