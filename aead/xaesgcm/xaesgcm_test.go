// Copyright 2024 Google LLC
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

package xaesgcm_test

import (
	"bytes"
	"reflect"
	"slices"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/aead/xaesgcm"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keymanagerregistry"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func TestCreateKeysetHandleFromKeysetKey(t *testing.T) {
	keysetHandle, err := keyset.NewHandle(aead.XAES256GCM192BitNonceKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(aead.XAES256GCM192BitNonceKeyTemplate()) err = %v, want nil", err)
	}
	aeadPrimitive, err := aead.New(keysetHandle)
	if err != nil {
		t.Fatalf("aead.New(keysetHandle) err = %v, want nil", err)
	}
	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")
	ciphertext, err := aeadPrimitive.Encrypt(plaintext, associatedData)
	if err != nil {
		t.Fatalf("aeadPrimitive.Encrypt(%v, %v) err = %v, want nil", plaintext, associatedData, err)
	}

	entry, err := keysetHandle.Entry(0)
	if err != nil {
		t.Fatalf("keysetHandle.Entry(0) err = %v, want nil", err)
	}
	key, ok := entry.Key().(*xaesgcm.Key)
	if !ok {
		t.Fatalf("entry.Key() is not *xaesgcm.Key")
	}

	// Create a new keyset handle with the same key.
	manager := keyset.NewManager()
	keyID, err := manager.AddKey(key)
	if err != nil {
		t.Fatalf("manager.AddKey(key) err = %v, want nil", err)
	}
	if err = manager.SetPrimary(keyID); err != nil {
		t.Fatalf("manager.SetPrimary(%v) err = %v, want nil", keyID, err)
	}
	newHandle, err := manager.Handle()
	if err != nil {
		t.Fatalf("manager.Handle() err = %v, want nil", err)
	}

	// Get an AEAD primitive from the new handle and decrypt the ciphertext.
	newAEAD, err := aead.New(newHandle)
	if err != nil {
		t.Fatalf("aead.New(newHandle) err = %v, want nil", err)
	}
	decrypt, err := newAEAD.Decrypt(ciphertext, associatedData)
	if err != nil {
		t.Fatalf("decrypt.New(otherAEADPrimitivce, %v, %v) err = %v, want nil", ciphertext, associatedData, err)
	}
	if !bytes.Equal(decrypt, plaintext) {
		t.Errorf("decrypt = %v, want %v", decrypt, plaintext)
	}
}

func TestCreateKeysetHandleFromKey(t *testing.T) {
	params, err := xaesgcm.NewParameters(xaesgcm.VariantTink, 12)
	if err != nil {
		t.Fatalf("xaesgcm.NewParameters(%v, %v) err = %v, want nil", xaesgcm.VariantTink, 12, err)
	}
	key, err := xaesgcm.NewKey(secretdata.NewBytesFromData([]byte("01010101010101010101010101010101"), insecuresecretdataaccess.Token{}), 0x11223344, params)
	if err != nil {
		t.Fatalf("xaesgcm.NewKey(%x, %v, %v) err = %v, want nil", key.KeyBytes().Data(insecuresecretdataaccess.Token{}), 0x11223344, params, err)
	}
	a1, err := xaesgcm.NewAEAD(key, internalapi.Token{})
	if err != nil {
		t.Fatalf("xaesgcm.NewAEAD(%v, %v) err = %v, want nil", key, internalapi.Token{}, err)
	}
	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")
	ciphertext, err := a1.Encrypt(plaintext, associatedData)
	if err != nil {
		t.Fatalf("a1.Encrypt(plaintext, associatedData) err = %v, want nil", err)
	}

	// Create a new keyset handle with the same key and decrypt the ciphertext.
	manager := keyset.NewManager()
	keyID, err := manager.AddKey(key)
	if err != nil {
		t.Fatalf("manager.AddKey(key) err = %v, want nil", err)
	}
	if err = manager.SetPrimary(keyID); err != nil {
		t.Fatalf("manager.SetPrimary(%v) err = %v, want nil", keyID, err)
	}
	newHandle, err := manager.Handle()
	if err != nil {
		t.Fatalf("manager.Handle() err = %v, want nil", err)
	}
	a2, err := aead.New(newHandle)
	if err != nil {
		t.Fatalf("aead.New(newHandle) err = %v, want nil", err)
	}
	decrypt, err := a2.Decrypt(ciphertext, associatedData)
	if err != nil {
		t.Fatalf("a2.Decrypt(ciphertext, associatedData) err = %v, want nil", err)
	}
	if !bytes.Equal(decrypt, plaintext) {
		t.Errorf("decrypt = %v, want %v", decrypt, plaintext)
	}
}

func TestCreateKeysetHandleFromParameters(t *testing.T) {
	params, err := xaesgcm.NewParameters(xaesgcm.VariantTink, 12)
	if err != nil {
		t.Fatalf("xaesgcm.NewParameters(%v, %v) err = %v, want nil", xaesgcm.VariantTink, 12, err)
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
	aeadPrimitive, err := aead.New(handle)
	if err != nil {
		t.Fatalf("aead.New(handle) err = %v, want nil", err)
	}
	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")
	ciphertext, err := aeadPrimitive.Encrypt(plaintext, associatedData)
	if err != nil {
		t.Fatalf("aeadPrimitive.Encrypt(%v, %v) err = %v, want nil", plaintext, associatedData, err)
	}
	decrypted, err := aeadPrimitive.Decrypt(ciphertext, associatedData)
	if err != nil {
		t.Fatalf("aeadPrimitive.Decrypt(%v, %v) err = %v, want nil", ciphertext, associatedData, err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted = %v, want %v", decrypted, plaintext)
	}
}

func TestGetKeyManager(t *testing.T) {
	// https://github.com/C2SP/wycheproof/blob/b063b4aedae951c69df014cd25fa6d69ae9e8cb9/testvectors/xchacha20_poly1305_test.json#L21
	keyBytes := secretdata.NewBytesFromData(mustHexDecode(t, "0101010101010101010101010101010101010101010101010101010101010101"), insecuresecretdataaccess.Token{})
	wantMessage := []byte("XAES-256-GCM")

	iv := []byte("ABCDEFGHIJKLMNOPQRSTUVWX")
	ct := mustHexDecode(t, "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271")
	ciphertext := slices.Concat(iv, ct)
	params, err := xaesgcm.NewParameters(xaesgcm.VariantTink, 12)
	if err != nil {
		t.Fatalf("xaesgcm.NewParameters() err = %v, want nil", err)
	}
	key, err := xaesgcm.NewKey(keyBytes, 0x1234, params)
	if err != nil {
		t.Fatalf("xaesgcm.NewKey() err = %v, want nil", err)
	}

	keySerialization, err := protoserialization.SerializeKey(key)
	if err != nil {
		t.Fatalf("protoserialization.SerializeKey() err = %v, want nil", err)
	}

	km, err := keymanagerregistry.Lookup("type.googleapis.com/google.crypto.tink.XAesGcmKey")
	if err != nil {
		t.Fatalf("keymanagerregistry.Lookup() err = %v, want nil", err)
	}
	km.Primitive(keySerialization.KeyData().GetValue())
	// It is expected to ignore the output prefix.
	primitive, err := km.Primitive(keySerialization.KeyData().GetValue())
	if err != nil {
		t.Fatalf("GetPrimitive() err = %v, want nil", err)
	}
	aead, ok := primitive.(tink.AEAD)
	if !ok {
		t.Errorf("GetPrimitive() = %T, want tink.AEAD", primitive)
	}
	decrypted, err := aead.Decrypt(ciphertext, nil)
	if err != nil {
		t.Fatalf("Decrypt() err = %v, want nil", err)
	}
	if !bytes.Equal(decrypted, wantMessage) {
		t.Errorf("Decrypt() = %v, want %v", decrypted, wantMessage)
	}
}

func TestRegisterPrimitiveConstructor(t *testing.T) {
	cb := config.NewBuilder()
	if err := xaesgcm.RegisterPrimitiveConstructor(cb, internalapi.Token{}); err != nil {
		t.Fatalf("xaesgcm.RegisterPrimitiveConstructor(cb, internalapi.Token{}) err = %v, want nil", err)
	}
	c := cb.Build()

	params, err := xaesgcm.NewParameters(xaesgcm.VariantTink, 12)
	if err != nil {
		t.Fatalf("xaesgcm.NewParameters(%v, %v) err = %v, want nil", xaesgcm.VariantTink, 12, err)
	}
	k, err := xaesgcm.NewKey(secretdata.NewBytesFromData(mustHexDecode(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), insecuresecretdataaccess.Token{}), 0x1234, params)
	if err != nil {
		t.Fatalf("xaesgcm.NewKey() err = %v, want nil", err)
	}
	p, err := c.PrimitiveFromKey(k, reflect.TypeFor[tink.AEAD](), internalapi.Token{})
	if err != nil {
		t.Fatalf("c.PrimitiveFromKey(k, reflect.TypeFor[tink.AEAD](), internalapi.Token{}) err = %v, want nil", err)
	}
	if _, ok := p.(tink.AEAD); !ok {
		t.Errorf("c.PrimitiveFromKey(k, reflect.TypeFor[tink.AEAD](), internalapi.Token{}) = %T, want tink.AEAD", p)
	}
}

func TestRegisterPrimitiveConstructorFails(t *testing.T) {
	if err := xaesgcm.RegisterPrimitiveConstructor(nil, internalapi.Token{}); err == nil {
		t.Errorf("xaesgcm.RegisterPrimitiveConstructor(nil, internalapi.Token{}) err = nil, want error")
	}
	cb := config.NewBuilder()
	if err := xaesgcm.RegisterPrimitiveConstructor(cb, internalapi.Token{}); err != nil {
		t.Fatalf("first xaesgcm.RegisterPrimitiveConstructor(cb, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := xaesgcm.RegisterPrimitiveConstructor(cb, internalapi.Token{}); err == nil {
		t.Errorf("duplicate xaesgcm.RegisterPrimitiveConstructor(cb, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterKeyCreator(t *testing.T) {
	cb := config.NewBuilder()
	if err := xaesgcm.RegisterKeyCreator(cb, internalapi.Token{}); err != nil {
		t.Fatalf("xaesgcm.RegisterKeyCreator(cb, internalapi.Token{}) err = %v, want nil", err)
	}
	c := cb.Build()

	params, err := xaesgcm.NewParameters(xaesgcm.VariantTink, 12)
	if err != nil {
		t.Fatalf("xaesgcm.NewParameters(%v, %v) err = %v, want nil", xaesgcm.VariantTink, 12, err)
	}
	const idReq uint32 = 0x1234
	k, err := c.KeyFromParameters(params, idReq, internalapi.Token{})
	if err != nil {
		t.Fatalf("c.KeyFromParameters(%v, %#x, internalapi.Token{}) err = %v, want nil", params, idReq, err)
	}
	gotKey, ok := k.(*xaesgcm.Key)
	if !ok {
		t.Fatalf("c.KeyFromParameters(%v, %#x, internalapi.Token{}) = %T, want *xaesgcm.Key", params, idReq, k)
	}
	if !gotKey.Parameters().Equal(params) {
		t.Errorf("gotKey.Parameters().Equal(%v) = false, want true", params)
	}
	if gotID, gotReq := gotKey.IDRequirement(); gotID != idReq || !gotReq {
		t.Errorf("gotKey.IDRequirement() = (%#x, %v), want (%#x, true)", gotID, gotReq, idReq)
	}
	if gotKey.KeyBytes().Len() != 32 {
		t.Errorf("gotKey.KeyBytes().Len() = %d, want 32", gotKey.KeyBytes().Len())
	}
}

func TestRegisterKeyCreatorFails(t *testing.T) {
	if err := xaesgcm.RegisterKeyCreator(nil, internalapi.Token{}); err == nil {
		t.Errorf("xaesgcm.RegisterKeyCreator(nil, internalapi.Token{}) err = nil, want error")
	}
	cb := config.NewBuilder()
	if err := xaesgcm.RegisterKeyCreator(cb, internalapi.Token{}); err != nil {
		t.Fatalf("first xaesgcm.RegisterKeyCreator(cb, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := xaesgcm.RegisterKeyCreator(cb, internalapi.Token{}); err == nil {
		t.Errorf("duplicate xaesgcm.RegisterKeyCreator(cb, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization(t *testing.T) {
	cb := config.NewBuilder()
	if err := xaesgcm.RegisterProtoSerialization(cb, internalapi.Token{}); err != nil {
		t.Fatalf("xaesgcm.RegisterProtoSerialization(cb, internalapi.Token{}) err = %v, want nil", err)
	}
	c := cb.Build()

	params, err := xaesgcm.NewParameters(xaesgcm.VariantTink, 12)
	if err != nil {
		t.Fatalf("xaesgcm.NewParameters(%v, %v) err = %v, want nil", xaesgcm.VariantTink, 12, err)
	}
	k, err := xaesgcm.NewKey(secretdata.NewBytesFromData(mustHexDecode(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), insecuresecretdataaccess.Token{}), 0x1234, params)
	if err != nil {
		t.Fatalf("xaesgcm.NewKey() err = %v, want nil", err)
	}

	serializedKey, err := c.SerializeKey(k, internalapi.Token{})
	if err != nil {
		t.Fatalf("c.SerializeKey(k, internalapi.Token{}) err = %v, want nil", err)
	}
	parsedKey, err := c.ParseKey(serializedKey, internalapi.Token{})
	if err != nil {
		t.Fatalf("c.ParseKey(serializedKey, internalapi.Token{}) err = %v, want nil", err)
	}
	if !parsedKey.Equal(k) {
		t.Errorf("parsedKey.Equal(k) = false, want true")
	}

	serializedParams, err := c.SerializeParameters(params, internalapi.Token{})
	if err != nil {
		t.Fatalf("c.SerializeParameters(%v, internalapi.Token{}) err = %v, want nil", params, err)
	}
	parsedParams, err := c.ParseParameters(serializedParams, internalapi.Token{})
	if err != nil {
		t.Fatalf("c.ParseParameters(serializedParams, internalapi.Token{}) err = %v, want nil", err)
	}
	if !parsedParams.Equal(params) {
		t.Errorf("parsedParams.Equal(%v) = false, want true", params)
	}
}

func TestRegisterProtoSerializationFails(t *testing.T) {
	if err := xaesgcm.RegisterProtoSerialization(nil, internalapi.Token{}); err == nil {
		t.Errorf("xaesgcm.RegisterProtoSerialization(nil, internalapi.Token{}) err = nil, want error")
	}
	cb := config.NewBuilder()
	if err := xaesgcm.RegisterProtoSerialization(cb, internalapi.Token{}); err != nil {
		t.Fatalf("first xaesgcm.RegisterProtoSerialization(cb, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := xaesgcm.RegisterProtoSerialization(cb, internalapi.Token{}); err == nil {
		t.Errorf("duplicate xaesgcm.RegisterProtoSerialization(cb, internalapi.Token{}) err = nil, want error")
	}
}
