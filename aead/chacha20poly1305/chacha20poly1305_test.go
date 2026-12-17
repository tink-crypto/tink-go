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

package chacha20poly1305_test

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/aead/chacha20poly1305"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keymanagerregistry"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/testutil"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func TestGetKeyFromHandle(t *testing.T) {
	keysetHandle, err := keyset.NewHandle(aead.ChaCha20Poly1305KeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(aead.ChaCha20Poly1305KeyTemplate()) err = %v, want nil", err)
	}
	entry, err := keysetHandle.Entry(0)
	if err != nil {
		t.Fatalf("keysetHandle.Entry(0) err = %v, want nil", err)
	}
	key, ok := entry.Key().(*chacha20poly1305.Key)
	if !ok {
		t.Errorf("entry.Key() is not a *chacha20poly1305.Key")
	}
	expectedParameters, err := chacha20poly1305.NewParameters(chacha20poly1305.VariantTink)
	if err != nil {
		t.Fatalf("chacha20poly1305.NewParameters(%v) err = %v, want nil", chacha20poly1305.VariantTink, err)
	}
	if !key.Parameters().Equal(expectedParameters) {
		t.Errorf("key.Parameters().Equal(expectedParameters) = false, want true")
	}
	if _, hasIDRequirement := key.IDRequirement(); !hasIDRequirement {
		t.Errorf("expected ID requirement, got none")
	}
	keyBytes := key.KeyBytes()
	if keyBytes.Len() != 32 {
		t.Errorf("keyBytes.Len() = %v, want %v", keyBytes.Len(), 32)
	}
}

func TestCreateKeysetHandleFromKey(t *testing.T) {
	keysetHandle, err := keyset.NewHandle(aead.ChaCha20Poly1305KeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(aead.ChaCha20Poly1305KeyTemplate()) err = %v, want nil", err)
	}
	aeadPrimitive, err := aead.New(keysetHandle)
	if err != nil {
		t.Fatalf("aead.New(keysetHandle) err = %v, want nil", err)
	}
	plaintext := []byte("plaintext")
	additionalData := []byte("additionalData")
	ciphertext, err := aeadPrimitive.Encrypt(plaintext, additionalData)
	if err != nil {
		t.Fatalf("aeadPrimitive.Encrypt(%v, %v) err = %v, want nil", plaintext, additionalData, err)
	}

	entry, err := keysetHandle.Entry(0)
	if err != nil {
		t.Fatalf("keysetHandle.Entry(0) err = %v, want nil", err)
	}
	key, ok := entry.Key().(*chacha20poly1305.Key)
	if !ok {
		t.Errorf("entry.Key() is not *chacha20poly1305.Key")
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
	decrypt, err := newAEAD.Decrypt(ciphertext, additionalData)
	if err != nil {
		t.Fatalf("decrypt.New(otherAEADPrimitivce, %v, %v) err = %v, want nil", ciphertext, additionalData, err)
	}
	if !bytes.Equal(decrypt, plaintext) {
		t.Errorf("decrypt = %v, want %v", decrypt, plaintext)
	}
}

func TestCreateKeysetHandleFromParameters(t *testing.T) {
	params, err := chacha20poly1305.NewParameters(chacha20poly1305.VariantTink)
	if err != nil {
		t.Fatalf("chacha20poly1305.NewParameters(%v) err = %v, want nil", chacha20poly1305.VariantTink, err)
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
	additionalData := []byte("additionalData")
	ciphertext, err := aeadPrimitive.Encrypt(plaintext, additionalData)
	if err != nil {
		t.Fatalf("aeadPrimitive.Encrypt(%v, %v) err = %v, want nil", plaintext, additionalData, err)
	}
	decrypted, err := aeadPrimitive.Decrypt(ciphertext, additionalData)
	if err != nil {
		t.Fatalf("aeadPrimitive.Decrypt(%v, %v) err = %v, want nil", ciphertext, additionalData, err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted = %v, want %v", decrypted, plaintext)
	}
}

func TestRegisterPrimitiveConstructor(t *testing.T) {
	cb := config.NewBuilder()
	err := chacha20poly1305.RegisterPrimitiveConstructor(cb, internalapi.Token{})
	if err != nil {
		t.Fatalf("chacha20poly1305.RegisterPrimitiveConstructor() err = %v, want nil", err)
	}
	c := cb.Build()

	params, err := chacha20poly1305.NewParameters(chacha20poly1305.VariantTink)
	if err != nil {
		t.Fatalf("chacha20poly1305.NewParameters(%v) err = %v, want nil", chacha20poly1305.VariantTink, err)
	}
	key, err := chacha20poly1305.NewKey(secretdata.NewBytesFromData(make([]byte, 32), insecuresecretdataaccess.Token{}), 0x1234, params)
	if err != nil {
		t.Fatalf("chacha20poly1305.NewKey() err = %v, want nil", err)
	}
	if _, err := c.PrimitiveFromKey(key, reflect.TypeFor[tink.AEAD](), internalapi.Token{}); err != nil {
		t.Errorf("c.PrimitiveFromKey(key, reflect.TypeFor[tink.AEAD](), internalapi.Token{}) err = %v, want nil", err)
	}
}

func TestRegisterKeyCreator(t *testing.T) {
	cb := config.NewBuilder()
	if err := chacha20poly1305.RegisterKeyCreator(cb, internalapi.Token{}); err != nil {
		t.Fatalf("chacha20poly1305.RegisterKeyCreator(cb, internalapi.Token{}) err = %v, want nil", err)
	}
	c := cb.Build()

	params, err := chacha20poly1305.NewParameters(chacha20poly1305.VariantTink)
	if err != nil {
		t.Fatalf("chacha20poly1305.NewParameters(%v) err = %v, want nil", chacha20poly1305.VariantTink, err)
	}
	const idReq uint32 = 0x1234
	k, err := c.KeyFromParameters(params, idReq, internalapi.Token{})
	if err != nil {
		t.Fatalf("c.KeyFromParameters(%v, %#x, internalapi.Token{}) err = %v, want nil", params, idReq, err)
	}
	gotKey, ok := k.(*chacha20poly1305.Key)
	if !ok {
		t.Fatalf("c.KeyFromParameters(%v, %#x, internalapi.Token{}) = %T, want *chacha20poly1305.Key", params, idReq, k)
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
	if err := chacha20poly1305.RegisterKeyCreator(nil, internalapi.Token{}); err == nil {
		t.Errorf("chacha20poly1305.RegisterKeyCreator(nil, internalapi.Token{}) err = nil, want error")
	}
	cb := config.NewBuilder()
	if err := chacha20poly1305.RegisterKeyCreator(cb, internalapi.Token{}); err != nil {
		t.Fatalf("first chacha20poly1305.RegisterKeyCreator(cb, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := chacha20poly1305.RegisterKeyCreator(cb, internalapi.Token{}); err == nil {
		t.Errorf("duplicate chacha20poly1305.RegisterKeyCreator(cb, internalapi.Token{}) err = nil, want error")
	}
}

func TestRegisterProtoSerialization(t *testing.T) {
	cb := config.NewBuilder()
	if err := chacha20poly1305.RegisterProtoSerialization(cb, internalapi.Token{}); err != nil {
		t.Fatalf("chacha20poly1305.RegisterProtoSerialization(cb, internalapi.Token{}) err = %v, want nil", err)
	}
	c := cb.Build()

	params, err := chacha20poly1305.NewParameters(chacha20poly1305.VariantTink)
	if err != nil {
		t.Fatalf("chacha20poly1305.NewParameters(%v) err = %v, want nil", chacha20poly1305.VariantTink, err)
	}
	k, err := chacha20poly1305.NewKey(secretdata.NewBytesFromData(make([]byte, 32), insecuresecretdataaccess.Token{}), 0x1234, params)
	if err != nil {
		t.Fatalf("chacha20poly1305.NewKey() err = %v, want nil", err)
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
	if err := chacha20poly1305.RegisterProtoSerialization(nil, internalapi.Token{}); err == nil {
		t.Errorf("chacha20poly1305.RegisterProtoSerialization(nil, internalapi.Token{}) err = nil, want error")
	}
	cb := config.NewBuilder()
	if err := chacha20poly1305.RegisterProtoSerialization(cb, internalapi.Token{}); err != nil {
		t.Fatalf("first chacha20poly1305.RegisterProtoSerialization(cb, internalapi.Token{}) err = %v, want nil", err)
	}
	if err := chacha20poly1305.RegisterProtoSerialization(cb, internalapi.Token{}); err == nil {
		t.Errorf("duplicate chacha20poly1305.RegisterProtoSerialization(cb, internalapi.Token{}) err = nil, want error")
	}
}

func mustDecodeHex(t *testing.T, hexStr string) []byte {
	t.Helper()
	x, err := hex.DecodeString(hexStr)
	if err != nil {
		t.Fatalf("hex.DecodeString(%v) err = %v, want nil", hexStr, err)
	}
	return x
}

func TestGetKeyManager(t *testing.T) {
	// https://github.com/C2SP/wycheproof/blob/b063b4aedae951c69df014cd25fa6d69ae9e8cb9/testvectors/chacha20_poly1305_test.json#L21
	keyBytes := secretdata.NewBytesFromData(mustDecodeHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"), insecuresecretdataaccess.Token{})
	wantMessage := mustDecodeHex(t, "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e")

	iv := "070000004041424344454647"
	ct := "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
	tag := "1ae10b594f09e26a7e902ecbd0600691"
	ciphertext := mustDecodeHex(t, iv+ct+tag)
	aad := mustDecodeHex(t, "50515253c0c1c2c3c4c5c6c7")
	params, err := chacha20poly1305.NewParameters(chacha20poly1305.VariantTink)
	if err != nil {
		t.Fatalf("chacha20poly1305.NewParameters() err = %v, want nil", err)
	}
	key, err := chacha20poly1305.NewKey(keyBytes, 0x1234, params)
	if err != nil {
		t.Fatalf("chacha20poly1305.NewKey() err = %v, want nil", err)
	}

	keySerialization, err := protoserialization.SerializeKey(key)
	if err != nil {
		t.Fatalf("protoserialization.SerializeKey() err = %v, want nil", err)
	}

	km, err := keymanagerregistry.Lookup(testutil.ChaCha20Poly1305TypeURL)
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
	decrypted, err := aead.Decrypt(ciphertext, aad)
	if err != nil {
		t.Fatalf("Decrypt() err = %v, want nil", err)
	}
	if !bytes.Equal(decrypted, wantMessage) {
		t.Errorf("Decrypt() = %v, want %v", decrypted, wantMessage)
	}
}
