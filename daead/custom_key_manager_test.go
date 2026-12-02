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

package daead_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"github.com/tink-crypto/tink-go/v2/core/registry"
	"github.com/tink-crypto/tink-go/v2/daead"
	"github.com/tink-crypto/tink-go/v2/daead/subtle"
	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/subtle/random"
	aessivpb "github.com/tink-crypto/tink-go/v2/proto/aes_siv_go_proto"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

const (
	customTypeURL = "type.googleapis.com/google.crypto.tink.CustomAesSivKey"

	// Wycheproof AES-SIV test vector:
	// https://github.com/C2SP/wycheproof/blob/cd27d6419bedd83cbd24611ec54b6d4bfdb0cdca/testvectors/aes_siv_cmac_test.json#L2865.
	customAESSIVKeyHex        = "c25cafc6018b98dfbb79a40ec89c575a4f88c4116489bba27707479800c0130235334a45dbe8d8dae3da8dcb45bbe5dce031b0f68ded544fda7eca30d6749442"
	customAESSIVPlaintextHex  = "beec61030fa3d670337196beade6aeaa"
	customAESSIVAADHex        = "deeb0ccf3aef47a296ed1ca8f4ae5907"
	customAESSIVCiphertextHex = "5865208eab9163db85cab9f96d846234a2626aae22f5c17c9aad4b501f4416e4"
)

// customKeyManager is a custom implementation of [registry.KeyManager] for AES-SIV.
type customKeyManager struct{}

var _ registry.KeyManager = (*customKeyManager)(nil)

func (km *customKeyManager) Primitive(serializedKey []byte) (any, error) {
	key := new(aessivpb.AesSivKey)
	if err := proto.Unmarshal(serializedKey, key); err != nil {
		return nil, fmt.Errorf("invalid key: %v", err)
	}
	if key.GetVersion() != 0 {
		return nil, fmt.Errorf("invalid key version: got %d, want 0", key.GetVersion())
	}
	if len(key.GetKeyValue()) != subtle.AESSIVKeySize {
		return nil, fmt.Errorf("invalid key size: got %d, want %d", len(key.GetKeyValue()), subtle.AESSIVKeySize)
	}
	return subtle.NewAESSIV(key.GetKeyValue())
}

// NewKey is only used by registry.NewKey, which is only used by KMSEnvelopeAEAD.
func (km *customKeyManager) NewKey(serializedKeyFormat []byte) (proto.Message, error) {
	return nil, errors.New("not implemented")
}

func (km *customKeyManager) NewKeyData(serializedKeyFormat []byte) (*tinkpb.KeyData, error) {
	keyFormat := new(aessivpb.AesSivKeyFormat)
	if err := proto.Unmarshal(serializedKeyFormat, keyFormat); err != nil {
		return nil, fmt.Errorf("invalid key format: %v", err)
	}
	if keyFormat.GetVersion() != 0 {
		return nil, fmt.Errorf("invalid key format version: got %d, want 0", keyFormat.GetVersion())
	}
	if keyFormat.GetKeySize() != subtle.AESSIVKeySize {
		return nil, fmt.Errorf("invalid key size: got %d, want %d", keyFormat.GetKeySize(), subtle.AESSIVKeySize)
	}
	key := &aessivpb.AesSivKey{
		Version:  0,
		KeyValue: random.GetRandomBytes(subtle.AESSIVKeySize),
	}
	serializedKey, err := proto.Marshal(key)
	if err != nil {
		return nil, err
	}
	return &tinkpb.KeyData{
		TypeUrl:         customTypeURL,
		Value:           serializedKey,
		KeyMaterialType: km.KeyMaterialType(),
	}, nil
}

func (km *customKeyManager) DoesSupport(typeURL string) bool {
	return typeURL == customTypeURL
}

func (km *customKeyManager) TypeURL() string {
	return customTypeURL
}

func (km *customKeyManager) KeyMaterialType() tinkpb.KeyData_KeyMaterialType {
	return tinkpb.KeyData_SYMMETRIC
}

// mustCustomAESSIVKeyTemplate creates an AES-SIV KeyTemplate for customKeyManager.
func mustCustomAESSIVKeyTemplate(t *testing.T) *tinkpb.KeyTemplate {
	t.Helper()
	format := &aessivpb.AesSivKeyFormat{
		KeySize: subtle.AESSIVKeySize,
	}
	serializedFormat, err := proto.Marshal(format)
	if err != nil {
		t.Fatalf("failed to marshal key format: %s", err)
	}
	return &tinkpb.KeyTemplate{
		TypeUrl:          customTypeURL,
		Value:            serializedFormat,
		OutputPrefixType: tinkpb.OutputPrefixType_RAW,
	}
}

// customAESSIVKeyToKeysetHandle creates a [keyset.Handle] with one custom AES-SIV key.
func customAESSIVKeyToKeysetHandle(rawAESSIVKey []byte, keyID uint32, prefixType tinkpb.OutputPrefixType) (*keyset.Handle, error) {
	if len(rawAESSIVKey) != subtle.AESSIVKeySize {
		return nil, fmt.Errorf("invalid key length: got %d, want %d", len(rawAESSIVKey), subtle.AESSIVKeySize)
	}
	key := &aessivpb.AesSivKey{
		Version:  0,
		KeyValue: rawAESSIVKey,
	}
	serializedKey, err := proto.Marshal(key)
	if err != nil {
		return nil, err
	}
	keyData := &tinkpb.KeyData{
		TypeUrl:         customTypeURL,
		Value:           serializedKey,
		KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
	}
	ks := &tinkpb.Keyset{
		PrimaryKeyId: keyID,
		Key: []*tinkpb.Keyset_Key{
			{
				KeyData:          keyData,
				Status:           tinkpb.KeyStatusType_ENABLED,
				KeyId:            keyID,
				OutputPrefixType: prefixType,
			},
		},
	}
	serializedKeyset, err := proto.Marshal(ks)
	if err != nil {
		return nil, err
	}
	return insecurecleartextkeyset.Read(keyset.NewBinaryReader(bytes.NewBuffer(serializedKeyset)))
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q) err = %v, want nil", s, err)
	}
	return b
}

func TestCustomKeyManagerCreateEncryptDecrypt(t *testing.T) {
	mustRegisterCustomKeyManager(t)
	template := mustCustomAESSIVKeyTemplate(t)
	handle, err := keyset.NewHandle(template)
	if err != nil {
		t.Fatalf("keyset.NewHandle(%v) err = %v, want nil", template, err)
	}
	primitive, err := daead.New(handle)
	if err != nil {
		t.Fatalf("daead.New(%v) err = %v, want nil", handle, err)
	}

	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")

	ciphertext, err := primitive.EncryptDeterministically(plaintext, associatedData)
	if err != nil {
		t.Fatalf("primitive.EncryptDeterministically(%x, %x) err = %v, want nil", plaintext, associatedData, err)
	}
	decrypted, err := primitive.DecryptDeterministically(ciphertext, associatedData)
	if err != nil {
		t.Fatalf("primitive.DecryptDeterministically(%x, %x) err = %v, want nil", ciphertext, associatedData, err)
	}
	if diff := cmp.Diff(plaintext, decrypted); diff != "" {
		t.Errorf("primitive.DecryptDeterministically(%x, %x) returned unexpected diff (-want +got):\n%s", ciphertext, associatedData, diff)
	}
}

func TestCustomKeyManagerImportExistingKeyDecryptsExistingCiphertext(t *testing.T) {
	mustRegisterCustomKeyManager(t)
	rawAESSIVKey := mustDecodeHex(t, customAESSIVKeyHex)
	plaintext := mustDecodeHex(t, customAESSIVPlaintextHex)
	associatedData := mustDecodeHex(t, customAESSIVAADHex)
	knownCiphertext := mustDecodeHex(t, customAESSIVCiphertextHex)

	handle, err := customAESSIVKeyToKeysetHandle(rawAESSIVKey, 123, tinkpb.OutputPrefixType_RAW)
	if err != nil {
		t.Fatalf("customAESSIVKeyToKeysetHandle(%x, 123, RAW) err = %v, want nil", rawAESSIVKey, err)
	}
	primitive, err := daead.New(handle)
	if err != nil {
		t.Fatalf("daead.New(%v) err = %v, want nil", handle, err)
	}

	gotPlaintext, err := primitive.DecryptDeterministically(knownCiphertext, associatedData)
	if err != nil {
		t.Fatalf("primitive.DecryptDeterministically(%x, %x) err = %v, want nil", knownCiphertext, associatedData, err)
	}
	if diff := cmp.Diff(plaintext, gotPlaintext); diff != "" {
		t.Errorf("primitive.DecryptDeterministically(%x, %x) returned unexpected diff (-want +got):\n%s", knownCiphertext, associatedData, diff)
	}

	gotCiphertext, err := primitive.EncryptDeterministically(plaintext, associatedData)
	if err != nil {
		t.Fatalf("primitive.EncryptDeterministically(%x, %x) err = %v, want nil", plaintext, associatedData, err)
	}
	if diff := cmp.Diff(knownCiphertext, gotCiphertext); diff != "" {
		t.Errorf("primitive.EncryptDeterministically(%x, %x) returned unexpected diff (-want +got):\n%s", plaintext, associatedData, diff)
	}
}

func TestCustomKeyManagerEncryptAndDecryptWithTinkPrefix(t *testing.T) {
	mustRegisterCustomKeyManager(t)
	rawAESSIVKey := mustDecodeHex(t, customAESSIVKeyHex)
	handle, err := customAESSIVKeyToKeysetHandle(rawAESSIVKey, 0x11223344, tinkpb.OutputPrefixType_TINK)
	if err != nil {
		t.Fatalf("customAESSIVKeyToKeysetHandle(%x, 0x11223344, TINK) err = %v, want nil", rawAESSIVKey, err)
	}
	primitive, err := daead.New(handle)
	if err != nil {
		t.Fatalf("daead.New(%v) err = %v, want nil", handle, err)
	}

	plaintext := mustDecodeHex(t, customAESSIVPlaintextHex)
	associatedData := mustDecodeHex(t, customAESSIVAADHex)
	ciphertext, err := primitive.EncryptDeterministically(plaintext, associatedData)
	if err != nil {
		t.Fatalf("primitive.EncryptDeterministically(%x, %x) err = %v, want nil", plaintext, associatedData, err)
	}
	gotPlaintext, err := primitive.DecryptDeterministically(ciphertext, associatedData)
	if err != nil {
		t.Fatalf("primitive.DecryptDeterministically(%x, %x) err = %v, want nil", ciphertext, associatedData, err)
	}
	if diff := cmp.Diff(plaintext, gotPlaintext); diff != "" {
		t.Errorf("primitive.DecryptDeterministically(%x, %x) returned unexpected diff (-want +got):\n%s", ciphertext, associatedData, diff)
	}

	// Check that ciphertext has the correct TINK output prefix.
	gotPrefix := ciphertext[:5]
	wantPrefix := []byte{0x01, 0x11, 0x22, 0x33, 0x44}
	if diff := cmp.Diff(wantPrefix, gotPrefix); diff != "" {
		t.Fatalf("ciphertext[:5] (ciphertext = %x) returned unexpected diff (-want +got):\n%s", ciphertext, diff)
	}

	// Check that subtle.NewAESSIV with rawAESSIVKey decrypts the ciphertext once the prefix is removed.
	subtlePrimitive, err := subtle.NewAESSIV(rawAESSIVKey)
	if err != nil {
		t.Fatalf("subtle.NewAESSIV(%x) err = %v, want nil", rawAESSIVKey, err)
	}
	gotPlaintext, err = subtlePrimitive.DecryptDeterministically(ciphertext[5:], associatedData)
	if err != nil {
		t.Fatalf("subtlePrimitive.DecryptDeterministically(%x, %x) err = %v, want nil", ciphertext[5:], associatedData, err)
	}
	if diff := cmp.Diff(plaintext, gotPlaintext); diff != "" {
		t.Errorf("subtlePrimitive.DecryptDeterministically(%x, %x) returned unexpected diff (-want +got):\n%s", ciphertext[5:], associatedData, diff)
	}
}

func TestCustomKeyManagerMixedKeysetWorks(t *testing.T) {
	mustRegisterCustomKeyManager(t)
	rawAESSIVKey := mustDecodeHex(t, customAESSIVKeyHex)
	customPlaintext := mustDecodeHex(t, customAESSIVPlaintextHex)
	associatedData := mustDecodeHex(t, customAESSIVAADHex)
	customCiphertext := mustDecodeHex(t, customAESSIVCiphertextHex)

	customHandle, err := customAESSIVKeyToKeysetHandle(rawAESSIVKey, 123, tinkpb.OutputPrefixType_RAW)
	if err != nil {
		t.Fatalf("customAESSIVKeyToKeysetHandle(%x, 123, RAW) err = %v, want nil", rawAESSIVKey, err)
	}

	builtInTemplate := daead.AESSIVKeyTemplate()
	manager := keyset.NewManagerFromHandle(customHandle)
	builtInKeyID, err := manager.Add(builtInTemplate)
	if err != nil {
		t.Fatalf("manager.Add(%v) err = %v, want nil", builtInTemplate, err)
	}
	if err := manager.SetPrimary(builtInKeyID); err != nil {
		t.Fatalf("manager.SetPrimary(%d) err = %v, want nil", builtInKeyID, err)
	}
	mixedHandle, err := manager.Handle()
	if err != nil {
		t.Fatalf("manager.Handle() err = %v, want nil", err)
	}

	primitive, err := daead.New(mixedHandle)
	if err != nil {
		t.Fatalf("daead.New(%v) err = %v, want nil", mixedHandle, err)
	}

	// Decrypt ciphertext produced with the non-primary custom key.
	gotCustomPlaintext, err := primitive.DecryptDeterministically(customCiphertext, associatedData)
	if err != nil {
		t.Fatalf("primitive.DecryptDeterministically(%x, %x) err = %v, want nil", customCiphertext, associatedData, err)
	}
	if diff := cmp.Diff(customPlaintext, gotCustomPlaintext); diff != "" {
		t.Errorf("primitive.DecryptDeterministically(%x, %x) returned unexpected diff (-want +got):\n%s", customCiphertext, associatedData, diff)
	}

	// Encrypt with the mixed keyset (uses the primary built-in AES-SIV key) and decrypt.
	builtInPlaintext := []byte("builtin_key_plaintext")
	builtInCiphertext, err := primitive.EncryptDeterministically(builtInPlaintext, associatedData)
	if err != nil {
		t.Fatalf("primitive.EncryptDeterministically(%x, %x) err = %v, want nil", builtInPlaintext, associatedData, err)
	}
	gotBuiltInPlaintext, err := primitive.DecryptDeterministically(builtInCiphertext, associatedData)
	if err != nil {
		t.Fatalf("primitive.DecryptDeterministically(%x, %x) err = %v, want nil", builtInCiphertext, associatedData, err)
	}
	if diff := cmp.Diff(builtInPlaintext, gotBuiltInPlaintext); diff != "" {
		t.Errorf("primitive.DecryptDeterministically(%x, %x) returned unexpected diff (-want +got):\n%s", builtInCiphertext, associatedData, diff)
	}
}

func TestCustomKeyManagerSerializeAndParseKeysetWorks(t *testing.T) {
	mustRegisterCustomKeyManager(t)
	template := mustCustomAESSIVKeyTemplate(t)
	handle, err := keyset.NewHandle(template)
	if err != nil {
		t.Fatalf("keyset.NewHandle(%v) err = %v, want nil", template, err)
	}
	primitive, err := daead.New(handle)
	if err != nil {
		t.Fatalf("daead.New(%v) err = %v, want nil", handle, err)
	}

	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")
	ciphertext, err := primitive.EncryptDeterministically(plaintext, associatedData)
	if err != nil {
		t.Fatalf("primitive.EncryptDeterministically(%x, %x) err = %v, want nil", plaintext, associatedData, err)
	}

	// Serialize the keyset.
	buff := &bytes.Buffer{}
	if err := insecurecleartextkeyset.Write(handle, keyset.NewBinaryWriter(buff)); err != nil {
		t.Fatalf("insecurecleartextkeyset.Write(%v, writer) err = %v, want nil", handle, err)
	}
	serializedKeyset := buff.Bytes()

	// Parse the keyset.
	parsedHandle, err := insecurecleartextkeyset.Read(keyset.NewBinaryReader(bytes.NewBuffer(serializedKeyset)))
	if err != nil {
		t.Fatalf("insecurecleartextkeyset.Read(%x) err = %v, want nil", serializedKeyset, err)
	}

	primitive2, err := daead.New(parsedHandle)
	if err != nil {
		t.Fatalf("daead.New(%v) err = %v, want nil", parsedHandle, err)
	}

	gotPlaintext, err := primitive2.DecryptDeterministically(ciphertext, associatedData)
	if err != nil {
		t.Fatalf("primitive2.DecryptDeterministically(%x, %x) err = %v, want nil", ciphertext, associatedData, err)
	}
	if diff := cmp.Diff(plaintext, gotPlaintext); diff != "" {
		t.Errorf("primitive2.DecryptDeterministically(%x, %x) returned unexpected diff (-want +got):\n%s", ciphertext, associatedData, diff)
	}
}

func mustRegisterCustomKeyManager(t *testing.T) {
	t.Helper()
	if err := registry.RegisterKeyManager(&customKeyManager{}); err != nil {
		t.Fatalf("registry.RegisterKeyManager() failed: %v", err)
	}
	t.Cleanup(func() {
		registry.UnregisterKeyManager(customTypeURL, internalapi.Token{})
	})
}
