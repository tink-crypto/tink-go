// Copyright 2023 Google LLC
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

package registryconfig_test

import (
	"bytes"
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keytest"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/internal/registryconfig/legacyprimitive"
	"github.com/tink-crypto/tink-go/v2/internal/registryconfig"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/tink"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func mustCreateTestKeysetHandle(t *testing.T) *keyset.Handle {
	t.Helper()
	km := keyset.NewManager()
	p, err := keytest.NewParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewParameters(keytest.VariantTink) err = %v, want nil", err)
	}
	keyID, err := km.AddNewKeyFromParameters(p)
	if err != nil {
		t.Fatalf("km.AddNewKeyFromParameters(%v) err = %v, want nil", p, err)
	}
	if err := km.SetPrimary(keyID); err != nil {
		t.Fatalf("km.SetPrimary(%d) err = %v, want nil", keyID, err)
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	return handle
}

func mustCreateLegacyKey(t *testing.T) key.Key {
	t.Helper()
	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}
	entry, err := handle.Primary()
	if err != nil {
		t.Fatalf("handle.Primary() err = %v, want nil", err)
	}
	return entry.Key()
}

func mustCreateFallbackProtoKey(t *testing.T, keyData *tinkpb.KeyData) key.Key {
	t.Helper()
	ks, err := protoserialization.NewKeySerialization(keyData, tinkpb.OutputPrefixType_TINK, 123)
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization() err = %v, want nil", err)
	}
	k, err := protoserialization.NewFallbackProtoKey(ks)
	if err != nil {
		t.Fatalf("protoserialization.NewFallbackProtoKey() err = %v, want nil", err)
	}
	return k
}

func TestLegacyPrimitiveFromKey(t *testing.T) {
	keyset := mustCreateTestKeysetHandle(t)
	entry, err := keyset.Entry(0)
	if err != nil {
		t.Fatalf("keyset.Entry() err = %v, want nil", err)
	}

	registryConfig := &registryconfig.RegistryConfig{}
	p, err := registryConfig.LegacyPrimitiveFromKey(entry.Key(), internalapi.Token{})
	if err != nil {
		t.Errorf("registryConfig.LegacyPrimitiveFromKey() err = %v, want nil", err)
	}
	if _, ok := p.(tink.AEAD); !ok {
		t.Errorf("p is not of type tink.AEAD; got %T", p)
	}
}

func TestLegacyPrimitiveFromKey_LegacyKeyManager(t *testing.T) {
	legacyKey := mustCreateLegacyKey(t)

	registryConfig := &registryconfig.RegistryConfig{}
	p, err := registryConfig.LegacyPrimitiveFromKey(legacyKey, internalapi.Token{})
	if err != nil {
		t.Fatalf("registryConfig.LegacyPrimitiveFromKey() err = %v, want nil", err)
	}
	lp, ok := p.(legacyprimitive.LegacyPrimitive)
	if !ok {
		t.Fatalf("p is of type %T, want legacyprimitive.LegacyPrimitive", p)
	}
	a, ok := lp.Primitive().(tink.AEAD)
	if !ok {
		t.Fatalf("lp.Primitive() is of type %T, want tink.AEAD", lp.Primitive())
	}

	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")
	ciphertext, err := a.Encrypt(plaintext, associatedData)
	if err != nil {
		t.Fatalf("a.Encrypt(%q, %q) err = %v, want nil", plaintext, associatedData, err)
	}
	got, err := a.Decrypt(ciphertext, associatedData)
	if err != nil {
		t.Fatalf("a.Decrypt(%x, %q) err = %v, want nil", ciphertext, associatedData, err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("a.Decrypt(%x, %q) = %q, want %q", ciphertext, associatedData, got, plaintext)
	}
}

func TestLegacyPrimitiveFromKeyErrors(t *testing.T) {
	registryConfig := &registryconfig.RegistryConfig{}
	testCases := []struct {
		name string
		key  key.Key
	}{
		{
			name: "unregistered key type",
			key:  &stubKey{},
		},
		{
			name: "nil key",
		},
		{
			name: "unregistered_legacy_key_manager",
			key: mustCreateFallbackProtoKey(t, &tinkpb.KeyData{
				TypeUrl:         "type.googleapis.com/google.crypto.tink.UnregisteredKey",
				Value:           []byte("key"),
				KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
			}),
		},
		{
			name: "invalid_serialized_legacy_key",
			key: mustCreateFallbackProtoKey(t, &tinkpb.KeyData{
				TypeUrl:         keytest.LegacyKeyTypeURL,
				Value:           []byte("invalid"),
				KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
			}),
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := registryConfig.LegacyPrimitiveFromKey(tc.key, internalapi.Token{}); err == nil {
				t.Errorf("registryConfig.LegacyPrimitiveFromKey() err = nil, want error")
			}
		})
	}
}

type stubKey struct{}

func (k *stubKey) Parameters() key.Parameters    { return nil }
func (k *stubKey) Equal(other key.Key) bool      { return true }
func (k *stubKey) IDRequirement() (uint32, bool) { return 123, true }
