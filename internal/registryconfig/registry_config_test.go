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
	"errors"
	"reflect"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keytest"
	"github.com/tink-crypto/tink-go/v2/internal/primitiveregistry"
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
	t.Cleanup(primitiveregistry.UnregisterLegacyPrimitiveConstructor[*stubKey])
	if err := primitiveregistry.RegisterLegacyPrimitiveConstructor[*stubKey](func(k key.Key) (any, error) {
		id, _ := k.IDRequirement()
		return &stubPrimitive{ID: id}, nil
	}); err != nil {
		t.Fatalf("primitiveregistry.RegisterLegacyPrimitiveConstructor[*stubKey]() err = %v, want nil", err)
	}

	registryConfig := &registryconfig.RegistryConfig{}
	k := &stubKey{}
	p, err := registryConfig.LegacyPrimitiveFromKey(k, internalapi.Token{})
	if err != nil {
		t.Fatalf("registryConfig.LegacyPrimitiveFromKey(%v) err = %v, want nil", k, err)
	}
	got, ok := p.(*stubPrimitive)
	if !ok {
		t.Fatalf("registryConfig.LegacyPrimitiveFromKey(%v) = %T, want *stubPrimitive", k, p)
	}
	want := &stubPrimitive{ID: 123}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("registryConfig.LegacyPrimitiveFromKey(%v) returned unexpected diff (-want +got):\n%s", k, diff)
	}
}

func TestLegacyPrimitiveFromKey_LegacyKeyManager(t *testing.T) {
	legacyKey := mustCreateLegacyKey(t)

	registryConfig := &registryconfig.RegistryConfig{}
	p, err := registryConfig.LegacyPrimitiveFromKey(legacyKey, internalapi.Token{})
	if err != nil {
		t.Fatalf("registryConfig.LegacyPrimitiveFromKey(%v) err = %v, want nil", legacyKey, err)
	}
	lp, ok := p.(legacyprimitive.LegacyPrimitive)
	if !ok {
		t.Fatalf("registryConfig.LegacyPrimitiveFromKey(%v) = %T, want legacyprimitive.LegacyPrimitive", legacyKey, p)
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
			name: "unregistered_key_type",
			key:  &stubKey{},
		},
		{
			name: "nil_key",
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

type stubPrimitive struct {
	ID uint32
}

func TestPrimitiveFromKey(t *testing.T) {
	ks := mustCreateTestKeysetHandle(t)
	entry, err := ks.Entry(0)
	if err != nil {
		t.Fatalf("ks.Entry(0) err = %v, want nil", err)
	}

	registryConfig := &registryconfig.RegistryConfig{}
	aeadType := reflect.TypeFor[tink.AEAD]()
	p, err := registryConfig.PrimitiveFromKey(entry.Key(), aeadType, internalapi.Token{})
	if err != nil {
		t.Fatalf("registryConfig.PrimitiveFromKey(%v, %v) err = %v, want nil", entry.Key(), aeadType, err)
	}
	if _, ok := p.(tink.AEAD); !ok {
		t.Errorf("registryConfig.PrimitiveFromKey(%v, %v) = %T, want tink.AEAD", entry.Key(), aeadType, p)
	}
	macType := reflect.TypeFor[tink.MAC]()
	if got, err := registryConfig.PrimitiveFromKey(entry.Key(), macType, internalapi.Token{}); err == nil {
		t.Errorf("registryConfig.PrimitiveFromKey(%v, %v) = %v, nil; want error", entry.Key(), macType, got)
	}
}

func TestPrimitiveFromKey_TypedRegistry(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*stubKey, *stubPrimitive])
	if err := primitiveregistry.RegisterPrimitiveConstructor[*stubKey, *stubPrimitive](func(k key.Key) (any, error) {
		id, _ := k.IDRequirement()
		return &stubPrimitive{ID: id}, nil
	}); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*stubKey, *stubPrimitive]() err = %v, want nil", err)
	}

	registryConfig := &registryconfig.RegistryConfig{}
	k := &stubKey{}
	primitiveType := reflect.TypeFor[*stubPrimitive]()
	p, err := registryConfig.PrimitiveFromKey(k, primitiveType, internalapi.Token{})
	if err != nil {
		t.Fatalf("registryConfig.PrimitiveFromKey(%v, %v) err = %v, want nil", k, primitiveType, err)
	}
	got, ok := p.(*stubPrimitive)
	if !ok {
		t.Fatalf("registryConfig.PrimitiveFromKey(%v, %v) = %T, want *stubPrimitive", k, primitiveType, p)
	}
	want := &stubPrimitive{ID: 123}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("registryConfig.PrimitiveFromKey(%v, %v) returned unexpected diff (-want +got):\n%s", k, primitiveType, diff)
	}

	// Requesting an unregistered primitive type falls through to the key manager
	// path and fails when no key manager is registered for the key.
	wrongType := reflect.TypeFor[tink.AEAD]()
	if gotWrong, err := registryConfig.PrimitiveFromKey(k, wrongType, internalapi.Token{}); err == nil {
		t.Errorf("registryConfig.PrimitiveFromKey(%v, %v) = %v, nil; want error", k, wrongType, gotWrong)
	}
}

func TestPrimitiveFromKey_ConstructorErrorDoesNotFallBackToKeyManager(t *testing.T) {
	// legacyKey has a legacy KeyManager for tink.AEAD, so falling back would succeed.
	legacyKey := mustCreateLegacyKey(t)
	ctorErr := errors.New("typed constructor failed")
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*protoserialization.FallbackProtoKey, tink.AEAD])
	if err := primitiveregistry.RegisterPrimitiveConstructor[*protoserialization.FallbackProtoKey, tink.AEAD](func(k key.Key) (any, error) {
		return nil, ctorErr
	}); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*protoserialization.FallbackProtoKey, tink.AEAD]() err = %v, want nil", err)
	}

	registryConfig := &registryconfig.RegistryConfig{}
	aeadType := reflect.TypeFor[tink.AEAD]()
	got, err := registryConfig.PrimitiveFromKey(legacyKey, aeadType, internalapi.Token{})
	if !errors.Is(err, ctorErr) {
		t.Errorf("registryConfig.PrimitiveFromKey(%v, %v) = (%v, %v), want error %v", legacyKey, aeadType, got, err, ctorErr)
	}
}

func TestPrimitiveFromKey_DoesNotConsultLegacyPrimitiveConstructor(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterLegacyPrimitiveConstructor[*stubKey])
	if err := primitiveregistry.RegisterLegacyPrimitiveConstructor[*stubKey](func(k key.Key) (any, error) {
		return &stubPrimitive{ID: 123}, nil
	}); err != nil {
		t.Fatalf("primitiveregistry.RegisterLegacyPrimitiveConstructor[*stubKey]() err = %v, want nil", err)
	}

	registryConfig := &registryconfig.RegistryConfig{}
	sk := &stubKey{}
	if _, err := registryConfig.LegacyPrimitiveFromKey(sk, internalapi.Token{}); err != nil {
		t.Fatalf("registryConfig.LegacyPrimitiveFromKey(%v) err = %v, want nil", sk, err)
	}
	stubType := reflect.TypeFor[*stubPrimitive]()
	if got, err := registryConfig.PrimitiveFromKey(sk, stubType, internalapi.Token{}); err == nil {
		t.Errorf("registryConfig.PrimitiveFromKey(%v, %v) = %v, nil; want error", sk, stubType, got)
	}
}

func TestPrimitiveFromKey_LegacyKeyManagerFallback(t *testing.T) {
	legacyKey := mustCreateLegacyKey(t)

	registryConfig := &registryconfig.RegistryConfig{}
	aeadType := reflect.TypeFor[tink.AEAD]()
	p, err := registryConfig.PrimitiveFromKey(legacyKey, aeadType, internalapi.Token{})
	if err != nil {
		t.Fatalf("registryConfig.PrimitiveFromKey(%v, %v) err = %v, want nil", legacyKey, aeadType, err)
	}
	lp, ok := p.(legacyprimitive.LegacyPrimitive)
	if !ok {
		t.Fatalf("registryConfig.PrimitiveFromKey(%v, %v) = %T, want legacyprimitive.LegacyPrimitive", legacyKey, aeadType, p)
	}
	a, ok := lp.Primitive().(tink.AEAD)
	if !ok {
		t.Fatalf("lp.Primitive() = %T, want tink.AEAD", lp.Primitive())
	}

	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")
	ciphertext, err := a.Encrypt(plaintext, associatedData)
	if err != nil {
		t.Fatalf("a.Encrypt(%x, %x) err = %v, want nil", plaintext, associatedData, err)
	}
	got, err := a.Decrypt(ciphertext, associatedData)
	if err != nil {
		t.Fatalf("a.Decrypt(ciphertext, %x) err = %v, want nil", associatedData, err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("a.Decrypt(ciphertext, %x) = %x, want %x", associatedData, got, plaintext)
	}
}

func TestPrimitiveFromKeyErrors(t *testing.T) {
	registryConfig := &registryconfig.RegistryConfig{}
	legacyKey := mustCreateLegacyKey(t)
	for _, tc := range []struct {
		name          string
		key           key.Key
		primitiveType reflect.Type
	}{
		{
			name:          "unregistered_key_type",
			key:           &stubKey{},
			primitiveType: reflect.TypeFor[tink.AEAD](),
		},
		{
			name:          "nil_key",
			key:           nil,
			primitiveType: reflect.TypeFor[tink.AEAD](),
		},
		{
			name:          "nil_primitive_type",
			key:           legacyKey,
			primitiveType: nil,
		},
		{
			name: "unregistered_legacy_key_manager",
			key: mustCreateFallbackProtoKey(t, &tinkpb.KeyData{
				TypeUrl:         "type.googleapis.com/google.crypto.tink.UnregisteredKey",
				Value:           []byte("key"),
				KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
			}),
			primitiveType: reflect.TypeFor[tink.AEAD](),
		},
		{
			name: "invalid_serialized_legacy_key",
			key: mustCreateFallbackProtoKey(t, &tinkpb.KeyData{
				TypeUrl:         keytest.LegacyKeyTypeURL,
				Value:           []byte("invalid"),
				KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
			}),
			primitiveType: reflect.TypeFor[tink.AEAD](),
		},
		{
			name:          "legacy_key_manager_mismatched_primitive_type",
			key:           legacyKey,
			primitiveType: reflect.TypeFor[tink.MAC](),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := registryConfig.PrimitiveFromKey(tc.key, tc.primitiveType, internalapi.Token{}); err == nil {
				t.Errorf("registryConfig.PrimitiveFromKey(%v, %v) = %v, nil; want error", tc.key, tc.primitiveType, got)
			}
		})
	}
}

type stubParameters struct{}

func (p *stubParameters) HasIDRequirement() bool { return false }
func (p *stubParameters) Equal(other key.Parameters) bool {
	_, ok := other.(*stubParameters)
	return ok
}

func TestKeyFromParameters(t *testing.T) {
	tinkOpts := aesgcm.ParametersOpts{
		KeySizeInBytes: 32,
		IVSizeInBytes:  12,
		TagSizeInBytes: 16,
		Variant:        aesgcm.VariantTink,
	}
	tinkParams, err := aesgcm.NewParameters(tinkOpts)
	if err != nil {
		t.Fatalf("aesgcm.NewParameters(%v) err = %v, want nil", tinkOpts, err)
	}
	noPrefixOpts := aesgcm.ParametersOpts{
		KeySizeInBytes: 32,
		IVSizeInBytes:  12,
		TagSizeInBytes: 16,
		Variant:        aesgcm.VariantNoPrefix,
	}
	noPrefixParams, err := aesgcm.NewParameters(noPrefixOpts)
	if err != nil {
		t.Fatalf("aesgcm.NewParameters(%v) err = %v, want nil", noPrefixOpts, err)
	}

	registryConfig := &registryconfig.RegistryConfig{}
	for _, tc := range []struct {
		name           string
		params         *aesgcm.Parameters
		idRequirement  uint32
		wantIDRequired bool
	}{
		{
			name:           "tink_variant",
			params:         tinkParams,
			idRequirement:  0x01020304,
			wantIDRequired: true,
		},
		{
			name:           "no_prefix_variant",
			params:         noPrefixParams,
			idRequirement:  0,
			wantIDRequired: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotKey, err := registryConfig.KeyFromParameters(tc.params, tc.idRequirement, internalapi.Token{})
			if err != nil {
				t.Fatalf("registryConfig.KeyFromParameters(%v, %d) err = %v, want nil", tc.params, tc.idRequirement, err)
			}
			gotAESGCMKey, ok := gotKey.(*aesgcm.Key)
			if !ok {
				t.Fatalf("registryConfig.KeyFromParameters(%v, %d) = %T, want *aesgcm.Key", tc.params, tc.idRequirement, gotKey)
			}
			if !gotAESGCMKey.Parameters().Equal(tc.params) {
				t.Errorf("registryConfig.KeyFromParameters(%v, %d).Parameters() = %v, want %v", tc.params, tc.idRequirement, gotAESGCMKey.Parameters(), tc.params)
			}
			gotID, gotRequired := gotAESGCMKey.IDRequirement()
			if gotID != tc.idRequirement || gotRequired != tc.wantIDRequired {
				t.Errorf("registryConfig.KeyFromParameters(%v, %d).IDRequirement() = (%d, %v), want (%d, %v)", tc.params, tc.idRequirement, gotID, gotRequired, tc.idRequirement, tc.wantIDRequired)
			}
			if gotAESGCMKey.KeyBytes().Len() != tc.params.KeySizeInBytes() {
				t.Errorf("registryConfig.KeyFromParameters(%v, %d).KeyBytes().Len() = %d, want %d", tc.params, tc.idRequirement, gotAESGCMKey.KeyBytes().Len(), tc.params.KeySizeInBytes())
			}
		})
	}
}

func TestKeyFromParametersErrors(t *testing.T) {
	noPrefixOpts := aesgcm.ParametersOpts{
		KeySizeInBytes: 32,
		IVSizeInBytes:  12,
		TagSizeInBytes: 16,
		Variant:        aesgcm.VariantNoPrefix,
	}
	noPrefixParams, err := aesgcm.NewParameters(noPrefixOpts)
	if err != nil {
		t.Fatalf("aesgcm.NewParameters(%v) err = %v, want nil", noPrefixOpts, err)
	}

	registryConfig := &registryconfig.RegistryConfig{}
	for _, tc := range []struct {
		name          string
		params        key.Parameters
		idRequirement uint32
	}{
		{
			name:          "unregistered_parameters",
			params:        &stubParameters{},
			idRequirement: 123,
		},
		{
			name:   "nil_parameters",
			params: nil,
		},
		{
			name:          "nonzero_id_for_no_prefix_parameters",
			params:        noPrefixParams,
			idRequirement: 123,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := registryConfig.KeyFromParameters(tc.params, tc.idRequirement, internalapi.Token{}); err == nil {
				t.Errorf("registryConfig.KeyFromParameters(%v, %d) = %v, nil; want error", tc.params, tc.idRequirement, got)
			}
		})
	}
}
