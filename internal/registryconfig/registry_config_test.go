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
	"google.golang.org/protobuf/proto"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keymanagerregistry"
	"github.com/tink-crypto/tink-go/v2/internal/keytest"
	"github.com/tink-crypto/tink-go/v2/internal/primitiveregistry"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/internal/registryconfig/legacyprimitive"
	"github.com/tink-crypto/tink-go/v2/internal/registryconfig"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/secretdata"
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

type stubKey struct{}

func (k *stubKey) Parameters() key.Parameters    { return nil }
func (k *stubKey) Equal(other key.Key) bool      { return true }
func (k *stubKey) IDRequirement() (uint32, bool) { return 123, true }

type stubPrimitive struct {
	ID uint32
}

type stubKeyManager struct {
	typeURL   string
	primitive any
}

var _ keymanagerregistry.KeyManager = (*stubKeyManager)(nil)

func (km *stubKeyManager) Primitive([]byte) (any, error) { return km.primitive, nil }
func (km *stubKeyManager) NewKey([]byte) (proto.Message, error) {
	return nil, errors.New("not implemented")
}
func (km *stubKeyManager) DoesSupport(typeURL string) bool { return typeURL == km.typeURL }
func (km *stubKeyManager) TypeURL() string                 { return km.typeURL }
func (km *stubKeyManager) NewKeyData([]byte) (*tinkpb.KeyData, error) {
	return nil, errors.New("not implemented")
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

func TestPrimitiveFromKey_LegacyKeyManagerEmptyOrNilKeyDataFails(t *testing.T) {
	const typeURL = "type.googleapis.com/google.crypto.tink.RegistryConfigEmptyKeyTest"
	if err := keymanagerregistry.Register(&stubKeyManager{
		typeURL:   typeURL,
		primitive: &stubPrimitive{ID: 123},
	}); err != nil {
		t.Fatalf("keymanagerregistry.Register(%q) err = %v, want nil", typeURL, err)
	}
	t.Cleanup(func() { keymanagerregistry.Unregister(typeURL) })

	registryConfig := &registryconfig.RegistryConfig{}
	primitiveType := reflect.TypeFor[*stubPrimitive]()

	// Verify the registered stub key manager works when serialized key bytes are non-empty.
	validKey := mustCreateFallbackProtoKey(t, &tinkpb.KeyData{
		TypeUrl:         typeURL,
		Value:           []byte("key"),
		KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
	})
	if _, err := registryConfig.PrimitiveFromKey(validKey, primitiveType, internalapi.Token{}); err != nil {
		t.Fatalf("registryConfig.PrimitiveFromKey(%v, %v) with non-empty value err = %v, want nil", validKey, primitiveType, err)
	}

	for _, tc := range []struct {
		name    string
		keyData *tinkpb.KeyData
	}{
		{
			name:    "nil_key_data",
			keyData: nil,
		},
		{
			name: "nil_serialized_key",
			keyData: &tinkpb.KeyData{
				TypeUrl:         typeURL,
				KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
			},
		},
		{
			name: "empty_serialized_key",
			keyData: &tinkpb.KeyData{
				TypeUrl:         typeURL,
				Value:           []byte{},
				KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := mustCreateFallbackProtoKey(t, tc.keyData)
			if got, err := registryConfig.PrimitiveFromKey(k, primitiveType, internalapi.Token{}); err == nil {
				t.Errorf("registryConfig.PrimitiveFromKey(%v, %v) = (%v, nil), want error", k, primitiveType, got)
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

func TestSerializeAndParseKey(t *testing.T) {
	rawKeyBytes := []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
	}
	registryConfig := &registryconfig.RegistryConfig{}
	for _, tc := range []struct {
		name          string
		variant       aesgcm.Variant
		idRequirement uint32
	}{
		{
			name:          "tink_variant",
			variant:       aesgcm.VariantTink,
			idRequirement: 0x01020304,
		},
		{
			name:          "no_prefix_variant",
			variant:       aesgcm.VariantNoPrefix,
			idRequirement: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := aesgcm.ParametersOpts{
				KeySizeInBytes: len(rawKeyBytes),
				IVSizeInBytes:  12,
				TagSizeInBytes: 16,
				Variant:        tc.variant,
			}
			params, err := aesgcm.NewParameters(opts)
			if err != nil {
				t.Fatalf("aesgcm.NewParameters(%v) err = %v, want nil", opts, err)
			}
			keyMaterial := secretdata.NewBytesFromData(rawKeyBytes, insecuresecretdataaccess.Token{})
			wantKey, err := aesgcm.NewKey(keyMaterial, tc.idRequirement, params)
			if err != nil {
				t.Fatalf("aesgcm.NewKey(keyMaterial, %d, %v) err = %v, want nil", tc.idRequirement, params, err)
			}

			serialized, err := registryConfig.SerializeKey(wantKey, internalapi.Token{})
			if err != nil {
				t.Fatalf("registryConfig.SerializeKey(%v) err = %v, want nil", wantKey, err)
			}
			gotKey, err := registryConfig.ParseKey(serialized, internalapi.Token{})
			if err != nil {
				t.Fatalf("registryConfig.ParseKey(%v) err = %v, want nil", serialized, err)
			}
			if !gotKey.Equal(wantKey) {
				t.Errorf("registryConfig.ParseKey(%v) = %v, want %v", serialized, gotKey, wantKey)
			}
		})
	}
}

func TestParseAndSerializeKey_FallbackProtoKey(t *testing.T) {
	keyData := &tinkpb.KeyData{
		TypeUrl:         "type.googleapis.com/google.crypto.tink.UnregisteredKey",
		Value:           []byte("unregistered_key_bytes"),
		KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
	}
	registryConfig := &registryconfig.RegistryConfig{}
	for _, tc := range []struct {
		name             string
		outputPrefixType tinkpb.OutputPrefixType
		idRequirement    uint32
	}{
		{
			name:             "tink_prefix",
			outputPrefixType: tinkpb.OutputPrefixType_TINK,
			idRequirement:    0x01020304,
		},
		{
			name:             "raw_prefix",
			outputPrefixType: tinkpb.OutputPrefixType_RAW,
			idRequirement:    0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantSerialization, err := protoserialization.NewKeySerialization(keyData, tc.outputPrefixType, tc.idRequirement)
			if err != nil {
				t.Fatalf("protoserialization.NewKeySerialization(%v, %v, %d) err = %v, want nil", keyData, tc.outputPrefixType, tc.idRequirement, err)
			}

			gotKey, err := registryConfig.ParseKey(wantSerialization, internalapi.Token{})
			if err != nil {
				t.Fatalf("registryConfig.ParseKey(%v) err = %v, want nil", wantSerialization, err)
			}
			if _, ok := gotKey.(*protoserialization.FallbackProtoKey); !ok {
				t.Fatalf("registryConfig.ParseKey(%v) = %T, want *protoserialization.FallbackProtoKey", wantSerialization, gotKey)
			}

			gotSerialization, err := registryConfig.SerializeKey(gotKey, internalapi.Token{})
			if err != nil {
				t.Fatalf("registryConfig.SerializeKey(%v) err = %v, want nil", gotKey, err)
			}
			if !gotSerialization.Equal(wantSerialization) {
				t.Errorf("registryConfig.SerializeKey(%v) = %v, want %v", gotKey, gotSerialization, wantSerialization)
			}
		})
	}
}

func TestSerializeKeyErrors(t *testing.T) {
	registryConfig := &registryconfig.RegistryConfig{}
	for _, tc := range []struct {
		name string
		key  key.Key
	}{
		{
			name: "unregistered_key_type",
			key:  &stubKey{},
		},
		{
			name: "nil_key",
			key:  nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := registryConfig.SerializeKey(tc.key, internalapi.Token{}); err == nil {
				t.Errorf("registryConfig.SerializeKey(%v) = %v, nil; want error", tc.key, got)
			}
		})
	}
}

func TestParseKeyErrors(t *testing.T) {
	invalidAESGCMKeyData := &tinkpb.KeyData{
		TypeUrl:         "type.googleapis.com/google.crypto.tink.AesGcmKey",
		Value:           []byte("invalid_serialized_aes_gcm_key"),
		KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
	}
	invalidAESGCMSerialization, err := protoserialization.NewKeySerialization(invalidAESGCMKeyData, tinkpb.OutputPrefixType_TINK, 123)
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization(%v, %v, 123) err = %v, want nil", invalidAESGCMKeyData, tinkpb.OutputPrefixType_TINK, err)
	}

	registryConfig := &registryconfig.RegistryConfig{}
	for _, tc := range []struct {
		name          string
		serialization *protoserialization.KeySerialization
	}{
		{
			name:          "nil_key_serialization",
			serialization: nil,
		},
		{
			name:          "invalid_bytes_for_registered_type_url",
			serialization: invalidAESGCMSerialization,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := registryConfig.ParseKey(tc.serialization, internalapi.Token{}); err == nil {
				t.Errorf("registryConfig.ParseKey(%v) = %v, nil; want error", tc.serialization, got)
			}
		})
	}
}

func mustCreateParametersSerialization(t *testing.T, keyTemplate *tinkpb.KeyTemplate) *protoserialization.ParametersSerialization {
	t.Helper()
	ps, err := protoserialization.NewParametersSerialization(keyTemplate)
	if err != nil {
		t.Fatalf("protoserialization.NewParametersSerialization(%v) err = %v, want nil", keyTemplate, err)
	}
	return ps
}

func TestSerializeAndParseParameters(t *testing.T) {
	registryConfig := &registryconfig.RegistryConfig{}
	for _, tc := range []struct {
		name                 string
		variant              aesgcm.Variant
		wantOutputPrefixType tinkpb.OutputPrefixType
	}{
		{
			name:                 "tink_variant",
			variant:              aesgcm.VariantTink,
			wantOutputPrefixType: tinkpb.OutputPrefixType_TINK,
		},
		{
			name:                 "no_prefix_variant",
			variant:              aesgcm.VariantNoPrefix,
			wantOutputPrefixType: tinkpb.OutputPrefixType_RAW,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := aesgcm.ParametersOpts{
				KeySizeInBytes: 32,
				IVSizeInBytes:  12,
				TagSizeInBytes: 16,
				Variant:        tc.variant,
			}
			wantParams, err := aesgcm.NewParameters(opts)
			if err != nil {
				t.Fatalf("aesgcm.NewParameters(%v) err = %v, want nil", opts, err)
			}

			serialized, err := registryConfig.SerializeParameters(wantParams, internalapi.Token{})
			if err != nil {
				t.Fatalf("registryConfig.SerializeParameters(%v) err = %v, want nil", wantParams, err)
			}
			keyTemplate := serialized.KeyTemplate()
			const wantTypeURL = "type.googleapis.com/google.crypto.tink.AesGcmKey"
			if keyTemplate.GetTypeUrl() != wantTypeURL || keyTemplate.GetOutputPrefixType() != tc.wantOutputPrefixType {
				t.Errorf("registryConfig.SerializeParameters(%v).KeyTemplate() = (type URL %q, output prefix type %v), want (%q, %v)", wantParams, keyTemplate.GetTypeUrl(), keyTemplate.GetOutputPrefixType(), wantTypeURL, tc.wantOutputPrefixType)
			}
			gotParams, err := registryConfig.ParseParameters(serialized, internalapi.Token{})
			if err != nil {
				t.Fatalf("registryConfig.ParseParameters(%v) err = %v, want nil", serialized, err)
			}
			if !gotParams.Equal(wantParams) {
				t.Errorf("registryConfig.ParseParameters(%v) = %v, want %v", serialized, gotParams, wantParams)
			}
		})
	}
}

func TestSerializeParametersErrors(t *testing.T) {
	registryConfig := &registryconfig.RegistryConfig{}
	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{
			name:   "unregistered_parameters_type",
			params: &stubParameters{},
		},
		{
			name:   "nil_parameters",
			params: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := registryConfig.SerializeParameters(tc.params, internalapi.Token{}); err == nil {
				t.Errorf("registryConfig.SerializeParameters(%v) = %v, nil; want error", tc.params, got)
			}
		})
	}
}

func TestParseParametersErrors(t *testing.T) {
	registryConfig := &registryconfig.RegistryConfig{}
	for _, tc := range []struct {
		name          string
		serialization *protoserialization.ParametersSerialization
	}{
		{
			name:          "nil_parameters_serialization",
			serialization: nil,
		},
		{
			name:          "zero_parameters_serialization",
			serialization: &protoserialization.ParametersSerialization{},
		},
		{
			name: "unregistered_type_url",
			serialization: mustCreateParametersSerialization(t, &tinkpb.KeyTemplate{
				TypeUrl:          "type.googleapis.com/google.crypto.tink.UnregisteredKey",
				Value:            []byte("unregistered_key_format_bytes"),
				OutputPrefixType: tinkpb.OutputPrefixType_TINK,
			}),
		},
		{
			name: "invalid_bytes_for_registered_type_url",
			serialization: mustCreateParametersSerialization(t, &tinkpb.KeyTemplate{
				TypeUrl:          "type.googleapis.com/google.crypto.tink.AesGcmKey",
				Value:            []byte("invalid_serialized_aes_gcm_key_format"),
				OutputPrefixType: tinkpb.OutputPrefixType_TINK,
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := registryConfig.ParseParameters(tc.serialization, internalapi.Token{}); err == nil {
				t.Errorf("registryConfig.ParseParameters(%v) = %v, nil; want error", tc.serialization, got)
			}
		})
	}
}
