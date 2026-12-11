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

package config_test

import (
	"bytes"
	"reflect"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keytest"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/tink"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

var (
	_ keyset.PrimitivesConfig                    = (*config.Config)(nil)
	_ keyset.KeyGenConfig                        = (*config.Config)(nil)
	_ protokeysetformat.ProtoSerializationConfig = (*config.Config)(nil)
)

const (
	keytestTypeURL = "type.googleapis.com/google.crypto.tink.TestOnlyKey"
	testKeyID      = uint32(0x11223344)
)

var testKeyBytes = []byte{
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
}

func mustNewTestConfig(t *testing.T) *config.Config {
	t.Helper()
	b := internalconfig.NewBuilder()
	token := internalapi.Token{}
	if err := keytest.RegisterPrimitiveConstructor(b, token); err != nil {
		t.Fatalf("keytest.RegisterPrimitiveConstructor() err = %v, want nil", err)
	}
	if err := keytest.AddKeyCreator(b, token); err != nil {
		t.Fatalf("keytest.AddKeyCreator() err = %v, want nil", err)
	}
	if err := keytest.AddKeySerializer(b, token); err != nil {
		t.Fatalf("keytest.AddKeySerializer() err = %v, want nil", err)
	}
	if err := keytest.AddKeyParser(b, token); err != nil {
		t.Fatalf("keytest.AddKeyParser() err = %v, want nil", err)
	}
	if err := keytest.AddParametersSerializer(b, token); err != nil {
		t.Fatalf("keytest.AddParametersSerializer() err = %v, want nil", err)
	}
	if err := keytest.AddParametersParser(b, token); err != nil {
		t.Fatalf("keytest.AddParametersParser() err = %v, want nil", err)
	}
	internalCfg := b.Build()
	return config.New(&internalCfg, token)
}

func mustNewTestParameters(t *testing.T, variant keytest.Variant) *keytest.Parameters {
	t.Helper()
	params, err := keytest.NewParameters(variant)
	if err != nil {
		t.Fatalf("keytest.NewParameters(%v) err = %v, want nil", variant, err)
	}
	return params
}

func mustNewTestKey(t *testing.T, keyID uint32, params *keytest.Parameters) *keytest.Key {
	t.Helper()
	k, err := keytest.NewKey(secretdata.NewBytesFromData(testKeyBytes, insecuresecretdataaccess.Token{}), keyID, params)
	if err != nil {
		t.Fatalf("keytest.NewKey(testKeyBytes, %#x, %v) err = %v, want nil", keyID, params, err)
	}
	return k
}

func mustNewUnregisteredKeyAndParams(t *testing.T) (*keytest.AsymmetricParameters, *keytest.PrivateKey) {
	t.Helper()
	params, err := keytest.NewAsymmetricParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewAsymmetricParameters(VariantTink) err = %v, want nil", err)
	}
	k, err := keytest.NewPrivateKey(secretdata.NewBytesFromData(testKeyBytes, insecuresecretdataaccess.Token{}), testKeyID, params)
	if err != nil {
		t.Fatalf("keytest.NewPrivateKey(testKeyBytes, %#x, %v) err = %v, want nil", testKeyID, params, err)
	}
	return params, k
}

func mustNewTestKeySerialization(t *testing.T, typeURL string) *protoserialization.KeySerialization {
	t.Helper()
	s, err := protoserialization.NewKeySerialization(&tinkpb.KeyData{
		TypeUrl:         typeURL,
		Value:           bytes.Clone(testKeyBytes),
		KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
	}, tinkpb.OutputPrefixType_TINK, testKeyID)
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization() err = %v, want nil", err)
	}
	return s
}

func mustNewTestParamsSerialization(t *testing.T, typeURL string) *protoserialization.ParametersSerialization {
	t.Helper()
	ps, err := protoserialization.NewParametersSerialization(&tinkpb.KeyTemplate{
		TypeUrl:          typeURL,
		OutputPrefixType: tinkpb.OutputPrefixType_TINK,
		Value:            bytes.Clone(testKeyBytes),
	})
	if err != nil {
		t.Fatalf("protoserialization.NewParametersSerialization() err = %v, want nil", err)
	}
	return ps
}

func TestConfigDelegation(t *testing.T) {
	cfg := mustNewTestConfig(t)
	token := internalapi.Token{}
	params := mustNewTestParameters(t, keytest.VariantTink)

	createdKey, err := cfg.KeyFromParameters(params, testKeyID, token)
	if err != nil {
		t.Fatalf("cfg.KeyFromParameters(%v, %#x, token) err = %v, want nil", params, testKeyID, err)
	}
	if !createdKey.Parameters().Equal(params) {
		t.Errorf("createdKey.Parameters() = %v, want %v", createdKey.Parameters(), params)
	}
	if gotID, gotHasID := createdKey.IDRequirement(); gotID != testKeyID || !gotHasID {
		t.Errorf("createdKey.IDRequirement() = (%#x, %v), want (%#x, true)", gotID, gotHasID, testKeyID)
	}

	prim, err := cfg.PrimitiveFromKey(createdKey, reflect.TypeFor[tink.AEAD](), token)
	if err != nil {
		t.Fatalf("cfg.PrimitiveFromKey(%v, tink.AEAD, token) err = %v, want nil", createdKey, err)
	}
	aeadPrim, ok := prim.(tink.AEAD)
	if !ok {
		t.Fatalf("cfg.PrimitiveFromKey(%v, tink.AEAD, token) type = %T, want tink.AEAD", createdKey, prim)
	}
	plaintext := []byte("plaintext")
	associatedData := []byte("aad")
	ct, err := aeadPrim.Encrypt(plaintext, associatedData)
	if err != nil {
		t.Fatalf("aeadPrim.Encrypt(%q, %q) err = %v, want nil", plaintext, associatedData, err)
	}
	pt, err := aeadPrim.Decrypt(ct, associatedData)
	if err != nil {
		t.Fatalf("aeadPrim.Decrypt(ct, %q) err = %v, want nil", associatedData, err)
	}
	if !bytes.Equal(pt, plaintext) {
		t.Errorf("aeadPrim.Decrypt(ct, %q) = %q, want %q", associatedData, pt, plaintext)
	}

	keySer, err := cfg.SerializeKey(createdKey, token)
	if err != nil {
		t.Fatalf("cfg.SerializeKey(%v, token) err = %v, want nil", createdKey, err)
	}
	parsedKey, err := cfg.ParseKey(keySer, token)
	if err != nil {
		t.Fatalf("cfg.ParseKey(%v, token) err = %v, want nil", keySer, err)
	}
	if !parsedKey.Equal(createdKey) {
		t.Errorf("cfg.ParseKey(cfg.SerializeKey(createdKey)) = %v, want %v", parsedKey, createdKey)
	}

	paramsSer, err := cfg.SerializeParameters(params, token)
	if err != nil {
		t.Fatalf("cfg.SerializeParameters(%v, token) err = %v, want nil", params, err)
	}
	parsedParams, err := cfg.ParseParameters(paramsSer, token)
	if err != nil {
		t.Fatalf("cfg.ParseParameters(%v, token) err = %v, want nil", paramsSer, err)
	}
	if !parsedParams.Equal(params) {
		t.Errorf("cfg.ParseParameters(cfg.SerializeParameters(params)) = %v, want %v", parsedParams, params)
	}
}

func TestConfigPrimitiveFromKeyErrors(t *testing.T) {
	cfg := mustNewTestConfig(t)
	token := internalapi.Token{}
	registeredParams := mustNewTestParameters(t, keytest.VariantTink)
	registeredKey := mustNewTestKey(t, testKeyID, registeredParams)
	_, unregisteredKey := mustNewUnregisteredKeyAndParams(t)

	for _, tc := range []struct {
		name          string
		key           key.Key
		primitiveType reflect.Type
	}{
		{name: "unregistered_key", key: unregisteredKey, primitiveType: reflect.TypeFor[tink.AEAD]()},
		{name: "unregistered_primitive", key: registeredKey, primitiveType: reflect.TypeFor[tink.MAC]()},
		{name: "nil_key", key: nil, primitiveType: reflect.TypeFor[tink.AEAD]()},
		{name: "nil_primitive_type", key: registeredKey, primitiveType: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := cfg.PrimitiveFromKey(tc.key, tc.primitiveType, token); err == nil {
				t.Errorf("cfg.PrimitiveFromKey(%v, %v, token) = (%v, nil), want error", tc.key, tc.primitiveType, got)
			}
		})
	}
}

func TestConfigKeyFromParametersErrors(t *testing.T) {
	cfg := mustNewTestConfig(t)
	token := internalapi.Token{}
	unregisteredParams, _ := mustNewUnregisteredKeyAndParams(t)

	for _, tc := range []struct {
		name   string
		params key.Parameters
		keyID  uint32
	}{
		{name: "unregistered_parameters", params: unregisteredParams, keyID: testKeyID},
		{name: "nil_parameters", params: nil, keyID: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := cfg.KeyFromParameters(tc.params, tc.keyID, token); err == nil {
				t.Errorf("cfg.KeyFromParameters(%v, %#x, token) = (%v, nil), want error", tc.params, tc.keyID, got)
			}
		})
	}
}

func TestConfigSerializeKeyErrors(t *testing.T) {
	cfg := mustNewTestConfig(t)
	token := internalapi.Token{}
	_, unregisteredKey := mustNewUnregisteredKeyAndParams(t)

	for _, tc := range []struct {
		name string
		key  key.Key
	}{
		{name: "unregistered_key", key: unregisteredKey},
		{name: "nil_key", key: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := cfg.SerializeKey(tc.key, token); err == nil {
				t.Errorf("cfg.SerializeKey(%v, token) = (%v, nil), want error", tc.key, got)
			}
		})
	}
}

func TestConfigParseKeyErrors(t *testing.T) {
	cfg := mustNewTestConfig(t)
	token := internalapi.Token{}

	for _, tc := range []struct {
		name          string
		serialization *protoserialization.KeySerialization
	}{
		{name: "unknown_type_url", serialization: mustNewTestKeySerialization(t, "type.googleapis.com/unknown.Key")},
		{name: "nil_serialization", serialization: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := cfg.ParseKey(tc.serialization, token); err == nil {
				t.Errorf("cfg.ParseKey(%v, token) = (%v, nil), want error", tc.serialization, got)
			}
		})
	}
}

func TestConfigSerializeParametersErrors(t *testing.T) {
	cfg := mustNewTestConfig(t)
	token := internalapi.Token{}
	unregisteredParams, _ := mustNewUnregisteredKeyAndParams(t)

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "unregistered_parameters", params: unregisteredParams},
		{name: "nil_parameters", params: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := cfg.SerializeParameters(tc.params, token); err == nil {
				t.Errorf("cfg.SerializeParameters(%v, token) = (%v, nil), want error", tc.params, got)
			}
		})
	}
}

func TestConfigParseParametersErrors(t *testing.T) {
	cfg := mustNewTestConfig(t)
	token := internalapi.Token{}

	for _, tc := range []struct {
		name          string
		serialization *protoserialization.ParametersSerialization
	}{
		{name: "unknown_type_url", serialization: mustNewTestParamsSerialization(t, "type.googleapis.com/unknown.Key")},
		{name: "nil_serialization", serialization: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := cfg.ParseParameters(tc.serialization, token); err == nil {
				t.Errorf("cfg.ParseParameters(%v, token) = (%v, nil), want error", tc.serialization, got)
			}
		})
	}
}

func TestConfigNilAndZeroValueErrors(t *testing.T) {
	token := internalapi.Token{}
	params := mustNewTestParameters(t, keytest.VariantTink)
	k := mustNewTestKey(t, testKeyID, params)
	ks := mustNewTestKeySerialization(t, keytestTypeURL)
	ps := mustNewTestParamsSerialization(t, keytestTypeURL)

	for _, tc := range []struct {
		name string
		cfg  *config.Config
	}{
		{name: "nil_receiver", cfg: nil},
		{name: "zero_value", cfg: &config.Config{}},
		{name: "new_nil_internal_config", cfg: config.New(nil, token)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := tc.cfg.PrimitiveFromKey(k, reflect.TypeFor[tink.AEAD](), token); err == nil {
				t.Errorf("(%v).PrimitiveFromKey(%v, tink.AEAD, token) = (%v, nil), want error", tc.cfg, k, got)
			}
			if got, err := tc.cfg.KeyFromParameters(params, testKeyID, token); err == nil {
				t.Errorf("(%v).KeyFromParameters(%v, %#x, token) = (%v, nil), want error", tc.cfg, params, testKeyID, got)
			}
			if got, err := tc.cfg.SerializeKey(k, token); err == nil {
				t.Errorf("(%v).SerializeKey(%v, token) = (%v, nil), want error", tc.cfg, k, got)
			}
			if got, err := tc.cfg.ParseKey(ks, token); err == nil {
				t.Errorf("(%v).ParseKey(%v, token) = (%v, nil), want error", tc.cfg, ks, got)
			}
			if got, err := tc.cfg.SerializeParameters(params, token); err == nil {
				t.Errorf("(%v).SerializeParameters(%v, token) = (%v, nil), want error", tc.cfg, params, got)
			}
			if got, err := tc.cfg.ParseParameters(ps, token); err == nil {
				t.Errorf("(%v).ParseParameters(%v, token) = (%v, nil), want error", tc.cfg, ps, got)
			}
		})
	}
}

func TestConfigKeysetAndProtoKeysetFormatIntegration(t *testing.T) {
	cfg := mustNewTestConfig(t)
	params := mustNewTestParameters(t, keytest.VariantTink)

	handle, err := keyset.NewHandleFromParameters(params, cfg)
	if err != nil {
		t.Fatalf("keyset.NewHandleFromParameters(%v, cfg) err = %v, want nil", params, err)
	}
	serialized, err := protokeysetformat.Serialize(handle, cfg, insecuresecretdataaccess.Token{})
	if err != nil {
		t.Fatalf("protokeysetformat.Serialize(handle, cfg, token) err = %v, want nil", err)
	}
	parsed, err := protokeysetformat.Parse(serialized, cfg, insecuresecretdataaccess.Token{})
	if err != nil {
		t.Fatalf("protokeysetformat.Parse(serialized, cfg, token) err = %v, want nil", err)
	}
	if !parsed.Equal(handle) {
		t.Errorf("protokeysetformat.Parse(protokeysetformat.Serialize(handle)) Equal(handle) = false, want true")
	}

	emptyInternal := internalconfig.NewBuilder().Build()
	emptyCfg := config.New(&emptyInternal, internalapi.Token{})
	if _, err := keyset.NewHandleFromParameters(params, emptyCfg); err == nil {
		t.Errorf("keyset.NewHandleFromParameters(%v, emptyCfg) err = nil, want error", params)
	}
	if _, err := protokeysetformat.Serialize(handle, emptyCfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(handle, emptyCfg, token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(serialized, emptyCfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(serialized, emptyCfg, token) err = nil, want error")
	}
}

func TestConfigConcurrentAccess(t *testing.T) {
	cfg := mustNewTestConfig(t)
	token := internalapi.Token{}
	params := mustNewTestParameters(t, keytest.VariantTink)
	k := mustNewTestKey(t, testKeyID, params)
	keySer, err := cfg.SerializeKey(k, token)
	if err != nil {
		t.Fatalf("cfg.SerializeKey(%v, token) err = %v, want nil", k, err)
	}
	paramsSer, err := cfg.SerializeParameters(params, token)
	if err != nil {
		t.Fatalf("cfg.SerializeParameters(%v, token) err = %v, want nil", params, err)
	}

	const workers = 16
	const iterations = 25
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iterations {
				if _, err := cfg.PrimitiveFromKey(k, reflect.TypeFor[tink.AEAD](), token); err != nil {
					t.Errorf("cfg.PrimitiveFromKey(%v, tink.AEAD, token) err = %v, want nil", k, err)
					return
				}
				if _, err := cfg.KeyFromParameters(params, testKeyID, token); err != nil {
					t.Errorf("cfg.KeyFromParameters(%v, %#x, token) err = %v, want nil", params, testKeyID, err)
					return
				}
				if _, err := cfg.SerializeKey(k, token); err != nil {
					t.Errorf("cfg.SerializeKey(%v, token) err = %v, want nil", k, err)
					return
				}
				if _, err := cfg.ParseKey(keySer, token); err != nil {
					t.Errorf("cfg.ParseKey(%v, token) err = %v, want nil", keySer, err)
					return
				}
				if _, err := cfg.SerializeParameters(params, token); err != nil {
					t.Errorf("cfg.SerializeParameters(%v, token) err = %v, want nil", params, err)
					return
				}
				if _, err := cfg.ParseParameters(paramsSer, token); err != nil {
					t.Errorf("cfg.ParseParameters(%v, token) err = %v, want nil", paramsSer, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
