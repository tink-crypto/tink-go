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

package protokeysetformat_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/internalregistry"
	"github.com/tink-crypto/tink-go/v2/internal/keytest"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/internal/registryconfig"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/mac"
	"github.com/tink-crypto/tink-go/v2/monitoring"
	"github.com/tink-crypto/tink-go/v2/prf"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/testing/fakemonitoring"
	"github.com/tink-crypto/tink-go/v2/tink"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

const (
	testOnlyKeyTypeURL       = "type.googleapis.com/google.crypto.tink.TestOnlyKey"
	testOnlyPublicKeyTypeURL = "type.googleapis.com/google.crypto.tink.TestOnlyPublicKey"
	testRemoteKeyTypeURL     = "type.googleapis.com/google.crypto.tink.TestRemoteKey"
	testUnknownKeyTypeURL    = "type.googleapis.com/google.crypto.tink.TestUnknownMaterialKey"

	// Binary serialization of a Tink Keyset proto with primary_key_id 0x01020304
	// containing a single ENABLED TINK TestOnlyKey (version 0, key_value 0001..0f,
	// key_material_type SYMMETRIC). Matches kHexSerializedTestVectorKeyset in
	// third_party/tink/cc/core/proto_keyset_format_test.cc.
	hexSerializedTestVectorKeyset = "088486880812550a4a0a32747970652e676f6f676c65617069732e636f6d2f676f6f676c" +
		"652e63727970746f2e74696e6b2e546573744f6e6c794b65791212121000010203040506" +
		"0708090a0b0c0d0e0f1801100118848688082001"

	// Binary serialization of an EncryptedKeyset proto containing
	// hexSerializedTestVectorKeyset encrypted with C++ DummyAead("keyset encryption aead")
	// and associated data "associatedData" (prefix "22:14:keyset encryption aeadassociatedData").
	// Matches EncryptedKeysetTestVector in third_party/tink/cc/core/proto_keyset_format_test.cc.
	hexSerializedEncryptedTestVectorKeyset = "12860132323a31343a6b657973657420656e6372797074696f6e20616561646173736f63" +
		"696174656444617461088486880812550a4a0a32747970652e676f6f676c65617069732e" +
		"636f6d2f676f6f676c652e63727970746f2e74696e6b2e546573744f6e6c794b65791212" +
		"1210000102030405060708090a0b0c0d0e0f1801100118848688082001"
)

var (
	testKeyBytes1 = []byte("0123456789abcdef")
	testKeyBytes2 = []byte("fedcba9876543210")
)

type stubProtoSerializationConfig struct {
	serializeKey func(k key.Key) (*protoserialization.KeySerialization, error)
}

var (
	_ protokeysetformat.ProtoSerializationConfig = (*stubProtoSerializationConfig)(nil)
	_ protokeysetformat.ProtoSerializationConfig = (*config.Config)(nil)
	_ protokeysetformat.ProtoSerializationConfig = (*registryconfig.RegistryConfig)(nil)
)

func (c *stubProtoSerializationConfig) SerializeKey(k key.Key, _ internalapi.Token) (*protoserialization.KeySerialization, error) {
	return c.serializeKey(k)
}

func (c *stubProtoSerializationConfig) ParseKey(_ *protoserialization.KeySerialization, _ internalapi.Token) (key.Key, error) {
	return nil, fmt.Errorf("not implemented")
}

func (c *stubProtoSerializationConfig) SerializeParameters(_ key.Parameters, _ internalapi.Token) (*protoserialization.ParametersSerialization, error) {
	return nil, fmt.Errorf("not implemented")
}

func (c *stubProtoSerializationConfig) ParseParameters(_ *protoserialization.ParametersSerialization, _ internalapi.Token) (key.Parameters, error) {
	return nil, fmt.Errorf("not implemented")
}

type funcKeyParser func(*protoserialization.KeySerialization) (key.Key, error)

var _ protoserialization.KeyParser = funcKeyParser(nil)

func (f funcKeyParser) ParseKey(s *protoserialization.KeySerialization) (key.Key, error) {
	return f(s)
}

type funcKeySerializer func(key.Key) (*protoserialization.KeySerialization, error)

var _ protoserialization.KeySerializer = funcKeySerializer(nil)

func (f funcKeySerializer) SerializeKey(k key.Key) (*protoserialization.KeySerialization, error) {
	return f(k)
}

func mustNewTestConfig(t *testing.T) *config.Config {
	t.Helper()
	b := config.NewBuilder()
	if err := keytest.AddKeyParser(b, internalapi.Token{}); err != nil {
		t.Fatalf("keytest.AddKeyParser() err = %v, want nil", err)
	}
	if err := keytest.AddKeySerializer(b, internalapi.Token{}); err != nil {
		t.Fatalf("keytest.AddKeySerializer() err = %v, want nil", err)
	}
	if err := keytest.AddPublicKeyParser(b, internalapi.Token{}); err != nil {
		t.Fatalf("keytest.AddPublicKeyParser() err = %v, want nil", err)
	}
	if err := keytest.AddPublicKeySerializer(b, internalapi.Token{}); err != nil {
		t.Fatalf("keytest.AddPublicKeySerializer() err = %v, want nil", err)
	}
	if err := keytest.AddPrivateKeyParser(b, internalapi.Token{}); err != nil {
		t.Fatalf("keytest.AddPrivateKeyParser() err = %v, want nil", err)
	}
	if err := keytest.AddPrivateKeySerializer(b, internalapi.Token{}); err != nil {
		t.Fatalf("keytest.AddPrivateKeySerializer() err = %v, want nil", err)
	}
	if err := keytest.RegisterPrimitiveConstructor(b, internalapi.Token{}); err != nil {
		t.Fatalf("keytest.RegisterPrimitiveConstructor() err = %v, want nil", err)
	}
	cfg := b.Build()
	return &cfg
}

func mustNewSingleKeyHandle(t *testing.T) *keyset.Handle {
	t.Helper()
	k := mustNewTestKey(t, keytest.VariantTink, testKeyBytes1, 0x11223344)
	km := keyset.NewManager()
	if _, err := km.AddKeyWithOpts(k, internalapi.Token{}, keyset.WithFixedID(0x11223344), keyset.WithStatus(keyset.Enabled), keyset.AsPrimary()); err != nil {
		t.Fatalf("km.AddKeyWithOpts() err = %v, want nil", err)
	}
	h, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	return h
}

func mustNewMultiKeyHandle(t *testing.T, annotations map[string]string) *keyset.Handle {
	t.Helper()
	k1 := mustNewTestKey(t, keytest.VariantTink, testKeyBytes1, 101)
	k2 := mustNewTestKey(t, keytest.VariantTink, testKeyBytes2, 202)
	k3 := mustNewTestKey(t, keytest.VariantNoPrefix, testKeyBytes1, 0)
	k4 := mustNewTestKey(t, keytest.VariantCrunchy, testKeyBytes2, 404)

	km := keyset.NewManager()
	if _, err := km.AddKeyWithOpts(k1, internalapi.Token{}, keyset.WithFixedID(101), keyset.WithStatus(keyset.Disabled)); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k1) err = %v, want nil", err)
	}
	if _, err := km.AddKeyWithOpts(k2, internalapi.Token{}, keyset.WithFixedID(202), keyset.WithStatus(keyset.Enabled), keyset.AsPrimary()); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k2) err = %v, want nil", err)
	}
	if _, err := km.AddKeyWithOpts(k3, internalapi.Token{}, keyset.WithFixedID(303), keyset.WithStatus(keyset.Enabled)); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k3) err = %v, want nil", err)
	}
	if _, err := km.AddKeyWithOpts(k4, internalapi.Token{}, keyset.WithFixedID(404), keyset.WithStatus(keyset.Destroyed)); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k4) err = %v, want nil", err)
	}
	if annotations != nil {
		if err := km.SetAnnotations(annotations); err != nil {
			t.Fatalf("km.SetAnnotations() err = %v, want nil", err)
		}
	}
	h, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	return h
}

func mustMarshalKeyset(t *testing.T, ks *tinkpb.Keyset) []byte {
	t.Helper()
	b, err := proto.Marshal(ks)
	if err != nil {
		t.Fatalf("proto.Marshal(%v) err = %v, want nil", ks, err)
	}
	return b
}

func mustNewTestKey(t *testing.T, variant keytest.Variant, keyBytes []byte, idRequirement uint32) *keytest.Key {
	t.Helper()
	params, err := keytest.NewParameters(variant)
	if err != nil {
		t.Fatalf("keytest.NewParameters(%v) err = %v, want nil", variant, err)
	}
	k, err := keytest.NewKey(secretdata.NewBytesFromData(keyBytes, insecuresecretdataaccess.Token{}), idRequirement, params)
	if err != nil {
		t.Fatalf("keytest.NewKey() err = %v, want nil", err)
	}
	return k
}

func mustSetupFakeMonitoring(t *testing.T) *fakemonitoring.Client {
	t.Helper()
	t.Cleanup(func() { internalregistry.ClearMonitoringClient() })
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}
	return fakeClient
}

func TestKeysetInfo(t *testing.T) {
	fakeClient := mustSetupFakeMonitoring(t)

	k1 := mustNewTestKey(t, keytest.VariantTink, []byte("0123456789abcdef"), 101)
	k2 := mustNewTestKey(t, keytest.VariantNoPrefix, []byte("fedcba9876543210"), 0)
	k3 := mustNewTestKey(t, keytest.VariantCrunchy, []byte("abcdef0123456789"), 303)

	km := keyset.NewManager()
	if _, err := km.AddKeyWithOpts(k1, internalapi.Token{}, keyset.WithFixedID(101), keyset.WithStatus(keyset.Enabled), keyset.AsPrimary()); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k1) err = %v, want nil", err)
	}
	if _, err := km.AddKeyWithOpts(k2, internalapi.Token{}, keyset.WithFixedID(202), keyset.WithStatus(keyset.Disabled)); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k2) err = %v, want nil", err)
	}
	if _, err := km.AddKeyWithOpts(k3, internalapi.Token{}, keyset.WithFixedID(303), keyset.WithStatus(keyset.Destroyed)); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k3) err = %v, want nil", err)
	}
	if err := km.SetAnnotations(map[string]string{"env": "test"}); err != nil {
		t.Fatalf("km.SetAnnotations() err = %v, want nil", err)
	}
	h, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}

	s1, err := protoserialization.NewKeySerialization(&tinkpb.KeyData{TypeUrl: "type.googleapis.com/test.Key1"}, tinkpb.OutputPrefixType_TINK, 101)
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization(s1) err = %v, want nil", err)
	}
	s2, err := protoserialization.NewKeySerialization(&tinkpb.KeyData{TypeUrl: "type.googleapis.com/test.Key2"}, tinkpb.OutputPrefixType_RAW, 0)
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization(s2) err = %v, want nil", err)
	}
	s3, err := protoserialization.NewKeySerialization(&tinkpb.KeyData{TypeUrl: "type.googleapis.com/test.Key3"}, tinkpb.OutputPrefixType_LEGACY, 303)
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization(s3) err = %v, want nil", err)
	}

	cfg := &stubProtoSerializationConfig{
		serializeKey: func(k key.Key) (*protoserialization.KeySerialization, error) {
			switch {
			case k.Equal(k1):
				return s1, nil
			case k.Equal(k2):
				return s2, nil
			case k.Equal(k3):
				return s3, nil
			default:
				return nil, fmt.Errorf("unexpected key: %v", k)
			}
		},
	}

	got, err := protokeysetformat.KeysetInfo(h, cfg)
	if err != nil {
		t.Fatalf("protokeysetformat.KeysetInfo() err = %v, want nil", err)
	}
	want := &tinkpb.KeysetInfo{
		PrimaryKeyId: 101,
		KeyInfo: []*tinkpb.KeysetInfo_KeyInfo{
			{
				TypeUrl:          "type.googleapis.com/test.Key1",
				Status:           tinkpb.KeyStatusType_ENABLED,
				KeyId:            101,
				OutputPrefixType: tinkpb.OutputPrefixType_TINK,
			},
			{
				TypeUrl:          "type.googleapis.com/test.Key2",
				Status:           tinkpb.KeyStatusType_DISABLED,
				KeyId:            202,
				OutputPrefixType: tinkpb.OutputPrefixType_RAW,
			},
			{
				TypeUrl:          "type.googleapis.com/test.Key3",
				Status:           tinkpb.KeyStatusType_DESTROYED,
				KeyId:            303,
				OutputPrefixType: tinkpb.OutputPrefixType_LEGACY,
			},
		},
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("protokeysetformat.KeysetInfo() diff (-want +got):\n%s", diff)
	}
	if gotExports := len(fakeClient.KeyExportsLogs()); gotExports != 0 {
		t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want 0", gotExports)
	}
}

func TestKeysetInfo_Failure(t *testing.T) {
	k := mustNewTestKey(t, keytest.VariantTink, []byte("0123456789abcdef"), 101)
	km := keyset.NewManager()
	if _, err := km.AddKeyWithOpts(k, internalapi.Token{}, keyset.WithFixedID(101), keyset.WithStatus(keyset.Enabled), keyset.AsPrimary()); err != nil {
		t.Fatalf("km.AddKeyWithOpts() err = %v, want nil", err)
	}
	h, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	s, err := protoserialization.NewKeySerialization(&tinkpb.KeyData{TypeUrl: "type.googleapis.com/test.Key"}, tinkpb.OutputPrefixType_TINK, 101)
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization() err = %v, want nil", err)
	}

	validCfg := &stubProtoSerializationConfig{
		serializeKey: func(key.Key) (*protoserialization.KeySerialization, error) { return s, nil },
	}
	errorCfg := &stubProtoSerializationConfig{
		serializeKey: func(key.Key) (*protoserialization.KeySerialization, error) {
			return nil, fmt.Errorf("serialize failed")
		},
	}
	nilSerializationCfg := &stubProtoSerializationConfig{
		serializeKey: func(key.Key) (*protoserialization.KeySerialization, error) { return nil, nil },
	}

	tests := []struct {
		name   string
		handle *keyset.Handle
		cfg    protokeysetformat.ProtoSerializationConfig
	}{
		{name: "nil_handle", handle: nil, cfg: validCfg},
		{name: "empty_handle", handle: &keyset.Handle{}, cfg: validCfg},
		{name: "nil_config", handle: h, cfg: nil},
		{name: "serialize_key_error", handle: h, cfg: errorCfg},
		{name: "nil_key_serialization", handle: h, cfg: nilSerializationCfg},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := protokeysetformat.KeysetInfo(tc.handle, tc.cfg); err == nil {
				t.Errorf("protokeysetformat.KeysetInfo(%s) err = nil, want error", tc.name)
			}
		})
	}
}

func TestParse(t *testing.T) {
	cfg := mustNewTestConfig(t)
	singleHandle := mustNewSingleKeyHandle(t)
	multiHandle := mustNewMultiKeyHandle(t, nil)

	for _, tc := range []struct {
		name   string
		handle *keyset.Handle
	}{
		{name: "single_key", handle: singleHandle},
		{name: "multi_key", handle: multiHandle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			if err := insecurecleartextkeyset.Write(tc.handle, keyset.NewBinaryWriter(buf)); err != nil {
				t.Fatalf("insecurecleartextkeyset.Write(%s) err = %v, want nil", tc.name, err)
			}
			gotHandle, err := protokeysetformat.Parse(buf.Bytes(), cfg, insecuresecretdataaccess.Token{})
			if err != nil {
				t.Fatalf("protokeysetformat.Parse(%s) err = %v, want nil", tc.name, err)
			}
			if !gotHandle.Equal(tc.handle) {
				t.Errorf("gotHandle.Equal(%s) = false, want true", tc.name)
			}

			origAEAD, err := aead.NewWithConfig(tc.handle, cfg)
			if err != nil {
				t.Fatalf("aead.NewWithConfig(tc.handle) err = %v, want nil", err)
			}
			parsedAEAD, err := aead.NewWithConfig(gotHandle, cfg)
			if err != nil {
				t.Fatalf("aead.NewWithConfig(gotHandle) err = %v, want nil", err)
			}
			pt, ad := []byte("plaintext"), []byte("ad")
			ct, err := origAEAD.Encrypt(pt, ad)
			if err != nil {
				t.Fatalf("origAEAD.Encrypt() err = %v, want nil", err)
			}
			gotPT, err := parsedAEAD.Decrypt(ct, ad)
			if err != nil || !bytes.Equal(gotPT, pt) {
				t.Errorf("parsedAEAD.Decrypt(%x, %q) = (%q, %v), want (%q, nil)", ct, ad, gotPT, err, pt)
			}
		})
	}
}

func TestParse_TestVector(t *testing.T) {
	cfg := mustNewTestConfig(t)
	serialized, err := hex.DecodeString(hexSerializedTestVectorKeyset)
	if err != nil {
		t.Fatalf("hex.DecodeString() err = %v, want nil", err)
	}
	gotHandle, err := protokeysetformat.Parse(serialized, cfg, insecuresecretdataaccess.Token{})
	if err != nil {
		t.Fatalf("protokeysetformat.Parse() err = %v, want nil", err)
	}

	k := mustNewTestKey(t, keytest.VariantTink, []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	}, 0x01020304)
	km := keyset.NewManager()
	if _, err := km.AddKeyWithOpts(k, internalapi.Token{}, keyset.WithFixedID(0x01020304), keyset.WithStatus(keyset.Enabled), keyset.AsPrimary()); err != nil {
		t.Fatalf("km.AddKeyWithOpts() err = %v, want nil", err)
	}
	wantHandle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}

	if !gotHandle.Equal(wantHandle) {
		t.Errorf("gotHandle.Equal(wantHandle) = false, want true")
	}

	wantAEAD, err := aead.NewWithConfig(wantHandle, cfg)
	if err != nil {
		t.Fatalf("aead.NewWithConfig(wantHandle) err = %v, want nil", err)
	}
	gotAEAD, err := aead.NewWithConfig(gotHandle, cfg)
	if err != nil {
		t.Fatalf("aead.NewWithConfig(gotHandle) err = %v, want nil", err)
	}
	pt, ad := []byte("plaintext"), []byte("ad")
	ct, err := wantAEAD.Encrypt(pt, ad)
	if err != nil {
		t.Fatalf("wantAEAD.Encrypt() err = %v, want nil", err)
	}
	gotPT, err := gotAEAD.Decrypt(ct, ad)
	if err != nil || !bytes.Equal(gotPT, pt) {
		t.Errorf("gotAEAD.Decrypt(%x, %q) = (%q, %v), want (%q, nil)", ct, ad, gotPT, err, pt)
	}
}

func TestParse_WithAnnotations(t *testing.T) {
	cfg := mustNewTestConfig(t)
	handle := mustNewSingleKeyHandle(t)
	buf := &bytes.Buffer{}
	if err := insecurecleartextkeyset.Write(handle, keyset.NewBinaryWriter(buf)); err != nil {
		t.Fatalf("insecurecleartextkeyset.Write() err = %v, want nil", err)
	}

	annotations := map[string]string{"env": "test"}
	parsed, err := protokeysetformat.Parse(buf.Bytes(), cfg, insecuresecretdataaccess.Token{}, keyset.WithAnnotations(annotations))
	if err != nil {
		t.Fatalf("protokeysetformat.Parse(WithAnnotations) err = %v, want nil", err)
	}
	if diff := cmp.Diff(annotations, parsed.Annotations(internalapi.Token{})); diff != "" {
		t.Errorf("parsed.Annotations() diff (-want +got):\n%s", diff)
	}
}

func TestParse_InvalidOptions(t *testing.T) {
	cfg := mustNewTestConfig(t)
	handle := mustNewSingleKeyHandle(t)
	buf := &bytes.Buffer{}
	if err := insecurecleartextkeyset.Write(handle, keyset.NewBinaryWriter(buf)); err != nil {
		t.Fatalf("insecurecleartextkeyset.Write() err = %v, want nil", err)
	}
	serialized := buf.Bytes()

	opt := keyset.WithAnnotations(map[string]string{"env": "test"})
	tests := []struct {
		name string
		opts []keyset.Option
	}{
		{
			name: "duplicate_annotations",
			opts: []keyset.Option{opt, opt},
		},
		{
			name: "nil_option",
			opts: []keyset.Option{nil},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := protokeysetformat.Parse(serialized, cfg, insecuresecretdataaccess.Token{}, tc.opts...); err == nil {
				t.Errorf("protokeysetformat.Parse(%s) err = nil, want error", tc.name)
			}
		})
	}
}

func TestParse_InvalidConfig(t *testing.T) {
	handle := mustNewSingleKeyHandle(t)
	buf := &bytes.Buffer{}
	if err := insecurecleartextkeyset.Write(handle, keyset.NewBinaryWriter(buf)); err != nil {
		t.Fatalf("insecurecleartextkeyset.Write() err = %v, want nil", err)
	}
	serialized := buf.Bytes()

	emptyCfg := config.NewBuilder().Build()
	errBuilder := config.NewBuilder()
	if err := config.AddKeyParser(errBuilder, testOnlyKeyTypeURL, funcKeyParser(func(*protoserialization.KeySerialization) (key.Key, error) {
		return nil, errors.New("parse failure")
	}), internalapi.Token{}); err != nil {
		t.Fatalf("config.AddKeyParser() err = %v, want nil", err)
	}
	errCfg := errBuilder.Build()

	tests := []struct {
		name string
		cfg  protokeysetformat.ProtoSerializationConfig
	}{
		{
			name: "nil_config",
			cfg:  nil,
		},
		{
			name: "unregistered_key_type",
			cfg:  &emptyCfg,
		},
		{
			name: "parser_error",
			cfg:  &errCfg,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := protokeysetformat.Parse(serialized, tc.cfg, insecuresecretdataaccess.Token{}); err == nil {
				t.Errorf("protokeysetformat.Parse(%s) err = nil, want error", tc.name)
			}
		})
	}
}

func TestParse_InvalidKeyset(t *testing.T) {
	cfg := mustNewTestConfig(t)
	k := mustNewTestKey(t, keytest.VariantTink, testKeyBytes1, 1)
	ks, err := cfg.SerializeKey(k, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.SerializeKey() err = %v, want nil", err)
	}
	kd := ks.KeyData()

	tests := []struct {
		name string
		data []byte
	}{
		{name: "nil_bytes", data: nil},
		{name: "empty_bytes", data: []byte{}},
		{name: "invalid_proto", data: []byte{0xff, 0xff, 0xff}},
		{name: "duplicate_key_ids", data: mustMarshalKeyset(t, &tinkpb.Keyset{PrimaryKeyId: 1, Key: []*tinkpb.Keyset_Key{
			{KeyData: kd, Status: tinkpb.KeyStatusType_ENABLED, KeyId: 1, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
			{KeyData: kd, Status: tinkpb.KeyStatusType_ENABLED, KeyId: 1, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
		}})},
		{name: "missing_primary", data: mustMarshalKeyset(t, &tinkpb.Keyset{PrimaryKeyId: 9, Key: []*tinkpb.Keyset_Key{
			{KeyData: kd, Status: tinkpb.KeyStatusType_ENABLED, KeyId: 1, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
		}})},
		{name: "disabled_primary", data: mustMarshalKeyset(t, &tinkpb.Keyset{PrimaryKeyId: 1, Key: []*tinkpb.Keyset_Key{
			{KeyData: kd, Status: tinkpb.KeyStatusType_DISABLED, KeyId: 1, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
			{KeyData: kd, Status: tinkpb.KeyStatusType_ENABLED, KeyId: 2, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
		}})},
		{name: "destroyed_primary", data: mustMarshalKeyset(t, &tinkpb.Keyset{PrimaryKeyId: 1, Key: []*tinkpb.Keyset_Key{
			{KeyData: kd, Status: tinkpb.KeyStatusType_DESTROYED, KeyId: 1, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
			{KeyData: kd, Status: tinkpb.KeyStatusType_ENABLED, KeyId: 2, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
		}})},
		{name: "nil_key_data", data: mustMarshalKeyset(t, &tinkpb.Keyset{PrimaryKeyId: 1, Key: []*tinkpb.Keyset_Key{
			{Status: tinkpb.KeyStatusType_ENABLED, KeyId: 1, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
		}})},
		{name: "unknown_prefix", data: mustMarshalKeyset(t, &tinkpb.Keyset{PrimaryKeyId: 1, Key: []*tinkpb.Keyset_Key{
			{KeyData: kd, Status: tinkpb.KeyStatusType_ENABLED, KeyId: 1, OutputPrefixType: tinkpb.OutputPrefixType_UNKNOWN_PREFIX},
		}})},
		{name: "unknown_status", data: mustMarshalKeyset(t, &tinkpb.Keyset{PrimaryKeyId: 1, Key: []*tinkpb.Keyset_Key{
			{KeyData: kd, Status: tinkpb.KeyStatusType_UNKNOWN_STATUS, KeyId: 1, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
		}})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := protokeysetformat.Parse(tc.data, cfg, insecuresecretdataaccess.Token{}); err == nil {
				t.Errorf("protokeysetformat.Parse(%s) err = nil, want error", tc.name)
			}
		})
	}
}

func TestParse_InvalidParsedKey(t *testing.T) {
	cfg := mustNewTestConfig(t)
	k := mustNewTestKey(t, keytest.VariantTink, testKeyBytes1, 10)
	ks, err := cfg.SerializeKey(k, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.SerializeKey() err = %v, want nil", err)
	}
	tinkKS := mustMarshalKeyset(t, &tinkpb.Keyset{PrimaryKeyId: 10, Key: []*tinkpb.Keyset_Key{
		{KeyData: ks.KeyData(), Status: tinkpb.KeyStatusType_ENABLED, KeyId: 10, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
	}})
	wrongIDKey := mustNewTestKey(t, keytest.VariantTink, testKeyBytes1, 99)

	tests := []struct {
		name   string
		parser protoserialization.KeyParser
	}{
		{
			name:   "nil_key",
			parser: funcKeyParser(func(*protoserialization.KeySerialization) (key.Key, error) { return nil, nil }),
		},
		{
			name:   "wrong_id_requirement",
			parser: funcKeyParser(func(*protoserialization.KeySerialization) (key.Key, error) { return wrongIDKey, nil }),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := config.NewBuilder()
			if err := config.AddKeyParser(b, testOnlyKeyTypeURL, tc.parser, internalapi.Token{}); err != nil {
				t.Fatalf("config.AddKeyParser() err = %v, want nil", err)
			}
			badCfg := b.Build()
			if _, err := protokeysetformat.Parse(tinkKS, &badCfg, insecuresecretdataaccess.Token{}); err == nil {
				t.Errorf("protokeysetformat.Parse(%s) err = nil, want error", tc.name)
			}
		})
	}
}

func TestSerialize_RoundTripAndWireCompatibility(t *testing.T) {
	cfg := mustNewTestConfig(t)
	singleHandle := mustNewSingleKeyHandle(t)
	multiHandle := mustNewMultiKeyHandle(t, nil)

	for _, tc := range []struct {
		name   string
		handle *keyset.Handle
	}{
		{name: "single_key", handle: singleHandle},
		{name: "multi_key", handle: multiHandle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serialized, err := protokeysetformat.Serialize(tc.handle, cfg, insecuresecretdataaccess.Token{})
			if err != nil {
				t.Fatalf("protokeysetformat.Serialize(%s) err = %v, want nil", tc.name, err)
			}
			gotHandle, err := protokeysetformat.Parse(serialized, cfg, insecuresecretdataaccess.Token{})
			if err != nil {
				t.Fatalf("protokeysetformat.Parse(%s) err = %v, want nil", tc.name, err)
			}
			if !gotHandle.Equal(tc.handle) {
				t.Errorf("gotHandle.Equal(%s) = false, want true", tc.name)
			}
			readByLegacy, err := insecurecleartextkeyset.Read(keyset.NewBinaryReader(bytes.NewReader(serialized)))
			if err != nil {
				t.Fatalf("insecurecleartextkeyset.Read(%s) err = %v, want nil", tc.name, err)
			}
			if !readByLegacy.Equal(tc.handle) {
				t.Errorf("readByLegacy.Equal(%s) = false, want true", tc.name)
			}
		})
	}
}

func TestSerialize_TestVector(t *testing.T) {
	cfg := mustNewTestConfig(t)
	k := mustNewTestKey(t, keytest.VariantTink, []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	}, 0x01020304)
	km := keyset.NewManager()
	if _, err := km.AddKeyWithOpts(k, internalapi.Token{}, keyset.WithFixedID(0x01020304), keyset.WithStatus(keyset.Enabled), keyset.AsPrimary()); err != nil {
		t.Fatalf("km.AddKeyWithOpts() err = %v, want nil", err)
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}

	got, err := protokeysetformat.Serialize(handle, cfg, insecuresecretdataaccess.Token{})
	if err != nil {
		t.Fatalf("protokeysetformat.Serialize() err = %v, want nil", err)
	}
	wantBytes, err := hex.DecodeString(hexSerializedTestVectorKeyset)
	if err != nil {
		t.Fatalf("hex.DecodeString() err = %v, want nil", err)
	}
	if diff := cmp.Diff(wantBytes, got); diff != "" {
		t.Errorf("protokeysetformat.Serialize() diff (-want +got):\n%s", diff)
	}
}

func TestSerialize_Monitoring(t *testing.T) {
	fakeClient := mustSetupFakeMonitoring(t)

	cfg := mustNewTestConfig(t)
	k1 := mustNewTestKey(t, keytest.VariantTink, testKeyBytes1, 101)
	k2 := mustNewTestKey(t, keytest.VariantTink, testKeyBytes2, 202)
	k3 := mustNewTestKey(t, keytest.VariantNoPrefix, testKeyBytes1, 0)
	k4 := mustNewTestKey(t, keytest.VariantCrunchy, testKeyBytes2, 404)
	annotations := map[string]string{"env": "test"}

	km := keyset.NewManager()
	if _, err := km.AddKeyWithOpts(k1, internalapi.Token{}, keyset.WithFixedID(101), keyset.WithStatus(keyset.Disabled)); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k1) err = %v, want nil", err)
	}
	if _, err := km.AddKeyWithOpts(k2, internalapi.Token{}, keyset.WithFixedID(202), keyset.WithStatus(keyset.Enabled), keyset.AsPrimary()); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k2) err = %v, want nil", err)
	}
	if _, err := km.AddKeyWithOpts(k3, internalapi.Token{}, keyset.WithFixedID(303), keyset.WithStatus(keyset.Enabled)); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k3) err = %v, want nil", err)
	}
	if _, err := km.AddKeyWithOpts(k4, internalapi.Token{}, keyset.WithFixedID(404), keyset.WithStatus(keyset.Destroyed)); err != nil {
		t.Fatalf("km.AddKeyWithOpts(k4) err = %v, want nil", err)
	}
	if err := km.SetAnnotations(annotations); err != nil {
		t.Fatalf("km.SetAnnotations() err = %v, want nil", err)
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}

	if _, err := protokeysetformat.Serialize(handle, cfg, insecuresecretdataaccess.Token{}); err != nil {
		t.Fatalf("protokeysetformat.Serialize() err = %v, want nil", err)
	}

	wantCtx := &monitoring.Context{
		Primitive:   "keyset_handle",
		APIFunction: "get_key",
		KeysetInfo: &monitoring.KeysetInfo{
			Annotations:  annotations,
			PrimaryKeyID: 202,
			Entries: []*monitoring.Entry{
				{KeyID: 101, Status: monitoring.Disabled, Key: k1},
				{KeyID: 202, Status: monitoring.Enabled, Key: k2},
				{KeyID: 303, Status: monitoring.Enabled, Key: k3},
				{KeyID: 404, Status: monitoring.Destroyed, Key: k4},
			},
		},
	}
	wantLogs := []*fakemonitoring.LogKeyExport{
		{KeyID: 101, Context: wantCtx},
		{KeyID: 202, Context: wantCtx},
		{KeyID: 303, Context: wantCtx},
		{KeyID: 404, Context: wantCtx},
	}
	if diff := cmp.Diff(wantLogs, fakeClient.KeyExportsLogs()); diff != "" {
		t.Errorf("Serialize() KeyExportsLogs diff (-want +got):\n%s", diff)
	}
}

func TestSerialize_Errors(t *testing.T) {
	cfg := mustNewTestConfig(t)
	handle := mustNewSingleKeyHandle(t)
	emptyCfg := config.NewBuilder().Build()

	for _, tc := range []struct {
		name   string
		handle *keyset.Handle
		cfg    protokeysetformat.ProtoSerializationConfig
	}{
		{name: "unregistered_key_type", handle: handle, cfg: &emptyCfg},
		{name: "nil_config", handle: handle, cfg: nil},
		{name: "nil_handle", handle: nil, cfg: cfg},
		{name: "empty_handle", handle: &keyset.Handle{}, cfg: cfg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := protokeysetformat.Serialize(tc.handle, tc.cfg, insecuresecretdataaccess.Token{}); err == nil {
				t.Errorf("protokeysetformat.Serialize(%s) err = nil, want error", tc.name)
			}
		})
	}

	k := mustNewTestKey(t, keytest.VariantTink, testKeyBytes1, 0x11223344)
	ks, err := cfg.SerializeKey(k, internalapi.Token{})
	if err != nil {
		t.Fatalf("cfg.SerializeKey() err = %v, want nil", err)
	}
	kd := ks.KeyData()

	nilKD, err := protoserialization.NewKeySerialization(nil, tinkpb.OutputPrefixType_TINK, 0x11223344)
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization(nilKD) err = %v, want nil", err)
	}
	unknownPrefix, err := protoserialization.NewKeySerialization(kd, tinkpb.OutputPrefixType_UNKNOWN_PREFIX, 0x11223344)
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization(unknownPrefix) err = %v, want nil", err)
	}
	for _, tc := range []struct {
		name       string
		serializer protoserialization.KeySerializer
	}{
		{name: "serialize_key_error", serializer: funcKeySerializer(func(key.Key) (*protoserialization.KeySerialization, error) {
			return nil, errors.New("serialize failure")
		})},
		{name: "nil_key_data", serializer: funcKeySerializer(func(key.Key) (*protoserialization.KeySerialization, error) { return nilKD, nil })},
		{name: "unknown_prefix", serializer: funcKeySerializer(func(key.Key) (*protoserialization.KeySerialization, error) { return unknownPrefix, nil })},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := config.NewBuilder()
			if err := config.AddKeySerializer[*keytest.Key](b, tc.serializer, internalapi.Token{}); err != nil {
				t.Fatalf("config.AddKeySerializer() err = %v, want nil", err)
			}
			badCfg := b.Build()
			if _, err := protokeysetformat.Serialize(handle, &badCfg, insecuresecretdataaccess.Token{}); err == nil {
				t.Errorf("protokeysetformat.Serialize(%s) err = nil, want error", tc.name)
			}
		})
	}
}

func mustNewAsymmetricKeysetPair(t *testing.T) (privHandle, pubHandle *keyset.Handle) {
	t.Helper()
	tinkParams, err := keytest.NewAsymmetricParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewAsymmetricParameters(VariantTink) err = %v, want nil", err)
	}
	rawParams, err := keytest.NewAsymmetricParameters(keytest.VariantNoPrefix)
	if err != nil {
		t.Fatalf("keytest.NewAsymmetricParameters(VariantNoPrefix) err = %v, want nil", err)
	}
	privTink, err := keytest.NewPrivateKey(secretdata.NewBytesFromData(testKeyBytes1, insecuresecretdataaccess.Token{}), 501, tinkParams)
	if err != nil {
		t.Fatalf("keytest.NewPrivateKey(privTink) err = %v, want nil", err)
	}
	privRaw, err := keytest.NewPrivateKey(secretdata.NewBytesFromData(testKeyBytes2, insecuresecretdataaccess.Token{}), 0, rawParams)
	if err != nil {
		t.Fatalf("keytest.NewPrivateKey(privRaw) err = %v, want nil", err)
	}
	km := keyset.NewManager()
	if _, err := km.AddKeyWithOpts(privTink, internalapi.Token{}, keyset.WithFixedID(501), keyset.WithStatus(keyset.Enabled), keyset.AsPrimary()); err != nil {
		t.Fatalf("km.AddKeyWithOpts(privTink) err = %v, want nil", err)
	}
	if _, err := km.AddKeyWithOpts(privRaw, internalapi.Token{}, keyset.WithFixedID(502), keyset.WithStatus(keyset.Disabled)); err != nil {
		t.Fatalf("km.AddKeyWithOpts(privRaw) err = %v, want nil", err)
	}
	privHandle, err = km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	pubHandle, err = privHandle.Public()
	if err != nil {
		t.Fatalf("privHandle.Public() err = %v, want nil", err)
	}
	return privHandle, pubHandle
}

func mustNewMaterialTypeOverrideConfig(t *testing.T, base *config.Config, typeURL string, materialType tinkpb.KeyData_KeyMaterialType) *config.Config {
	t.Helper()
	b := config.NewBuilder()
	ser := funcKeySerializer(func(k key.Key) (*protoserialization.KeySerialization, error) {
		ks, err := base.SerializeKey(k, internalapi.Token{})
		if err != nil {
			return nil, err
		}
		idReq, _ := ks.IDRequirement()
		kd := &tinkpb.KeyData{
			TypeUrl:         typeURL,
			Value:           ks.KeyData().GetValue(),
			KeyMaterialType: materialType,
		}
		return protoserialization.NewKeySerialization(kd, ks.OutputPrefixType(), idReq)
	})
	if err := config.AddKeySerializer[*keytest.PublicKey](b, ser, internalapi.Token{}); err != nil {
		t.Fatalf("config.AddKeySerializer() err = %v, want nil", err)
	}
	par := funcKeyParser(func(s *protoserialization.KeySerialization) (key.Key, error) {
		idReq, _ := s.IDRequirement()
		kd := &tinkpb.KeyData{
			TypeUrl:         testOnlyPublicKeyTypeURL,
			Value:           s.KeyData().GetValue(),
			KeyMaterialType: tinkpb.KeyData_ASYMMETRIC_PUBLIC,
		}
		pubKS, err := protoserialization.NewKeySerialization(kd, s.OutputPrefixType(), idReq)
		if err != nil {
			return nil, err
		}
		return base.ParseKey(pubKS, internalapi.Token{})
	})
	if err := config.AddKeyParser(b, typeURL, par, internalapi.Token{}); err != nil {
		t.Fatalf("config.AddKeyParser() err = %v, want nil", err)
	}
	cfg := b.Build()
	return &cfg
}

func TestSerializeAndParseWithoutSecret_AllowedKeyMaterial(t *testing.T) {
	cfg := mustNewTestConfig(t)
	_, pubHandle := mustNewAsymmetricKeysetPair(t)
	remoteCfg := mustNewMaterialTypeOverrideConfig(t, cfg, testRemoteKeyTypeURL, tinkpb.KeyData_REMOTE)

	for _, tc := range []struct {
		name   string
		handle *keyset.Handle
		cfg    *config.Config
	}{
		{name: "asymmetric_public", handle: pubHandle, cfg: cfg},
		{name: "remote", handle: pubHandle, cfg: remoteCfg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serialized, err := protokeysetformat.SerializeWithoutSecret(tc.handle, tc.cfg)
			if err != nil {
				t.Fatalf("protokeysetformat.SerializeWithoutSecret(%s) err = %v, want nil", tc.name, err)
			}
			gotHandle, err := protokeysetformat.ParseWithoutSecret(serialized, tc.cfg)
			if err != nil {
				t.Fatalf("protokeysetformat.ParseWithoutSecret(%s) err = %v, want nil", tc.name, err)
			}
			if !gotHandle.Equal(tc.handle) {
				t.Errorf("gotHandle.Equal(%s) = false, want true", tc.name)
			}
		})
	}
}

func TestWithoutSecret_RejectsSecretAndUnknownKeyMaterial(t *testing.T) {
	cfg := mustNewTestConfig(t)
	symHandle := mustNewSingleKeyHandle(t)
	privHandle, pubHandle := mustNewAsymmetricKeysetPair(t)
	unknownCfg := mustNewMaterialTypeOverrideConfig(t, cfg, testUnknownKeyTypeURL, tinkpb.KeyData_UNKNOWN_KEYMATERIAL)
	unrecognizedCfg := mustNewMaterialTypeOverrideConfig(t, cfg, testUnknownKeyTypeURL, tinkpb.KeyData_KeyMaterialType(99))

	for _, tc := range []struct {
		name   string
		handle *keyset.Handle
		cfg    *config.Config
	}{
		{name: "symmetric", handle: symHandle, cfg: cfg},
		{name: "asymmetric_private", handle: privHandle, cfg: cfg},
		{name: "unknown_keymaterial", handle: pubHandle, cfg: unknownCfg},
		{name: "unrecognized_keymaterial", handle: pubHandle, cfg: unrecognizedCfg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := protokeysetformat.SerializeWithoutSecret(tc.handle, tc.cfg); err == nil {
				t.Errorf("protokeysetformat.SerializeWithoutSecret(%s) err = nil, want error", tc.name)
			}
			serialized, err := protokeysetformat.Serialize(tc.handle, tc.cfg, insecuresecretdataaccess.Token{})
			if err != nil {
				t.Fatalf("protokeysetformat.Serialize(%s) err = %v, want nil", tc.name, err)
			}
			if _, err := protokeysetformat.ParseWithoutSecret(serialized, tc.cfg); err == nil {
				t.Errorf("protokeysetformat.ParseWithoutSecret(%s) err = nil, want error", tc.name)
			}
		})
	}
}

func TestWireCompatibility_WithoutSecret(t *testing.T) {
	cfg := mustNewTestConfig(t)
	_, pubHandle := mustNewAsymmetricKeysetPair(t)

	buf := &bytes.Buffer{}
	if err := pubHandle.WriteWithNoSecrets(keyset.NewBinaryWriter(buf)); err != nil {
		t.Fatalf("pubHandle.WriteWithNoSecrets() err = %v, want nil", err)
	}
	parsedFromLegacy, err := protokeysetformat.ParseWithoutSecret(buf.Bytes(), cfg)
	if err != nil {
		t.Fatalf("protokeysetformat.ParseWithoutSecret(WriteWithNoSecrets) err = %v, want nil", err)
	}
	if !parsedFromLegacy.Equal(pubHandle) {
		t.Errorf("parsedFromLegacy.Equal(pubHandle) = false, want true")
	}

	serialized, err := protokeysetformat.SerializeWithoutSecret(pubHandle, cfg)
	if err != nil {
		t.Fatalf("protokeysetformat.SerializeWithoutSecret() err = %v, want nil", err)
	}
	readByLegacy, err := keyset.ReadWithNoSecrets(keyset.NewBinaryReader(bytes.NewReader(serialized)))
	if err != nil {
		t.Fatalf("keyset.ReadWithNoSecrets(SerializeWithoutSecret) err = %v, want nil", err)
	}
	if !readByLegacy.Equal(pubHandle) {
		t.Errorf("readByLegacy.Equal(pubHandle) = false, want true")
	}
}

func TestWithoutSecret_AnnotationsMonitoringAndErrors(t *testing.T) {
	fakeClient := mustSetupFakeMonitoring(t)

	cfg := mustNewTestConfig(t)
	emptyCfg := config.NewBuilder().Build()
	annotations := map[string]string{"env": "test"}
	_, pubHandle := mustNewAsymmetricKeysetPair(t)
	pubBytes, err := protokeysetformat.SerializeWithoutSecret(pubHandle, cfg)
	if err != nil {
		t.Fatalf("protokeysetformat.SerializeWithoutSecret() err = %v, want nil", err)
	}

	annotatedPub, err := protokeysetformat.ParseWithoutSecret(pubBytes, cfg, keyset.WithAnnotations(annotations))
	if err != nil {
		t.Fatalf("protokeysetformat.ParseWithoutSecret(WithAnnotations) err = %v, want nil", err)
	}
	if diff := cmp.Diff(annotations, annotatedPub.Annotations(internalapi.Token{})); diff != "" {
		t.Errorf("annotatedPub.Annotations() diff (-want +got):\n%s", diff)
	}
	if _, err := protokeysetformat.SerializeWithoutSecret(annotatedPub, cfg); err != nil {
		t.Fatalf("protokeysetformat.SerializeWithoutSecret(annotatedPub) err = %v, want nil", err)
	}
	secretHandle := mustNewMultiKeyHandle(t, annotations)
	if _, err := protokeysetformat.SerializeWithoutSecret(secretHandle, cfg); err == nil {
		t.Errorf("protokeysetformat.SerializeWithoutSecret(secretHandle) err = nil, want error")
	}
	if got := len(fakeClient.KeyExportsLogs()); got != 0 {
		t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want 0", got)
	}

	opt := keyset.WithAnnotations(annotations)
	if _, err := protokeysetformat.ParseWithoutSecret(pubBytes, cfg, opt, opt); err == nil {
		t.Errorf("protokeysetformat.ParseWithoutSecret(duplicate WithAnnotations) err = nil, want error")
	}
	if _, err := protokeysetformat.ParseWithoutSecret(pubBytes, &emptyCfg); err == nil {
		t.Errorf("protokeysetformat.ParseWithoutSecret(emptyCfg) err = nil, want error")
	}
	if _, err := protokeysetformat.SerializeWithoutSecret(pubHandle, &emptyCfg); err == nil {
		t.Errorf("protokeysetformat.SerializeWithoutSecret(emptyCfg) err = nil, want error")
	}
	if _, err := protokeysetformat.ParseWithoutSecret(pubBytes, nil); err == nil {
		t.Errorf("protokeysetformat.ParseWithoutSecret(nil config) err = nil, want error")
	}
	if _, err := protokeysetformat.SerializeWithoutSecret(pubHandle, nil); err == nil {
		t.Errorf("protokeysetformat.SerializeWithoutSecret(nil config) err = nil, want error")
	}
	if _, err := protokeysetformat.SerializeWithoutSecret(nil, cfg); err == nil {
		t.Errorf("protokeysetformat.SerializeWithoutSecret(nil handle) err = nil, want error")
	}
	if _, err := protokeysetformat.SerializeWithoutSecret(&keyset.Handle{}, cfg); err == nil {
		t.Errorf("protokeysetformat.SerializeWithoutSecret(empty handle) err = nil, want error")
	}
	dupKS := mustMarshalKeyset(t, &tinkpb.Keyset{PrimaryKeyId: 1, Key: []*tinkpb.Keyset_Key{
		{KeyData: &tinkpb.KeyData{TypeUrl: testOnlyPublicKeyTypeURL, KeyMaterialType: tinkpb.KeyData_ASYMMETRIC_PUBLIC}, Status: tinkpb.KeyStatusType_ENABLED, KeyId: 1, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
		{KeyData: &tinkpb.KeyData{TypeUrl: testOnlyPublicKeyTypeURL, KeyMaterialType: tinkpb.KeyData_ASYMMETRIC_PUBLIC}, Status: tinkpb.KeyStatusType_ENABLED, KeyId: 1, OutputPrefixType: tinkpb.OutputPrefixType_TINK},
	}})
	if _, err := protokeysetformat.ParseWithoutSecret(dupKS, cfg); err == nil {
		t.Errorf("protokeysetformat.ParseWithoutSecret(duplicate key IDs) err = nil, want error")
	}
}

type aeadWithContext struct {
	aead tink.AEAD
}

var _ tink.AEADWithContext = (*aeadWithContext)(nil)

func (a *aeadWithContext) EncryptWithContext(ctx context.Context, plaintext, associatedData []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return a.aead.Encrypt(plaintext, associatedData)
}

func (a *aeadWithContext) DecryptWithContext(ctx context.Context, ciphertext, associatedData []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return a.aead.Decrypt(ciphertext, associatedData)
}

func mustNewTestKEK(t *testing.T) tink.AEADWithContext {
	t.Helper()
	k := mustNewTestKey(t, keytest.VariantTink, testKeyBytes1, 0x55667788)
	a, err := keytest.NewAEAD(k)
	if err != nil {
		t.Fatalf("keytest.NewAEAD() err = %v, want nil", err)
	}
	return &aeadWithContext{aead: a}
}

func TestSerializeAndParseEncrypted_RoundTripAndOmitsKeysetInfo(t *testing.T) {
	cfg := mustNewTestConfig(t)
	wantHandle := mustNewMultiKeyHandle(t, nil)
	kek := mustNewTestKEK(t)

	for _, tc := range []struct {
		name string
		ad   []byte
	}{
		{name: "with_ad", ad: []byte("keyset_associated_data")},
		{name: "empty_ad", ad: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			encrypted, err := protokeysetformat.SerializeEncrypted(ctx, wantHandle, kek, tc.ad, cfg)
			if err != nil {
				t.Fatalf("protokeysetformat.SerializeEncrypted() err = %v, want nil", err)
			}

			encryptedProto := &tinkpb.EncryptedKeyset{}
			if err := proto.Unmarshal(encrypted, encryptedProto); err != nil {
				t.Fatalf("proto.Unmarshal(encrypted) err = %v, want nil", err)
			}
			if gotInfo := encryptedProto.GetKeysetInfo(); gotInfo != nil {
				t.Errorf("encryptedProto.GetKeysetInfo() = %v, want nil", gotInfo)
			}
			if len(encryptedProto.GetEncryptedKeyset()) == 0 {
				t.Errorf("len(encryptedProto.GetEncryptedKeyset()) = 0, want > 0")
			}

			gotHandle, err := protokeysetformat.ParseEncrypted(ctx, encrypted, kek, tc.ad, cfg)
			if err != nil {
				t.Fatalf("protokeysetformat.ParseEncrypted() err = %v, want nil", err)
			}
			if !gotHandle.Equal(wantHandle) {
				t.Errorf("gotHandle.Equal(wantHandle) = false, want true")
			}
		})
	}
}

func TestWireCompatibility_Encrypted(t *testing.T) {
	cfg := mustNewTestConfig(t)
	wantHandle := mustNewMultiKeyHandle(t, nil)
	kek := mustNewTestKEK(t)
	ad := []byte("associated_data")
	ctx := t.Context()

	buf := &bytes.Buffer{}
	if err := wantHandle.WriteWithContext(ctx, keyset.NewBinaryWriter(buf), kek, ad); err != nil {
		t.Fatalf("wantHandle.WriteWithContext() err = %v, want nil", err)
	}
	parsedFromLegacy, err := protokeysetformat.ParseEncrypted(ctx, buf.Bytes(), kek, ad, cfg)
	if err != nil {
		t.Fatalf("protokeysetformat.ParseEncrypted(WriteWithContext) err = %v, want nil", err)
	}
	if !parsedFromLegacy.Equal(wantHandle) {
		t.Errorf("parsedFromLegacy.Equal(wantHandle) = false, want true")
	}

	serialized, err := protokeysetformat.SerializeEncrypted(ctx, wantHandle, kek, ad, cfg)
	if err != nil {
		t.Fatalf("protokeysetformat.SerializeEncrypted() err = %v, want nil", err)
	}
	readByLegacy, err := keyset.ReadWithContext(ctx, keyset.NewBinaryReader(bytes.NewReader(serialized)), kek, ad)
	if err != nil {
		t.Fatalf("keyset.ReadWithContext(SerializeEncrypted) err = %v, want nil", err)
	}
	if !readByLegacy.Equal(wantHandle) {
		t.Errorf("readByLegacy.Equal(wantHandle) = false, want true")
	}
}

func TestEncrypted_AnnotationsMonitoringAndErrors(t *testing.T) {
	fakeClient := mustSetupFakeMonitoring(t)

	cfg := mustNewTestConfig(t)
	emptyCfg := config.NewBuilder().Build()
	annotations := map[string]string{"env": "test"}
	handle := mustNewMultiKeyHandle(t, annotations)
	kek := mustNewTestKEK(t)
	ad := []byte("associated_data")
	ctx := t.Context()

	encrypted, err := protokeysetformat.SerializeEncrypted(ctx, handle, kek, ad, cfg)
	if err != nil {
		t.Fatalf("protokeysetformat.SerializeEncrypted() err = %v, want nil", err)
	}
	if got := len(fakeClient.KeyExportsLogs()); got != 0 {
		t.Errorf("len(fakeClient.KeyExportsLogs()) after SerializeEncrypted = %d, want 0", got)
	}

	parsed, err := protokeysetformat.ParseEncrypted(ctx, encrypted, kek, ad, cfg, keyset.WithAnnotations(annotations))
	if err != nil {
		t.Fatalf("protokeysetformat.ParseEncrypted(WithAnnotations) err = %v, want nil", err)
	}
	if diff := cmp.Diff(annotations, parsed.Annotations(internalapi.Token{})); diff != "" {
		t.Errorf("parsed.Annotations() diff (-want +got):\n%s", diff)
	}
	opt := keyset.WithAnnotations(annotations)
	if _, err := protokeysetformat.ParseEncrypted(ctx, encrypted, kek, ad, cfg, opt, opt); err == nil {
		t.Errorf("protokeysetformat.ParseEncrypted(duplicate WithAnnotations) err = nil, want error")
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := protokeysetformat.SerializeEncrypted(canceledCtx, handle, kek, ad, cfg); err == nil {
		t.Errorf("protokeysetformat.SerializeEncrypted(canceledCtx) err = nil, want error")
	}
	if _, err := protokeysetformat.ParseEncrypted(canceledCtx, encrypted, kek, ad, cfg); err == nil {
		t.Errorf("protokeysetformat.ParseEncrypted(canceledCtx) err = nil, want error")
	}

	encryptedProto := &tinkpb.EncryptedKeyset{}
	if err := proto.Unmarshal(encrypted, encryptedProto); err != nil {
		t.Fatalf("proto.Unmarshal(encrypted) err = %v, want nil", err)
	}
	corruptCT := bytes.Clone(encryptedProto.GetEncryptedKeyset())
	corruptCT[0] ^= 0x01
	corruptBytes, err := proto.Marshal(&tinkpb.EncryptedKeyset{EncryptedKeyset: corruptCT})
	if err != nil {
		t.Fatalf("proto.Marshal(corruptCT) err = %v, want nil", err)
	}

	for _, tc := range []struct {
		name string
		data []byte
		kek  tink.AEADWithContext
		ad   []byte
		cfg  protokeysetformat.ProtoSerializationConfig
	}{
		{name: "wrong_ad", data: encrypted, kek: kek, ad: []byte("wrong"), cfg: cfg},
		{name: "corrupt_ciphertext", data: corruptBytes, kek: kek, ad: ad, cfg: cfg},
		{name: "invalid_outer_proto", data: []byte{0xff, 0xff, 0xff}, kek: kek, ad: ad, cfg: cfg},
		{name: "empty_bytes", data: []byte{}, kek: kek, ad: ad, cfg: cfg},
		{name: "nil_kek", data: encrypted, kek: nil, ad: ad, cfg: cfg},
		{name: "nil_config", data: encrypted, kek: kek, ad: ad, cfg: nil},
		{name: "unregistered_key", data: encrypted, kek: kek, ad: ad, cfg: &emptyCfg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := protokeysetformat.ParseEncrypted(t.Context(), tc.data, tc.kek, tc.ad, tc.cfg); err == nil {
				t.Errorf("protokeysetformat.ParseEncrypted(%s) err = nil, want error", tc.name)
			}
		})
	}

	if _, err := protokeysetformat.SerializeEncrypted(ctx, handle, nil, ad, cfg); err == nil {
		t.Errorf("protokeysetformat.SerializeEncrypted(nil kek) err = nil, want error")
	}
	if _, err := protokeysetformat.SerializeEncrypted(ctx, handle, kek, ad, nil); err == nil {
		t.Errorf("protokeysetformat.SerializeEncrypted(nil config) err = nil, want error")
	}
	if _, err := protokeysetformat.SerializeEncrypted(ctx, handle, kek, ad, &emptyCfg); err == nil {
		t.Errorf("protokeysetformat.SerializeEncrypted(emptyCfg) err = nil, want error")
	}
	if _, err := protokeysetformat.SerializeEncrypted(ctx, nil, kek, ad, cfg); err == nil {
		t.Errorf("protokeysetformat.SerializeEncrypted(nil handle) err = nil, want error")
	}
	if _, err := protokeysetformat.SerializeEncrypted(ctx, &keyset.Handle{}, kek, ad, cfg); err == nil {
		t.Errorf("protokeysetformat.SerializeEncrypted(empty handle) err = nil, want error")
	}
}

// ccDummyAEADWithContext implements Tink C++ DummyAead's wire format:
// "<len(name)>:<len(associatedData)>:<name><associatedData><plaintext>".
// Go's testutil.DummyAEAD uses encoding/gob, so this type enables testing
// against C++ DummyAead encrypted keyset vectors.
type ccDummyAEADWithContext struct {
	name string
}

var _ tink.AEADWithContext = (*ccDummyAEADWithContext)(nil)

func (a *ccDummyAEADWithContext) prefix(associatedData []byte) []byte {
	p := fmt.Appendf(nil, "%d:%d:%s", len(a.name), len(associatedData), a.name)
	return append(p, associatedData...)
}

func (a *ccDummyAEADWithContext) EncryptWithContext(ctx context.Context, plaintext, associatedData []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return append(a.prefix(associatedData), plaintext...), nil
}

func (a *ccDummyAEADWithContext) DecryptWithContext(ctx context.Context, ciphertext, associatedData []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pt, ok := bytes.CutPrefix(ciphertext, a.prefix(associatedData))
	if !ok {
		return nil, fmt.Errorf("ccDummyAEADWithContext: ciphertext prefix mismatch")
	}
	return bytes.Clone(pt), nil
}

func TestParseEncrypted_TestVector(t *testing.T) {
	cfg := mustNewTestConfig(t)
	encrypted, err := hex.DecodeString(hexSerializedEncryptedTestVectorKeyset)
	if err != nil {
		t.Fatalf("hex.DecodeString() err = %v, want nil", err)
	}
	kek := &ccDummyAEADWithContext{name: "keyset encryption aead"}
	ad := []byte("associatedData")

	gotHandle, err := protokeysetformat.ParseEncrypted(t.Context(), encrypted, kek, ad, cfg)
	if err != nil {
		t.Fatalf("protokeysetformat.ParseEncrypted() err = %v, want nil", err)
	}
	if gotHandle.Len() != 1 {
		t.Fatalf("gotHandle.Len() = %d, want 1", gotHandle.Len())
	}
	entry, err := gotHandle.Entry(0)
	if err != nil {
		t.Fatalf("gotHandle.Entry(0) err = %v, want nil", err)
	}
	wantKey := mustNewTestKey(t, keytest.VariantTink, []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	}, 0x01020304)
	if !entry.IsPrimary() {
		t.Errorf("entry.IsPrimary() = false, want true")
	}
	if entry.KeyStatus() != keyset.Enabled {
		t.Errorf("entry.KeyStatus() = %v, want %v", entry.KeyStatus(), keyset.Enabled)
	}
	if entry.KeyID() != 0x01020304 {
		t.Errorf("entry.KeyID() = %#x, want 0x01020304", entry.KeyID())
	}
	if !entry.Key().Equal(wantKey) {
		t.Errorf("entry.Key().Equal(wantKey) = false, want true")
	}

	if _, err := protokeysetformat.ParseEncrypted(t.Context(), encrypted, kek, []byte("wrongAssociatedData"), cfg); err == nil {
		t.Errorf("protokeysetformat.ParseEncrypted(wrong AD) err = nil, want error")
	}
	if _, err := protokeysetformat.ParseEncrypted(t.Context(), encrypted, &ccDummyAEADWithContext{name: "wrong aead"}, ad, cfg); err == nil {
		t.Errorf("protokeysetformat.ParseEncrypted(wrong KEK) err = nil, want error")
	}
}

func TestSerializeEncrypted_TestVector(t *testing.T) {
	cfg := mustNewTestConfig(t)
	k := mustNewTestKey(t, keytest.VariantTink, []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	}, 0x01020304)
	km := keyset.NewManager()
	if _, err := km.AddKeyWithOpts(k, internalapi.Token{}, keyset.WithFixedID(0x01020304), keyset.WithStatus(keyset.Enabled), keyset.AsPrimary()); err != nil {
		t.Fatalf("km.AddKeyWithOpts() err = %v, want nil", err)
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}

	got, err := protokeysetformat.SerializeEncrypted(t.Context(), handle, &ccDummyAEADWithContext{name: "keyset encryption aead"}, []byte("associatedData"), cfg)
	if err != nil {
		t.Fatalf("protokeysetformat.SerializeEncrypted() err = %v, want nil", err)
	}
	wantBytes, err := hex.DecodeString(hexSerializedEncryptedTestVectorKeyset)
	if err != nil {
		t.Fatalf("hex.DecodeString() err = %v, want nil", err)
	}
	if diff := cmp.Diff(wantBytes, got); diff != "" {
		t.Errorf("protokeysetformat.SerializeEncrypted() diff (-want +got):\n%s", diff)
	}
}

func TestParseWithoutSecret_RejectsSpoofedKeyMaterialType(t *testing.T) {
	regCfg := &registryconfig.RegistryConfig{}
	templates := []struct {
		name     string
		template *tinkpb.KeyTemplate
	}{
		{name: "hmac", template: mac.HMACSHA256Tag256KeyTemplate()},
		{name: "aescmac", template: mac.AESCMACTag128KeyTemplate()},
		{name: "aescmacprf", template: prf.AESCMACPRFKeyTemplate()},
		{name: "hkdfprf", template: prf.HKDFSHA256PRFKeyTemplate()},
		{name: "hmacprf", template: prf.HMACSHA256PRFKeyTemplate()},
	}
	spoofedMaterialTypes := []tinkpb.KeyData_KeyMaterialType{
		tinkpb.KeyData_ASYMMETRIC_PUBLIC,
		tinkpb.KeyData_REMOTE,
	}

	for _, tmpl := range templates {
		handle, err := keyset.NewHandle(tmpl.template)
		if err != nil {
			t.Fatalf("keyset.NewHandle(%s) err = %v, want nil", tmpl.name, err)
		}
		serialized, err := protokeysetformat.Serialize(handle, regCfg, insecuresecretdataaccess.Token{})
		if err != nil {
			t.Fatalf("protokeysetformat.Serialize(%s) err = %v, want nil", tmpl.name, err)
		}
		for _, spoofed := range spoofedMaterialTypes {
			t.Run(fmt.Sprintf("%s_spoofed_as_%s", tmpl.name, spoofed), func(t *testing.T) {
				ks := &tinkpb.Keyset{}
				if err := proto.Unmarshal(serialized, ks); err != nil {
					t.Fatalf("proto.Unmarshal() err = %v, want nil", err)
				}
				ks.Key[0].KeyData.KeyMaterialType = spoofed
				tampered := mustMarshalKeyset(t, ks)
				if _, err := protokeysetformat.ParseWithoutSecret(tampered, regCfg); err == nil {
					t.Errorf("protokeysetformat.ParseWithoutSecret(%s spoofed as %s) err = nil, want error", tmpl.name, spoofed)
				}
				if _, err := keyset.ReadWithNoSecrets(keyset.NewBinaryReader(bytes.NewReader(tampered))); err == nil {
					t.Errorf("keyset.ReadWithNoSecrets(%s spoofed as %s) err = nil, want error", tmpl.name, spoofed)
				}
			})
		}
	}
}
