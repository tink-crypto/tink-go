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
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/internalregistry"
	"github.com/tink-crypto/tink-go/v2/internal/keytest"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/testing/fakemonitoring"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

type stubProtoSerializationConfig struct {
	serializeKey func(k key.Key) (*protoserialization.KeySerialization, error)
}

var _ protokeysetformat.ProtoSerializationConfig = (*stubProtoSerializationConfig)(nil)

func (c *stubProtoSerializationConfig) SerializeKey(k key.Key, _ internalapi.Token) (*protoserialization.KeySerialization, error) {
	return c.serializeKey(k)
}

func (c *stubProtoSerializationConfig) ParseKey(_ *protoserialization.KeySerialization, _ internalapi.Token) (key.Key, error) {
	return nil, fmt.Errorf("not implemented")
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
