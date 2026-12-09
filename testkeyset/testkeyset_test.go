// Copyright 2022 Google LLC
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

package testkeyset_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/internalregistry"
	"github.com/tink-crypto/tink-go/v2/internal/keytest"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/testing/fakemonitoring"
	"github.com/tink-crypto/tink-go/v2/testkeyset"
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

func mustCreateKey(t *testing.T, variant keytest.Variant, keyID uint32, keyBytes []byte) *keytest.Key {
	t.Helper()
	p, err := keytest.NewParameters(variant)
	if err != nil {
		t.Fatalf("keytest.NewParameters(%v) err = %v, want nil", variant, err)
	}
	k, err := keytest.NewKey(secretdata.NewBytesFromData(keyBytes, insecuresecretdataaccess.Token{}), keyID, p)
	if err != nil {
		t.Fatalf("keytest.NewKey(_, %d, %v) err = %v, want nil", keyID, p, err)
	}
	return k
}

func TestNewHandleCallsAreConsistent(t *testing.T) {
	ks := testkeyset.KeysetMaterial(mustCreateTestKeysetHandle(t))
	handle1, err := testkeyset.NewHandle(ks)
	if err != nil {
		t.Fatalf("testkeyset.NewHandle() err = %v, want nil", err)
	}
	handle2 := testkeyset.KeysetHandle(ks)
	if handle2 == nil {
		t.Fatal("testkeyset.KeysetHandle() = nil, want non-nil")
	}
	if !handle1.Equal(handle2) {
		t.Error("testkeyset.NewHandle(ks).Equal(testkeyset.KeysetHandle(ks)) = false, want true")
	}
}

func TestKeysetHandleWithInvalidKeysetReturnsNil(t *testing.T) {
	tests := []struct {
		name string
		ks   *tinkpb.Keyset
	}{
		{name: "nil_keyset"},
		{name: "empty_keyset", ks: &tinkpb.Keyset{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := testkeyset.KeysetHandle(tc.ks); got != nil {
				t.Errorf("testkeyset.KeysetHandle(%v) = %v, want nil", tc.ks, got)
			}
		})
	}
}

func TestKeysetMaterialLogsKeyExport(t *testing.T) {
	t.Cleanup(internalregistry.ClearMonitoringClient)
	client := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(client); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}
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
	if err := km.SetAnnotations(map[string]string{"foo": "bar"}); err != nil {
		t.Fatalf("km.SetAnnotations() err = %v, want nil", err)
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	_ = testkeyset.KeysetMaterial(handle)
	logs := client.KeyExportsLogs()
	if len(logs) != 1 {
		t.Fatalf("len(client.KeyExportsLogs()) = %d, want 1", len(logs))
	}
	if logs[0].KeyID != keyID {
		t.Errorf("client.KeyExportsLogs()[0].KeyID = %d, want %d", logs[0].KeyID, keyID)
	}
}

func TestKeysetMaterial(t *testing.T) {
	// The keys have fixed IDs and key bytes so that the expected keyset can be
	// spelled out below instead of being derived from another serialization.
	km := keyset.NewManager()
	primaryKey := mustCreateKey(t, keytest.VariantTink, 1234, []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	})
	primaryKeyID, err := km.AddKey(primaryKey)
	if err != nil {
		t.Fatalf("km.AddKey(primaryKey) err = %v, want nil", err)
	}
	if err := km.SetPrimary(primaryKeyID); err != nil {
		t.Fatalf("km.SetPrimary(%d) err = %v, want nil", primaryKeyID, err)
	}
	disabledKey := mustCreateKey(t, keytest.VariantCrunchy, 5678, []byte{
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	})
	disabledKeyID, err := km.AddKey(disabledKey)
	if err != nil {
		t.Fatalf("km.AddKey(disabledKey) err = %v, want nil", err)
	}
	if err := km.Disable(disabledKeyID); err != nil {
		t.Fatalf("km.Disable(%d) err = %v, want nil", disabledKeyID, err)
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}

	got := testkeyset.KeysetMaterial(handle)

	// Each KeyData.Value is a serialized TestOnlyKey proto: tag 0x12 (field 2,
	// key_value, length-delimited), length 0x10, then the 16 key bytes. The
	// version field is 0 and therefore not on the wire.
	want := &tinkpb.Keyset{
		PrimaryKeyId: 1234,
		Key: []*tinkpb.Keyset_Key{
			{
				KeyData: &tinkpb.KeyData{
					TypeUrl: "type.googleapis.com/google.crypto.tink.TestOnlyKey",
					Value: []byte{
						0x12, 0x10,
						0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
						0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
					},
					KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
				},
				Status:           tinkpb.KeyStatusType_ENABLED,
				KeyId:            1234,
				OutputPrefixType: tinkpb.OutputPrefixType_TINK,
			},
			{
				KeyData: &tinkpb.KeyData{
					TypeUrl: "type.googleapis.com/google.crypto.tink.TestOnlyKey",
					Value: []byte{
						0x12, 0x10,
						0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
						0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
					},
					KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
				},
				Status:           tinkpb.KeyStatusType_DISABLED,
				KeyId:            5678,
				OutputPrefixType: tinkpb.OutputPrefixType_CRUNCHY,
			},
		},
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("testkeyset.KeysetMaterial(handle) mismatch (-want +got):\n%s", diff)
	}
	roundTripped, err := testkeyset.NewHandle(got)
	if err != nil {
		t.Fatalf("testkeyset.NewHandle(%v) err = %v, want nil", got, err)
	}
	if !roundTripped.Equal(handle) {
		t.Errorf("testkeyset.NewHandle(testkeyset.KeysetMaterial(handle)) = %v, want %v", roundTripped, handle)
	}
}

func TestKeysetMaterialFailsForInvalidHandle(t *testing.T) {
	tests := []struct {
		name   string
		handle *keyset.Handle
	}{
		{name: "nil_handle", handle: nil},
		{name: "empty_handle", handle: &keyset.Handle{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := testkeyset.KeysetMaterial(tc.handle); got != nil {
				t.Errorf("testkeyset.KeysetMaterial(%v) = %v, want nil", tc.handle, got)
			}
		})
	}
}

func TestWriteAndRead(t *testing.T) {
	tests := []struct {
		name      string
		newWriter func(io.Writer) keyset.Writer
		newReader func(io.Reader) keyset.Reader
	}{
		{
			name:      "binary",
			newWriter: func(w io.Writer) keyset.Writer { return keyset.NewBinaryWriter(w) },
			newReader: func(r io.Reader) keyset.Reader { return keyset.NewBinaryReader(r) },
		},
		{
			name:      "json",
			newWriter: func(w io.Writer) keyset.Writer { return keyset.NewJSONWriter(w) },
			newReader: func(r io.Reader) keyset.Reader { return keyset.NewJSONReader(r) },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handle := mustCreateTestKeysetHandle(t)
			buf := &bytes.Buffer{}
			if err := testkeyset.Write(handle, tc.newWriter(buf)); err != nil {
				t.Fatalf("testkeyset.Write(handle, %sWriter) err = %v, want nil", tc.name, err)
			}
			got, err := testkeyset.Read(tc.newReader(buf))
			if err != nil {
				t.Fatalf("testkeyset.Read(%sReader) err = %v, want nil", tc.name, err)
			}
			if !got.Equal(handle) {
				t.Errorf("testkeyset.Read(%sReader) = %v, want %v", tc.name, got, handle)
			}
		})
	}
}
