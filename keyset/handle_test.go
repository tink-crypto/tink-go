// Copyright 2019 Google LLC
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

package keyset_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal"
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
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/testing/fakekms"
	"github.com/tink-crypto/tink-go/v2/testing/fakemonitoring"
	"github.com/tink-crypto/tink-go/v2/testkeyset"
	"github.com/tink-crypto/tink-go/v2/testutil"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestNewHandle(t *testing.T) {
	template := keytest.TinkLegacyKeyTemplate()
	handle, err := keyset.NewHandle(template)
	if err != nil {
		t.Errorf("keyset.NewHandle(template) = %v, want nil", err)
	}
	ks := testkeyset.KeysetMaterial(handle)
	if len(ks.Key) != 1 {
		t.Errorf("len(ks.Key) = %d, want 1", len(ks.Key))
	}
	key := ks.Key[0]
	if ks.PrimaryKeyId != key.KeyId {
		t.Errorf("ks.PrimaryKeyId = %d, want %d", ks.PrimaryKeyId, key.KeyId)
	}
	if key.KeyData.TypeUrl != template.TypeUrl {
		t.Errorf("key.KeyData.TypeUrl = %v, want %v", key.KeyData.TypeUrl, template.TypeUrl)
	}
}

func TestKeysetMaterialMakesACopy(t *testing.T) {
	wantProtoKeyset := testutil.NewKeyset(1, []*tinkpb.Keyset_Key{
		testutil.NewKey(testutil.NewKeyData("some type url", []byte{0}, tinkpb.KeyData_SYMMETRIC), tinkpb.KeyStatusType_ENABLED, 1, tinkpb.OutputPrefixType_TINK),
	})
	handle, err := testkeyset.NewHandle(wantProtoKeyset)
	if err != nil {
		t.Errorf("testkeyset.NewHandle(wantProtoKeyset) = %v, want nil", err)
	}
	gotProtoKeyset := testkeyset.KeysetMaterial(handle)
	if wantProtoKeyset == gotProtoKeyset {
		t.Errorf("testkeyset.KeysetMaterial(handle) = %v, want a copy of %v", gotProtoKeyset, wantProtoKeyset)
	}
	if !proto.Equal(gotProtoKeyset, wantProtoKeyset) {
		t.Errorf("testkeyset.NewHandle(wantProtoKeyset) = %v, want %v", gotProtoKeyset, wantProtoKeyset)
	}
}

func TestNewHandleExistingKeyset(t *testing.T) {
	testCases := []struct {
		name string
		ks   *tinkpb.Keyset
	}{
		{
			name: "one enabled key",
			ks: &tinkpb.Keyset{
				PrimaryKeyId: 1,
				Key: []*tinkpb.Keyset_Key{
					&tinkpb.Keyset_Key{
						KeyId:            1,
						Status:           tinkpb.KeyStatusType_ENABLED,
						OutputPrefixType: tinkpb.OutputPrefixType_TINK,
						KeyData:          testutil.NewKeyData("some type url", []byte{0}, tinkpb.KeyData_SYMMETRIC),
					},
				},
			},
		},
		{
			name: "multiple keys",
			ks: &tinkpb.Keyset{
				PrimaryKeyId: 1,
				Key: []*tinkpb.Keyset_Key{
					&tinkpb.Keyset_Key{
						KeyId:            1,
						Status:           tinkpb.KeyStatusType_ENABLED,
						OutputPrefixType: tinkpb.OutputPrefixType_TINK,
						KeyData:          testutil.NewKeyData("some type url", []byte{0}, tinkpb.KeyData_SYMMETRIC),
					},
					&tinkpb.Keyset_Key{
						KeyId:            2,
						Status:           tinkpb.KeyStatusType_DISABLED,
						OutputPrefixType: tinkpb.OutputPrefixType_TINK,
						KeyData:          testutil.NewKeyData("some type url", []byte{0}, tinkpb.KeyData_SYMMETRIC),
					},
				},
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			wantProtoKeyset := tc.ks
			handle, err := testkeyset.NewHandle(wantProtoKeyset)
			if err != nil {
				t.Fatalf("testkeyset.NewHandle(wantProtoKeyset) = %v, want nil", err)
			}
			gotProtoKeyset := testkeyset.KeysetMaterial(handle)
			if !proto.Equal(gotProtoKeyset, wantProtoKeyset) {
				t.Errorf("testkeyset.NewHandle(wantProtoKeyset) = %v, want %v", gotProtoKeyset, wantProtoKeyset)
			}
		})
	}
}

func TestNewHandleWithInvalidTypeURLFails(t *testing.T) {
	// template with unknown TypeURL
	invalidTemplate := keytest.TinkLegacyKeyTemplate()
	invalidTemplate.TypeUrl = "some unknown TypeURL"
	if _, err := keyset.NewHandle(invalidTemplate); err == nil {
		t.Errorf("keyset.NewHandle(invalidTemplate) err = nil, want error")
	}
}

func TestNewHandleWithNilTemplateFails(t *testing.T) {
	if _, err := keyset.NewHandle(nil); err == nil {
		t.Error("keyset.NewHandle(nil) err = nil, want error")
	}
}

func TestWriteAndReadInBinary(t *testing.T) {
	keysetEncryptionHandle, err := keyset.NewHandle(aead.AES128GCMKeyTemplate())
	if err != nil {
		t.Errorf("keyset.NewHandle(aead.AES128GCMKeyTemplate()) err = %v, want nil", err)
	}
	keysetEncryptionAead, err := aead.New(keysetEncryptionHandle)
	if err != nil {
		t.Errorf("aead.New(keysetEncryptionHandle) err = %v, want nil", err)
	}

	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}

	buff := &bytes.Buffer{}
	err = handle.Write(keyset.NewBinaryWriter(buff), keysetEncryptionAead)
	if err != nil {
		t.Fatalf("handle.Write(keyset.NewBinaryWriter(buff), keysetEncryptionAead) err = %v, want nil", err)
	}
	encrypted := buff.Bytes()

	gotHandle, err := keyset.Read(keyset.NewBinaryReader(bytes.NewBuffer(encrypted)), keysetEncryptionAead)
	if err != nil {
		t.Fatalf("keyset.Read() err = %v, want nil", err)
	}

	if !proto.Equal(testkeyset.KeysetMaterial(gotHandle), testkeyset.KeysetMaterial(handle)) {
		t.Fatalf("keyset.Read() = %v, want %v", gotHandle, handle)
	}
}

func TestWriteAndReadInJSON(t *testing.T) {
	keysetEncryptionHandle, err := keyset.NewHandle(aead.AES128GCMKeyTemplate())
	if err != nil {
		t.Errorf("keyset.NewHandle(aead.AES128GCMKeyTemplate()) err = %v, want nil", err)
	}
	keysetEncryptionAead, err := aead.New(keysetEncryptionHandle)
	if err != nil {
		t.Errorf("aead.New(keysetEncryptionHandle) err = %v, want nil", err)
	}

	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}

	buff := &bytes.Buffer{}
	err = handle.Write(keyset.NewJSONWriter(buff), keysetEncryptionAead)
	if err != nil {
		t.Fatalf("h.Write(keyset.NewJSONWriter(buff), keysetEncryptionAead) err = %v, want nil", err)
	}
	encrypted := buff.Bytes()

	gotHandle, err := keyset.Read(keyset.NewJSONReader(bytes.NewBuffer(encrypted)), keysetEncryptionAead)
	if err != nil {
		t.Fatalf("keyset.Read() err = %v, want nil", err)
	}

	if !proto.Equal(testkeyset.KeysetMaterial(gotHandle), testkeyset.KeysetMaterial(handle)) {
		t.Fatalf("keyset.Read() = %v, want %v", gotHandle, handle)
	}
}

const fakeKeyURI = "fake-kms://CM2b3_MDElQKSAowdHlwZS5nb29nbGVhcGlzLmNvbS9nb29nbGUuY3J5cHRvLnRpbmsuQWVzR2NtS2V5EhIaEIK75t5L-adlUwVhWvRuWUwYARABGM2b3_MDIAE"

func TestWriteAndReadWithAssociatedData(t *testing.T) {
	keysetEncryptionAead, err := fakekms.NewAEAD(fakeKeyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEAD(fakeKeyURI) err = %v, want nil", err)
	}

	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}
	associatedData := []byte{0x01, 0x02}

	buff := &bytes.Buffer{}
	err = handle.WriteWithAssociatedData(keyset.NewBinaryWriter(buff), keysetEncryptionAead, associatedData)
	if err != nil {
		t.Fatalf("handle.WriteWithAssociatedData() err = %v, want nil", err)
	}
	encrypted := buff.Bytes()

	handle2, err := keyset.ReadWithAssociatedData(keyset.NewBinaryReader(bytes.NewBuffer(encrypted)), keysetEncryptionAead, associatedData)
	if err != nil {
		t.Fatalf("keyset.ReadWithAssociatedData() err = %v, want nil", err)
	}

	if !proto.Equal(testkeyset.KeysetMaterial(handle), testkeyset.KeysetMaterial(handle2)) {
		t.Errorf("keyset.ReadWithAssociatedData() = %v, want %v", handle2, handle)
	}

	// Test that ReadWithContext is compatible with WriteWithAssociatedData
	kekAEADWithContext, err := fakekms.NewAEADWithContext(fakeKeyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(fakeKeyURI) err = %v, want nil", err)
	}
	ctx := context.Background()
	handle3, err := keyset.ReadWithContext(ctx, keyset.NewBinaryReader(bytes.NewBuffer(encrypted)), kekAEADWithContext, associatedData)
	if err != nil {
		t.Fatalf("keyset.ReadWithContext() err = %v, want nil", err)
	}
	if !proto.Equal(testkeyset.KeysetMaterial(handle), testkeyset.KeysetMaterial(handle3)) {
		t.Errorf("keyset.ReadWithContext() = %v, want %v", handle3, handle)
	}
}

func TestReadWithMismatchedAssociatedData(t *testing.T) {
	keysetEncryptionHandle, err := keyset.NewHandle(aead.AES128GCMKeyTemplate())
	if err != nil {
		t.Errorf("keyset.NewHandle(aead.AES128GCMKeyTemplate()) err = %v, want nil", err)
	}
	keysetEncryptionAead, err := aead.New(keysetEncryptionHandle)
	if err != nil {
		t.Errorf("aead.New(keysetEncryptionHandle) err = %v, want nil", err)
	}

	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}
	associatedData := []byte{0x01, 0x02}

	buff := &bytes.Buffer{}
	err = handle.WriteWithAssociatedData(keyset.NewBinaryWriter(buff), keysetEncryptionAead, associatedData)
	if err != nil {
		t.Fatalf("handle.WriteWithAssociatedData() err = %v, want nil", err)
	}
	encrypted := buff.Bytes()

	invalidAssociatedData := []byte{0x01, 0x03}
	_, err = keyset.ReadWithAssociatedData(keyset.NewBinaryReader(bytes.NewBuffer(encrypted)), keysetEncryptionAead, invalidAssociatedData)
	if err == nil {
		t.Errorf("keyset.ReadWithAssociatedData() err = nil, want err")
	}
}

func TestWriteAndReadWithContext(t *testing.T) {
	kekAEADWithContext, err := fakekms.NewAEADWithContext(fakeKeyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(fakeKeyURI) err = %v, want nil", err)
	}

	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}
	associatedData := []byte{0x01, 0x02}

	ctx := context.Background()
	buff := &bytes.Buffer{}
	err = handle.WriteWithContext(ctx, keyset.NewBinaryWriter(buff), kekAEADWithContext, associatedData)
	if err != nil {
		t.Fatalf("handle.WriteWithContext() err = %v, want nil", err)
	}
	encrypted := buff.Bytes()

	handle2, err := keyset.ReadWithContext(ctx, keyset.NewBinaryReader(bytes.NewBuffer(encrypted)), kekAEADWithContext, associatedData)
	if err != nil {
		t.Fatalf("keyset.ReadWithContext() err = %v, want nil", err)
	}

	if !proto.Equal(testkeyset.KeysetMaterial(handle), testkeyset.KeysetMaterial(handle2)) {
		t.Errorf("keyset.ReadWithContext() = %v, want %v", handle2, handle)
	}

	invalidAssociatedData := []byte{0x01, 0x03}
	_, err = keyset.ReadWithContext(ctx, keyset.NewBinaryReader(bytes.NewBuffer(encrypted)), kekAEADWithContext, invalidAssociatedData)
	if err == nil {
		t.Errorf("keyset.ReadWithContext() err = nil, want err")
	}

	// Test that ReadWithAssociatedData is compatible with WriteWithContext
	kekAEAD, err := fakekms.NewAEAD(fakeKeyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEAD(fakeKeyURI) err = %v, want nil", err)
	}
	handle3, err := keyset.ReadWithAssociatedData(keyset.NewBinaryReader(bytes.NewBuffer(encrypted)), kekAEAD, associatedData)
	if err != nil {
		t.Fatalf("keyset.ReadWithAssociatedData() err = %v, want nil", err)
	}
	if !proto.Equal(testkeyset.KeysetMaterial(handle), testkeyset.KeysetMaterial(handle3)) {
		t.Errorf("keyset.ReadWithAssociatedData() = %v, want %v", handle3, handle)
	}
}

func TestWriteWithContextDoesNotIgnoreContext(t *testing.T) {
	kekAEADWithContext, err := fakekms.NewAEADWithContext(fakeKeyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(fakeKeyURI) err = %v, want nil", err)
	}

	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}
	associatedData := []byte{0x01, 0x02}

	canceledCtx, cancel := context.WithCancelCause(context.Background())
	causeErr := errors.New("cause error message")
	cancel(causeErr)

	buff := &bytes.Buffer{}
	err = handle.WriteWithContext(canceledCtx, keyset.NewBinaryWriter(buff), kekAEADWithContext, associatedData)
	if err == nil {
		t.Errorf("handle.WriteWithContext() err = nil, want error")
	}
}

func TestReadWithContextDoesNotIgnoreContext(t *testing.T) {
	kekAEADWithContext, err := fakekms.NewAEADWithContext(fakeKeyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(fakeKeyURI) err = %v, want nil", err)
	}

	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}
	associatedData := []byte{0x01, 0x02}

	ctx := context.Background()
	buff := &bytes.Buffer{}
	err = handle.WriteWithContext(ctx, keyset.NewBinaryWriter(buff), kekAEADWithContext, associatedData)
	if err != nil {
		t.Fatalf("handle.WriteWithContext() err = %v, want nil", err)
	}
	encrypted := buff.Bytes()

	canceledCtx, cancel := context.WithCancelCause(ctx)
	causeErr := errors.New("cause error message")
	cancel(causeErr)

	_, err = keyset.ReadWithContext(canceledCtx, keyset.NewBinaryReader(bytes.NewBuffer(encrypted)), kekAEADWithContext, associatedData)
	if err == nil {
		t.Errorf("keyset.ReadWithContext() err = nil, want error")
	}
}

func TestPrimaryReturnsError(t *testing.T) {
	testCases := []struct {
		name   string
		handle *keyset.Handle
	}{
		{
			name:   "zero value handle",
			handle: &keyset.Handle{},
		},
		{
			name:   "nil handle",
			handle: nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.handle.Primary()
			if err == nil {
				t.Errorf("handle.Primary() err = nil, want err")
			}
		})
	}
}

func TestLenReturnsZero(t *testing.T) {
	testCases := []struct {
		name   string
		handle *keyset.Handle
	}{
		{
			name:   "zero value handle",
			handle: &keyset.Handle{},
		},
		{
			name:   "nil handle",
			handle: nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			length := tc.handle.Len()
			if length != 0 {
				t.Errorf("handle.Len() = %v, want 0", length)
			}
		})
	}
}

func TestPublicReturnsError(t *testing.T) {
	testCases := []struct {
		name   string
		handle *keyset.Handle
	}{
		{
			name:   "zero value handle",
			handle: &keyset.Handle{},
		},
		{
			name:   "nil handle",
			handle: nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.handle.Public()
			if err == nil {
				t.Errorf("handle.Public() err = nil, want err")
			}
		})
	}
}

func TestEntryReturnsError(t *testing.T) {
	testCases := []struct {
		name   string
		handle *keyset.Handle
	}{
		{
			name:   "zero value handle",
			handle: &keyset.Handle{},
		},
		{
			name:   "nil handle",
			handle: nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.handle.Entry(0)
			if err == nil {
				t.Errorf("handle.Entry(0) err = nil, want err")
			}
		})
	}
}

func TestKeysetInfoPanics(t *testing.T) {
	testCases := []struct {
		name   string
		handle *keyset.Handle
	}{
		{
			name:   "zero value handle",
			handle: &keyset.Handle{},
		},
		{
			name:   "nil handle",
			handle: nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil {
					t.Errorf("tc.handle.KeysetInfo() did not panic")
				}
			}()
			_ = tc.handle.KeysetInfo()
		})
	}
}

type unregisteredKeyParams struct{}

var _ key.Parameters = (*unregisteredKeyParams)(nil)

func (*unregisteredKeyParams) HasIDRequirement() bool { return true }
func (*unregisteredKeyParams) Equal(other key.Parameters) bool {
	_, ok := other.(*unregisteredKeyParams)
	return ok
}

type unregisteredKey struct {
	id     uint32
	secret string
}

var _ key.Key = (*unregisteredKey)(nil)

func (*unregisteredKey) Parameters() key.Parameters { return &unregisteredKeyParams{} }
func (k *unregisteredKey) IDRequirement() (uint32, bool) {
	return k.id, true
}
func (k *unregisteredKey) Equal(other key.Key) bool {
	o, ok := other.(*unregisteredKey)
	return ok && k.id == o.id && k.secret == o.secret
}
func (k *unregisteredKey) String() string { return k.secret }

func TestString(t *testing.T) {
	singleKeyHandle := mustCreateEqualTestHandle(t, []equalTestEntry{
		{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1234, status: keyset.Enabled, isPrimary: true},
	}, nil)
	multiKeyHandle := mustCreateEqualTestHandle(t, []equalTestEntry{
		{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1234, status: keyset.Disabled},
		{keyBytes: equalTestKeyBytes2, variant: keytest.VariantCrunchy, id: 4567, status: keyset.Enabled, isPrimary: true},
		{keyBytes: equalTestKeyBytes1, variant: keytest.VariantNoPrefix, id: 7890, status: keyset.Destroyed},
	}, nil)
	unregisteredKeyHandle, err := keyset.NewBuilder().
		AddKey(&unregisteredKey{id: 42, secret: "super-secret-unregistered-key"}, keyset.AsPrimary()).
		Build()
	if err != nil {
		t.Fatalf("keyset.NewBuilder().AddKey(unregisteredKey).Build() err = %v, want nil", err)
	}

	tests := []struct {
		name   string
		handle *keyset.Handle
		want   string
	}{
		{
			name:   "nil_handle",
			handle: nil,
			want:   "<nil>",
		},
		{
			name:   "empty_handle",
			handle: &keyset.Handle{},
			want:   "keyset.Handle{}",
		},
		{
			name:   "single_key",
			handle: singleKeyHandle,
			want:   "keyset.Handle{primary_key_id: 1234, entries: [{key_id: 1234, status: Enabled, key_type: *keytest.Key}]}",
		},
		{
			name:   "multiple_keys",
			handle: multiKeyHandle,
			want:   "keyset.Handle{primary_key_id: 4567, entries: [{key_id: 1234, status: Disabled, key_type: *keytest.Key}, {key_id: 4567, status: Enabled, key_type: *keytest.Key}, {key_id: 7890, status: Destroyed, key_type: *keytest.Key}]}",
		},
		{
			name:   "unregistered_key",
			handle: unregisteredKeyHandle,
			want:   "keyset.Handle{primary_key_id: 42, entries: [{key_id: 42, status: Enabled, key_type: *keyset_test.unregisteredKey}]}",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.handle.String(); got != tc.want {
				t.Errorf("%s: handle.String() = %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}

func TestString_DoesNotContainSecretMaterial(t *testing.T) {
	keySecret := []byte("secret-key-bytes")
	unregisteredSecret := "super-secret-unregistered-key"

	params := mustNewKeytestParameters(t, keytest.VariantTink)
	k, err := keytest.NewKey(secretdata.NewBytesFromData(keySecret, insecuresecretdataaccess.Token{}), 1234, params)
	if err != nil {
		t.Fatalf("keytest.NewKey() err = %v, want nil", err)
	}
	handle, err := keyset.NewBuilder().
		AddKey(k, keyset.AsPrimary()).
		AddKey(&unregisteredKey{id: 42, secret: unregisteredSecret}).
		Build()
	if err != nil {
		t.Fatalf("keyset.NewBuilder().AddKey(...).Build() err = %v, want nil", err)
	}

	got := handle.String()
	for _, secret := range []string{string(keySecret), hex.EncodeToString(keySecret), unregisteredSecret} {
		if strings.Contains(got, secret) {
			t.Errorf("handle.String() = %q, must not contain secret material %q", got, secret)
		}
	}
}

func TestStringGeneratesNoKeyExport(t *testing.T) {
	t.Cleanup(func() { internalregistry.ClearMonitoringClient() })
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}

	handle := mustCreateEqualTestHandle(t, equalTestEntries(), map[string]string{"foo": "bar"})
	_ = handle.String()
	if got := len(fakeClient.KeyExportsLogs()); got != 0 {
		t.Errorf("len(fakeClient.KeyExportsLogs()) after handle.String() = %d, want 0", got)
	}

	// Verify key exports are monitored for this handle.
	primary, err := handle.Primary()
	if err != nil {
		t.Fatalf("handle.Primary() err = %v, want nil", err)
	}
	_ = primary.Key()
	if got := len(fakeClient.KeyExportsLogs()); got != 1 {
		t.Errorf("len(fakeClient.KeyExportsLogs()) after primary.Key() = %d, want 1", got)
	}
}

func TestWriteReturnsError(t *testing.T) {
	keysetEncryptionHandle, err := keyset.NewHandle(aead.AES128GCMKeyTemplate())
	if err != nil {
		t.Errorf("keyset.NewHandle(aead.AES128GCMKeyTemplate()) err = %v, want nil", err)
	}
	keysetEncryptionAEAD, err := aead.New(keysetEncryptionHandle)
	if err != nil {
		t.Errorf("aead.New(keysetEncryptionHandle) err = %v, want nil", err)
	}
	testCases := []struct {
		name   string
		handle *keyset.Handle
	}{
		{
			name:   "zero value handle",
			handle: &keyset.Handle{},
		},
		{
			name:   "nil handle",
			handle: nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			buff := &bytes.Buffer{}
			if err := tc.handle.Write(keyset.NewBinaryWriter(buff), keysetEncryptionAEAD); err == nil {
				t.Error("handle.Write() err = nil, want err")
			}
		})
	}
}

func TestWriteWithAssociatedDataReturnsError(t *testing.T) {
	keysetEncryptionHandle, err := keyset.NewHandle(aead.AES128GCMKeyTemplate())
	if err != nil {
		t.Errorf("keyset.NewHandle(aead.AES128GCMKeyTemplate()) err = %v, want nil", err)
	}
	keysetEncryptionAEAD, err := aead.New(keysetEncryptionHandle)
	if err != nil {
		t.Errorf("aead.New(keysetEncryptionHandle) err = %v, want nil", err)
	}

	testCases := []struct {
		name   string
		handle *keyset.Handle
	}{
		{
			name:   "zero value handle",
			handle: &keyset.Handle{},
		},
		{
			name:   "nil handle",
			handle: nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			buff := &bytes.Buffer{}
			if err := tc.handle.WriteWithAssociatedData(keyset.NewBinaryWriter(buff), keysetEncryptionAEAD, []byte("aad")); err == nil {
				t.Error("handle.WriteWithAssociatedData() err = nil, want err")
			}
		})
	}
}

func TestWriteWithNoSecretsReturnsError(t *testing.T) {
	testCases := []struct {
		name   string
		handle *keyset.Handle
	}{
		{
			name:   "zero value handle",
			handle: &keyset.Handle{},
		},
		{
			name:   "nil handle",
			handle: nil,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			buff := &bytes.Buffer{}
			if err := tc.handle.WriteWithNoSecrets(keyset.NewBinaryWriter(buff)); err == nil {
				t.Error("handle.WriteWithNoSecrets() err = nil, want err")
			}
		})
	}
}

func mustCreatePublicPrivateKeysets(t *testing.T) (*keyset.Handle, *keyset.Handle) {
	t.Helper()
	km := keyset.NewManager()
	params, err := keytest.NewAsymmetricParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewAsymmetricParameters(keytest.VariantTink) err = %v, want nil", err)
	}
	id, err := km.AddNewKeyFromParameters(params)
	if err != nil {
		t.Fatalf("km.AddNewKeyFromParameters(params) err = %v, want nil", err)
	}
	err = km.SetPrimary(id)
	if err != nil {
		t.Fatalf("km.SetPrimary(id) err = %v, want nil", err)
	}
	privateHandle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	publicHandle, err := privateHandle.Public()
	if err != nil {
		t.Fatalf("privateHandle.Public() err = %v, want nil", err)
	}
	return privateHandle, publicHandle
}

func TestWriteAndReadWithNoSecrets(t *testing.T) {
	// Create a keyset that contains a public key.
	_, publicHandle := mustCreatePublicPrivateKeysets(t)

	buff := &bytes.Buffer{}
	err := publicHandle.WriteWithNoSecrets(keyset.NewBinaryWriter(buff))
	if err != nil {
		t.Fatalf("publicHandle.WriteWithNoSecrets() err = %v, want nil", err)
	}
	serialized := buff.Bytes()

	// Using ReadWithNoSecrets.
	handle2, err := keyset.ReadWithNoSecrets(keyset.NewBinaryReader(bytes.NewBuffer(serialized)))
	if err != nil {
		t.Fatalf("keyset.ReadWithNoSecrets() err = %v, want nil", err)
	}

	if diff := cmp.Diff(publicHandle, handle2); diff != "" {
		t.Fatalf("keyset.ReadWithNoSecrets() diff (-want +got): %v", diff)
	}

	// Using Read() and then NewHandleWithNoSecrets.
	reader := keyset.NewBinaryReader(bytes.NewBuffer(serialized))
	protoPublicKeyset, err := reader.Read()
	if err != nil {
		t.Fatalf("reader.Read() err = %v, want nil", err)
	}
	handle3, err := keyset.NewHandleWithNoSecrets(protoPublicKeyset)
	if err != nil {
		t.Fatalf("keyset.NewHandleWithNoSecrets() err = %v, want nil", err)
	}

	if diff := cmp.Diff(publicHandle, handle3); diff != "" {
		t.Errorf("keyset.NewHandleWithNoSecrets() diff (-want +got): %v", diff)
	}
}

func TestNewHandleWithNoSecretsFailsWithInvalidKeyset(t *testing.T) {
	for _, tc := range []struct {
		name   string
		keyset *tinkpb.Keyset
	}{
		{
			name:   "nil keyset",
			keyset: nil,
		},
		{
			name:   "empty keyset",
			keyset: &tinkpb.Keyset{},
		},
		{
			name: "keyset with destroyed key",
			keyset: &tinkpb.Keyset{
				Key: []*tinkpb.Keyset_Key{{
					Status: tinkpb.KeyStatusType_DESTROYED,
					KeyId:  7,
				}},
			},
		},
		{
			name: "keyset with no primary key",
			keyset: &tinkpb.Keyset{
				Key: []*tinkpb.Keyset_Key{{
					KeyData: &tinkpb.KeyData{
						TypeUrl:         "type.googleapis.com/google.crypto.tink.EcdsaPublicKey",
						Value:           []byte("x"),
						KeyMaterialType: tinkpb.KeyData_ASYMMETRIC_PUBLIC,
					},
					Status:           tinkpb.KeyStatusType_ENABLED,
					KeyId:            123,
					OutputPrefixType: tinkpb.OutputPrefixType_TINK,
				}},
			},
		},
		{
			name: "keyset with primary key not enabled",
			keyset: &tinkpb.Keyset{
				Key: []*tinkpb.Keyset_Key{{
					KeyData: &tinkpb.KeyData{
						TypeUrl:         "type.googleapis.com/google.crypto.tink.EcdsaPublicKey",
						Value:           []byte("x"),
						KeyMaterialType: tinkpb.KeyData_ASYMMETRIC_PUBLIC,
					},
					Status:           tinkpb.KeyStatusType_DISABLED,
					KeyId:            123,
					OutputPrefixType: tinkpb.OutputPrefixType_TINK,
				}},
				PrimaryKeyId: 123,
			},
		},
	} {
		t.Run(fmt.Sprintf("keyset=%v", tc.name), func(t *testing.T) {
			if _, err := keyset.NewHandleWithNoSecrets(tc.keyset); err == nil {
				t.Errorf("keyset.NewHandleWithNoSecrets(tc.keyset) err = nil, want error")
			}
		})
	}
}

func TestWriteWithNoSecretsFailsWithSymmetricSecretKey(t *testing.T) {
	// Create a keyset that contains a symmetric secret key.
	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}

	buff := &bytes.Buffer{}
	err = handle.WriteWithNoSecrets(keyset.NewBinaryWriter(buff))
	if err == nil {
		t.Error("handle.WriteWithNoSecrets() = nil, want error")
	}
}

func TestReadWithNoSecretsFailsWithSymmetricSecretKey(t *testing.T) {
	// Create a keyset that contains a symmetric secret key.
	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}
	buff := &bytes.Buffer{}
	err = testkeyset.Write(handle, keyset.NewBinaryWriter(buff))
	if err != nil {
		t.Fatalf("insecurecleartextkeyset.Write(handle, keyset.NewBinaryWriter(buff)) err = %v, want nil", err)
	}
	serialized := buff.Bytes()

	_, err = keyset.ReadWithNoSecrets(keyset.NewBinaryReader(bytes.NewBuffer(serialized)))
	if err == nil {
		t.Error("keyset.ReadWithNoSecrets() = nil, want error")
	}
}

func TestWriteWithNoSecretsFailsWithPrivateKey(t *testing.T) {
	// Create a keyset that contains a private key.
	privateHandle, _ := mustCreatePublicPrivateKeysets(t)

	buff := &bytes.Buffer{}
	if err := privateHandle.WriteWithNoSecrets(keyset.NewBinaryWriter(buff)); err == nil {
		t.Error("handle.WriteWithNoSecrets() = nil, want error")
	}
}

func TestReadWithNoSecretsFailsWithPrivateKey(t *testing.T) {
	// Create a keyset that contains a private key.
	privateHandle, _ := mustCreatePublicPrivateKeysets(t)
	buff := &bytes.Buffer{}
	err := testkeyset.Write(privateHandle, keyset.NewBinaryWriter(buff))
	if err != nil {
		t.Fatalf("insecurecleartextkeyset.Write(handle, keyset.NewBinaryWriter(buff)) err = %v, want nil", err)
	}
	serialized := buff.Bytes()

	_, err = keyset.ReadWithNoSecrets(keyset.NewBinaryReader(bytes.NewBuffer(serialized)))
	if err == nil {
		t.Error("keyset.ReadWithNoSecrets() = nil, want error")
	}
}

func TestNewHandleWithNoSecretsFailsWithRelabeledSymmetricKey(t *testing.T) {
	templates := map[string]*tinkpb.KeyTemplate{
		"HMAC":         mac.HMACSHA256Tag128KeyTemplate(),
		"AES-CMAC":     mac.AESCMACTag128KeyTemplate(),
		"HMAC PRF":     prf.HMACSHA256PRFKeyTemplate(),
		"HKDF PRF":     prf.HKDFSHA256PRFKeyTemplate(),
		"AES-CMAC PRF": prf.AESCMACPRFKeyTemplate(),
	}
	for name, template := range templates {
		handle, err := keyset.NewHandle(template)
		if err != nil {
			t.Fatalf("%s: keyset.NewHandle() err = %v, want nil", name, err)
		}
		for _, materialType := range []tinkpb.KeyData_KeyMaterialType{
			tinkpb.KeyData_ASYMMETRIC_PUBLIC,
			tinkpb.KeyData_REMOTE,
		} {
			ks := testkeyset.KeysetMaterial(handle)
			ks.Key[0].KeyData.KeyMaterialType = materialType
			if _, err := keyset.NewHandleWithNoSecrets(ks); err == nil {
				t.Errorf("%s with material type %v: NewHandleWithNoSecrets() err = nil, want error", name, materialType)
			}
		}
		// UNKNOWN_KEYMATERIAL stays accepted on the cleartext path for
		// compatibility with other Tink implementations.
		ks := testkeyset.KeysetMaterial(handle)
		ks.Key[0].KeyData.KeyMaterialType = tinkpb.KeyData_UNKNOWN_KEYMATERIAL
		serialized, err := proto.Marshal(ks)
		if err != nil {
			t.Fatalf("%s: proto.Marshal() err = %v, want nil", name, err)
		}
		if _, err := insecurecleartextkeyset.Read(keyset.NewBinaryReader(bytes.NewBuffer(serialized))); err != nil {
			t.Errorf("%s with UNKNOWN_KEYMATERIAL: insecurecleartextkeyset.Read() err = %v, want nil", name, err)
		}
	}
}

func TestWriteAndReadWithNoSecretsFailsWithUnknownKeyMaterial(t *testing.T) {
	// Create a keyset that contains unknown key material.
	keyData := testutil.NewKeyData("some type url", []byte{0}, tinkpb.KeyData_UNKNOWN_KEYMATERIAL)
	key := testutil.NewKey(keyData, tinkpb.KeyStatusType_ENABLED, 1, tinkpb.OutputPrefixType_TINK)
	ks := testutil.NewKeyset(1, []*tinkpb.Keyset_Key{key})
	handle, err := testkeyset.NewHandle(ks)
	if err != nil {
		t.Fatal(err)
	}
	serialized, err := proto.Marshal(ks)
	if err != nil {
		t.Fatal(err)
	}

	buff := &bytes.Buffer{}
	err = handle.WriteWithNoSecrets(keyset.NewBinaryWriter(buff))
	if err == nil {
		t.Error("handle.WriteWithNoSecrets() = nil, want error")
	}

	_, err = keyset.ReadWithNoSecrets(keyset.NewBinaryReader(bytes.NewBuffer(serialized)))
	if err == nil {
		t.Error("handle.ReadWithNoSecrets() = nil, want error")
	}
}

func TestKeysetInfo(t *testing.T) {
	param1, err := keytest.NewParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewParameters(%v) err = %v, want nil", keytest.VariantTink, err)
	}
	key1, err := keytest.NewKey(secretdata.NewBytesFromData([]byte("0123456789012345"), insecuresecretdataaccess.Token{}), 1234, param1)
	if err != nil {
		t.Fatalf("keytest.NewKey() err = %v, want nil", err)
	}
	param2, err := keytest.NewParameters(keytest.VariantCrunchy)
	if err != nil {
		t.Fatalf("keytest.NewParameters(%v) err = %v, want nil", keytest.VariantCrunchy, err)
	}
	key2, err := keytest.NewKey(secretdata.NewBytesFromData([]byte("5678901234562233"), insecuresecretdataaccess.Token{}), 4567, param2)
	if err != nil {
		t.Fatalf("keytest.NewKey() err = %v, want nil", err)
	}

	manager := keyset.NewManager()
	_, err = manager.AddKeyWithOpts(key1, internalapi.Token{}, keyset.WithStatus(keyset.Disabled))
	if err != nil {
		t.Fatalf("manager.AddKeyWithOpts() err = %v, want nil", err)
	}
	_, err = manager.AddKeyWithOpts(key2, internalapi.Token{}, keyset.AsPrimary())
	if err != nil {
		t.Fatalf("manager.AddKeyWithOpts() err = %v, want nil", err)
	}
	legacyKeyID, err := manager.Add(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("manager.Add(%v) err = %v, want nil", keytest.TinkLegacyKeyTemplate(), err)
	}

	handle, err := manager.Handle()

	if err != nil {
		t.Errorf("unexpected error: %s", err)
	}
	gotInfo := handle.KeysetInfo()

	wantInfo := &tinkpb.KeysetInfo{
		PrimaryKeyId: 4567,
		KeyInfo: []*tinkpb.KeysetInfo_KeyInfo{
			&tinkpb.KeysetInfo_KeyInfo{
				KeyId:            1234,
				Status:           tinkpb.KeyStatusType_DISABLED,
				TypeUrl:          "type.googleapis.com/google.crypto.tink.TestOnlyKey",
				OutputPrefixType: tinkpb.OutputPrefixType_TINK,
			},
			&tinkpb.KeysetInfo_KeyInfo{
				KeyId:            4567,
				Status:           tinkpb.KeyStatusType_ENABLED,
				TypeUrl:          "type.googleapis.com/google.crypto.tink.TestOnlyKey",
				OutputPrefixType: tinkpb.OutputPrefixType_CRUNCHY,
			},
			&tinkpb.KeysetInfo_KeyInfo{
				KeyId:            legacyKeyID,
				Status:           tinkpb.KeyStatusType_ENABLED,
				TypeUrl:          "type.googleapis.com/google.crypto.tink.TestOnlyLegacyKey",
				OutputPrefixType: tinkpb.OutputPrefixType_TINK,
			},
		},
	}
	if diff := cmp.Diff(wantInfo, gotInfo, protocmp.Transform()); diff != "" {
		t.Errorf("handle.KeysetInfo() returned unexpected diff (-want +got):\n%s", diff)
	}
}

func TestLenWithOneKey(t *testing.T) {
	template := keytest.TinkLegacyKeyTemplate()
	handle, err := keyset.NewHandle(template)
	if err != nil {
		t.Fatalf("keyset.NewHandle(%v) err = %v, want nil", template, err)
	}
	if handle.Len() != 1 {
		t.Errorf("handle.Len() = %d, want 1", handle.Len())
	}
}

func TestLenWithMultipleKeys(t *testing.T) {
	ks := &tinkpb.Keyset{
		Key: []*tinkpb.Keyset_Key{
			testutil.NewDummyKey(1, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			testutil.NewDummyKey(2, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			testutil.NewDummyKey(3, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			testutil.NewDummyKey(4, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
		},
		PrimaryKeyId: 1,
	}
	handle, err := testkeyset.NewHandle(ks)
	if err != nil {
		t.Fatalf("testkeyset.NewHandle(%v) err = %v, want nil", ks, err)
	}
	if handle.Len() != len(ks.Key) {
		t.Errorf("handle.Len() = %d, want %d", handle.Len(), len(ks.Key))
	}
}

func TestEntryReturnsCorrectKey(t *testing.T) {
	ks := &tinkpb.Keyset{
		Key: []*tinkpb.Keyset_Key{
			testutil.NewDummyKey(0, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			testutil.NewDummyKey(1, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			testutil.NewDummyKey(2, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			testutil.NewDummyKey(3, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			testutil.NewDummyKey(4, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
		},
		PrimaryKeyId: 2,
	}
	handle, err := testkeyset.NewHandle(ks)
	if err != nil {
		t.Fatalf("testkeyset.NewHandle(%v) err = %v, want nil", ks, err)
	}

	for i := 0; i < handle.Len(); i++ {
		entry, err := handle.Entry(i)
		if err != nil {
			t.Errorf("handle.Entry(%d) err = %v, want nil", i, err)
		}
		if int(entry.KeyID()) != i {
			t.Errorf("entry.KeyID() = %v, want %v", entry.KeyID(), i)
		}
		if wantIsPrimary := i == 2; entry.IsPrimary() != wantIsPrimary {
			t.Errorf("entry.IsPrimary() = %v, want %v", entry.IsPrimary(), wantIsPrimary)
		}
		if entry.KeyStatus() != keyset.Enabled {
			t.Errorf("entry.KeyStatus() = %v, want Enabled", entry.KeyStatus())
		}
	}
}

func TestEntryFailsIfIndexOutOfRange(t *testing.T) {
	ks := &tinkpb.Keyset{
		Key: []*tinkpb.Keyset_Key{
			testutil.NewDummyKey(1, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			testutil.NewDummyKey(2, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			testutil.NewDummyKey(3, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			testutil.NewDummyKey(4, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
		},
		PrimaryKeyId: 1,
	}
	handle, err := testkeyset.NewHandle(ks)
	if err != nil {
		t.Fatalf("testkeyset.NewHandle(%v) err = %v, want nil", ks, err)
	}
	_, err = handle.Entry(-1)
	if err == nil {
		t.Error("handle.Entry(-1) err = nil, want error")
	}
	_, err = handle.Entry(handle.Len())
	if err == nil {
		t.Errorf("handle.Entry(%d) err = nil, want error", handle.Len())
	}
}

func TestPrimaryReturnsPrimaryKey(t *testing.T) {
	primaryKey := testutil.NewDummyKey(2, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK)
	ks := &tinkpb.Keyset{
		Key: []*tinkpb.Keyset_Key{
			testutil.NewDummyKey(1, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
			primaryKey,
			testutil.NewDummyKey(3, tinkpb.KeyStatusType_ENABLED, tinkpb.OutputPrefixType_TINK),
		},
		PrimaryKeyId: 2,
	}
	handle, err := testkeyset.NewHandle(ks)
	if err != nil {
		t.Fatalf("testkeyset.NewHandle(%v) err = %v, want nil", ks, err)
	}
	primaryEntry, err := handle.Primary()
	if err != nil {
		t.Fatalf("handle.Primary() err = %v, want nil", err)
	}
	if primaryEntry.KeyID() != 2 {
		t.Errorf("primaryEntry.KeyID() = %v, want 2", primaryEntry.KeyID())
	}
	if primaryEntry.KeyStatus() != keyset.Enabled {
		t.Errorf("primaryEntry.KeyStatus() = %v, want Enabled", primaryEntry.KeyStatus())
	}
	primaryProtoKey, ok := primaryEntry.Key().(*protoserialization.FallbackProtoKey)
	if !ok {
		t.Fatalf("type mismatch: got %T, want *protoserialization.FallbackProtoKey", primaryEntry.Key())
	}

	primaryKeySerialization := protoserialization.GetKeySerialization(primaryProtoKey)
	wantKeySerialization, err := protoserialization.NewKeySerialization(primaryKey.GetKeyData(), primaryKey.GetOutputPrefixType(), primaryKey.GetKeyId())
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization(%v) err = %v, want nil", primaryKey, err)
	}
	if !primaryKeySerialization.Equal(wantKeySerialization) {
		t.Errorf("primaryKeySerialization = %v, want %v", primaryKeySerialization, wantKeySerialization)
	}
	// Check that is the same as Entry(1).
	entry, err := handle.Entry(1)
	if err != nil {
		t.Fatalf("handle.Entry(1) err = %v, want nil", err)
	}
	entryProtoKey, ok := entry.Key().(*protoserialization.FallbackProtoKey)
	if !ok {
		t.Fatalf("type mismatch: got %T, want *protoserialization.FallbackProtoKey", entry.Key())
	}
	entryKeySerialization := protoserialization.GetKeySerialization(entryProtoKey)
	if !entryKeySerialization.Equal(wantKeySerialization) {
		t.Errorf("entryKeySerialization = %v, want %v", entryKeySerialization, wantKeySerialization)
	}
}

func mustCreatePrivateKeysetForThreadSafetyTests(t *testing.T) *keyset.Handle {
	t.Helper()
	params, err := keytest.NewAsymmetricParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewAsymmetricParameters() err = %v, want nil", err)
	}
	manager := keyset.NewManager()
	// Add 10 keys. Last one is the primary.
	for i := 0; i < 10; i++ {
		keyID, err := manager.AddNewKeyFromParameters(params)
		if err != nil {
			t.Fatalf("manager.AddNewKeyFromParameters(params) err = %v, want nil", err)
		}
		if err = manager.SetPrimary(keyID); err != nil {
			t.Fatalf("manager.SetPrimary(%v) err = %v, want nil", keyID, err)
		}
	}
	h, err := manager.Handle()
	if err != nil {
		t.Fatalf("manager.Handle() err = %v, want nil", err)
	}
	return h
}

func TestPrimaryIsThreadSafe(t *testing.T) {
	handle := mustCreatePrivateKeysetForThreadSafetyTests(t)
	for i := 0; i < 50; i++ {
		t.Run(fmt.Sprintf("entry %d", i), func(t *testing.T) {
			t.Parallel()
			_, err := handle.Primary()
			if err != nil {
				t.Fatalf("handle.Primary() err = %v, want nil", err)
			}
		})
	}
}

func TestEntryIsThreadSafe(t *testing.T) {
	handle := mustCreatePrivateKeysetForThreadSafetyTests(t)
	for i := 0; i < 50; i++ {
		t.Run(fmt.Sprintf("entry %d", i), func(t *testing.T) {
			t.Parallel()
			_, err := handle.Entry(0) // Index doesn't matter.
			if err != nil {
				t.Fatalf("handle.Entry() err = %v, want nil", err)
			}
		})
	}
}

func TestKeysetInfoIsThreadSafe(t *testing.T) {
	handle := mustCreatePrivateKeysetForThreadSafetyTests(t)
	for i := 0; i < 50; i++ {
		t.Run(fmt.Sprintf("entry %d", i), func(t *testing.T) {
			t.Parallel()
			if handle.KeysetInfo() == nil {
				t.Fatalf("handle.KeysetInfo() == nul, want non-nil")
			}
		})
	}
}

func TestPublicKeysetHasPrimaryKey(t *testing.T) {
	handle := mustCreatePrivateKeysetForThreadSafetyTests(t)
	publicHandle, err := handle.Public()
	if err != nil {
		t.Fatalf("handle.Public() err = %v, want nil", err)
	}
	if _, err := publicHandle.Primary(); err != nil {
		t.Errorf("publicHandle.Primary() err = %v, want nil", err)
	}
}

func TestPublicIsThreadSafe(t *testing.T) {
	handle := mustCreatePrivateKeysetForThreadSafetyTests(t)
	for i := 0; i < 50; i++ {
		t.Run(fmt.Sprintf("entry %d", i), func(t *testing.T) {
			t.Parallel()
			_, err := handle.Public()
			if err != nil {
				t.Fatalf("handle.Public() err = %v, want nil", err)
			}
		})
	}
}

func TestWriteIsThreadSafe(t *testing.T) {
	handle := mustCreatePrivateKeysetForThreadSafetyTests(t)
	keysetEncryptionHandle, err := keyset.NewHandle(aead.AES128GCMKeyTemplate())
	if err != nil {
		t.Errorf("keyset.NewHandle(aead.AES128GCMKeyTemplate()) err = %v, want nil", err)
	}
	for i := 0; i < 50; i++ {
		t.Run(fmt.Sprintf("entry %d", i), func(t *testing.T) {
			t.Parallel()
			keysetEncryptionAead, err := aead.New(keysetEncryptionHandle)
			if err != nil {
				t.Errorf("aead.New(keysetEncryptionHandle) err = %v, want nil", err)
			}
			buff := &bytes.Buffer{}
			err = handle.Write(keyset.NewBinaryWriter(buff), keysetEncryptionAead)
			if err != nil {
				t.Fatalf("handle.Write() err = %v, want nil", err)
			}
		})
	}
}

func TestWriteWithAssociatedDataIsThreadSafe(t *testing.T) {
	handle := mustCreatePrivateKeysetForThreadSafetyTests(t)
	keysetEncryptionHandle, err := keyset.NewHandle(aead.AES128GCMKeyTemplate())
	if err != nil {
		t.Errorf("keyset.NewHandle(aead.AES128GCMKeyTemplate()) err = %v, want nil", err)
	}
	associatedData := []byte{0x01, 0x02}
	for i := 0; i < 50; i++ {
		t.Run(fmt.Sprintf("entry %d", i), func(t *testing.T) {
			t.Parallel()
			buff := &bytes.Buffer{}
			keysetEncryptionAead, err := aead.New(keysetEncryptionHandle)
			if err != nil {
				t.Errorf("aead.New(keysetEncryptionHandle) err = %v, want nil", err)
			}
			if err := handle.WriteWithAssociatedData(keyset.NewBinaryWriter(buff), keysetEncryptionAead, associatedData); err != nil {
				t.Fatalf("handle.WriteWithAssociatedData(keyset.NewBinaryWriter(buff), keysetEncryptionAead, associatedData) err = %v, want nil", err)
			}
		})
	}
}

func TestWriteWithNoSecretsIsThreadSafe(t *testing.T) {
	handle := mustCreatePrivateKeysetForThreadSafetyTests(t)
	publicHandle, err := handle.Public()
	if err != nil {
		t.Fatalf("manager.Public() err = %v, want nil", err)
	}
	for i := 0; i < 50; i++ {
		t.Run(fmt.Sprintf("entry %d", i), func(t *testing.T) {
			t.Parallel()
			buff := &bytes.Buffer{}
			if err := publicHandle.WriteWithNoSecrets(keyset.NewBinaryWriter(buff)); err != nil {
				t.Fatalf("publicHandle.WriteWithNoSecrets(keyset.NewBinaryWriter(buff)) err = %v, want nil", err)
			}
		})
	}
}

func mustCreateKeysetHandleForMonitoringTests(t *testing.T, annotations map[string]string) (*keyset.Handle, uint32, uint32) {
	t.Helper()
	km := keyset.NewManager()
	params, err := keytest.NewAsymmetricParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewAsymmetricParameters() err = %v, want nil", err)
	}
	keyID1, err := km.AddNewKeyFromParameters(params)
	if err != nil {
		t.Fatalf("km.AddNewKeyFromParameters(%v) err = %v, want nil", params, err)
	}
	keyID2, err := km.AddNewKeyFromParameters(params)
	if err != nil {
		t.Fatalf("km.AddNewKeyFromParameters(%v) err = %v, want nil", params, err)
	}
	if err = km.SetPrimary(keyID1); err != nil {
		t.Fatalf("km.SetPrimary(%v) err = %v, want nil", keyID1, err)
	}
	if err := km.SetAnnotations(annotations); err != nil {
		t.Fatalf("km.SetAnnotations() err = %v, want nil", err)
	}
	h, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	return h, keyID1, keyID2
}

// wantKeyExportKeysetInfo returns the monitoring keyset info expected for
// handles created by mustCreateKeysetHandleForMonitoringTests.
func wantKeyExportKeysetInfo(t *testing.T, handle *keyset.Handle, keyID1, keyID2 uint32) *monitoring.KeysetInfo {
	t.Helper()
	var keys []key.Key
	for i := 0; i < handle.Len(); i++ {
		entry, err := handle.Entry(i)
		if err != nil {
			t.Fatalf("handle.Entry(%d) err = %v, want nil", i, err)
		}
		keys = append(keys, entry.ToUnmonitoredEntry(internalapi.Token{}).Key())
	}
	if len(keys) != 2 {
		t.Fatalf("handle.Len() = %d, want 2", len(keys))
	}
	return &monitoring.KeysetInfo{
		Annotations:  map[string]string{"foo": "bar"},
		PrimaryKeyID: keyID1,
		Entries: []*monitoring.Entry{
			{Status: monitoring.Enabled, KeyID: keyID1, Key: keys[0]},
			{Status: monitoring.Enabled, KeyID: keyID2, Key: keys[1]},
		},
	}
}

func TestKeyExportMonitoring(t *testing.T) {
	defer internalregistry.ClearMonitoringClient()
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}
	handle, keyID1, keyID2 := mustCreateKeysetHandleForMonitoringTests(t, map[string]string{"foo": "bar"})
	// Export all keys.
	if got, want := len(fakeClient.Events()), 0; got != want {
		t.Errorf("len(fakeClient.Events()) = %d, want %d", got, want)
	}
	if got, want := len(fakeClient.Failures()), 0; got != want {
		t.Errorf("len(fakeClient.Failures()) = %d, want %d", got, want)
	}
	if got, want := len(fakeClient.KeyExportsLogs()), 0; got != want {
		t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want %d", got, want)
	}
	for i := 0; i < handle.Len(); i++ {
		entry, err := handle.Entry(i)
		if err != nil {
			t.Fatalf("handle.Entry(%d) err = %v, want nil", i, err)
		}
		_ = entry.Key()
		if got, want := len(fakeClient.KeyExportsLogs()), i+1; got != want {
			t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want %d", got, want)
		}
	}

	info := wantKeyExportKeysetInfo(t, handle, keyID1, keyID2)

	want := []*fakemonitoring.LogKeyExport{
		&fakemonitoring.LogKeyExport{
			KeyID: keyID1,
			Context: &monitoring.Context{
				Primitive:   "keyset_handle",
				APIFunction: "get_key",
				KeysetInfo:  info,
			},
		},
		&fakemonitoring.LogKeyExport{
			KeyID: keyID2,
			Context: &monitoring.Context{
				Primitive:   "keyset_handle",
				APIFunction: "get_key",
				KeysetInfo:  info,
			},
		},
	}
	if diff := cmp.Diff(want, fakeClient.KeyExportsLogs(), protocmp.Transform()); diff != "" {
		t.Errorf("fakeClient.KeyExportsLogs() returned unexpected diff (-want +got):\n%s", diff)
	}
}

func TestKeyExportMonitoring_keysetMaterial(t *testing.T) {
	defer internalregistry.ClearMonitoringClient()
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}

	handle, keyID1, keyID2 := mustCreateKeysetHandleForMonitoringTests(t, map[string]string{"foo": "bar"})

	if got, want := len(fakeClient.Events()), 0; got != want {
		t.Errorf("len(fakeClient.Events()) = %d, want %d", got, want)
	}
	if got, want := len(fakeClient.Failures()), 0; got != want {
		t.Errorf("len(fakeClient.Failures()) = %d, want %d", got, want)
	}
	if got, want := len(fakeClient.KeyExportsLogs()), 0; got != want {
		t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want %d", got, want)
	}

	// Export all keys.
	_ = internal.KeysetMaterial.(func(h *keyset.Handle) *tinkpb.Keyset)(handle)

	info := wantKeyExportKeysetInfo(t, handle, keyID1, keyID2)

	want := []*fakemonitoring.LogKeyExport{
		&fakemonitoring.LogKeyExport{
			KeyID: keyID1,
			Context: &monitoring.Context{
				Primitive:   "keyset_handle",
				APIFunction: "get_key",
				KeysetInfo:  info,
			},
		},
		&fakemonitoring.LogKeyExport{
			KeyID: keyID2,
			Context: &monitoring.Context{
				Primitive:   "keyset_handle",
				APIFunction: "get_key",
				KeysetInfo:  info,
			},
		},
	}
	if diff := cmp.Diff(want, fakeClient.KeyExportsLogs(), protocmp.Transform()); diff != "" {
		t.Errorf("fakeClient.KeyExportsLogs() returned unexpected diff (-want +got):\n%s", diff)
	}
}

func TestKeyExportMonitoring_StatusesAndNonFirstPrimary(t *testing.T) {
	defer internalregistry.ClearMonitoringClient()
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}

	annotations := map[string]string{"foo": "bar", "zoo": "far"}
	handle := mustCreateEqualTestHandle(t, []equalTestEntry{
		{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 111, status: keyset.Disabled},
		{keyBytes: equalTestKeyBytes2, variant: keytest.VariantNoPrefix, id: 222, status: keyset.Enabled, isPrimary: true},
		{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 333, status: keyset.Destroyed},
	}, annotations)

	var keys []key.Key
	for i := 0; i < handle.Len(); i++ {
		entry, err := handle.Entry(i)
		if err != nil {
			t.Fatalf("handle.Entry(%d) err = %v, want nil", i, err)
		}
		keys = append(keys, entry.Key())
	}

	wantInfo := &monitoring.KeysetInfo{
		Annotations:  annotations,
		PrimaryKeyID: 222,
		Entries: []*monitoring.Entry{
			{Status: monitoring.Disabled, KeyID: 111, Key: keys[0]},
			{Status: monitoring.Enabled, KeyID: 222, Key: keys[1]},
			{Status: monitoring.Destroyed, KeyID: 333, Key: keys[2]},
		},
	}
	want := []*fakemonitoring.LogKeyExport{
		{KeyID: 111, Context: &monitoring.Context{Primitive: "keyset_handle", APIFunction: "get_key", KeysetInfo: wantInfo}},
		{KeyID: 222, Context: &monitoring.Context{Primitive: "keyset_handle", APIFunction: "get_key", KeysetInfo: wantInfo}},
		{KeyID: 333, Context: &monitoring.Context{Primitive: "keyset_handle", APIFunction: "get_key", KeysetInfo: wantInfo}},
	}
	if diff := cmp.Diff(want, fakeClient.KeyExportsLogs(), protocmp.Transform()); diff != "" {
		t.Errorf("fakeClient.KeyExportsLogs() returned unexpected diff (-want +got):\n%s", diff)
	}
}

// Not monitored if no annotations are set.
func TestKeyExportNotMonitored(t *testing.T) {
	defer internalregistry.ClearMonitoringClient()
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}

	handle, _, _ := mustCreateKeysetHandleForMonitoringTests(t, nil)

	// Export all keys.
	if got, want := len(fakeClient.KeyExportsLogs()), 0; got != want {
		t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want %d", got, want)
	}
	for i := 0; i < handle.Len(); i++ {
		entry, err := handle.Entry(i)
		if err != nil {
			t.Fatalf("handle.Entry(%d) err = %v, want nil", i, err)
		}
		_ = entry.Key()
		if got, want := len(fakeClient.KeyExportsLogs()), 0; got != want {
			t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want %d", got, want)
		}
	}

	if fakeClient.KeyExportsLogs() != nil {
		t.Errorf("fakeClient.KeyExportsLogs() = %v, want nil", fakeClient.KeyExportsLogs())
	}
}

func TestWriteGeneratesNoKeyExport(t *testing.T) {
	defer internalregistry.ClearMonitoringClient()
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}

	handle, _, _ := mustCreateKeysetHandleForMonitoringTests(t, map[string]string{"foo": "bar"})

	if fakeClient.KeyExportsLogs() != nil {
		t.Errorf("fakeClient.KeyExportsLogs() = %v, want nil", fakeClient.KeyExportsLogs())
	}
	keysetEncryptionAEAD, err := fakekms.NewAEAD(fakeKeyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEAD(fakeKeyURI) err = %v, want nil", err)
	}
	buf1 := &bytes.Buffer{}
	if err := handle.Write(keyset.NewBinaryWriter(buf1), keysetEncryptionAEAD); err != nil {
		t.Fatalf("handle.Write() err = %v, want nil", err)
	}
	buf2 := &bytes.Buffer{}
	if err := handle.WriteWithAssociatedData(keyset.NewBinaryWriter(buf2), keysetEncryptionAEAD, []byte("AssociatedData")); err != nil {
		t.Fatalf("handle.WriteWithAssociatedData() err = %v, want nil", err)
	}
	keysetEncryptionAEADWithContext, err := fakekms.NewAEADWithContext(fakeKeyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(fakeKeyURI) err = %v, want nil", err)
	}
	buf3 := &bytes.Buffer{}
	if err := handle.WriteWithContext(context.Background(), keyset.NewBinaryWriter(buf3), keysetEncryptionAEADWithContext, []byte("AssociatedData")); err != nil {
		t.Fatalf("handle.WriteWithContext() err = %v, want nil", err)
	}
	publicHandle, err := handle.Public()
	if err != nil {
		t.Fatalf("handle.Public() err = %v, want nil", err)
	}
	buf4 := &bytes.Buffer{}
	if err := publicHandle.WriteWithNoSecrets(keyset.NewBinaryWriter(buf4)); err != nil {
		t.Fatalf("publicHandle.WriteWithNoSecrets() err = %v, want nil", err)
	}

	if fakeClient.KeyExportsLogs() != nil {
		t.Errorf("fakeClient.KeyExportsLogs() = %v, want nil", fakeClient.KeyExportsLogs())
	}
}

var (
	equalTestKeyBytes1 = []byte("0123456789abcdef")
	equalTestKeyBytes2 = []byte("fedcba9876543210")
)

// equalTestEntry describes a keyset entry holding a keytest key.
type equalTestEntry struct {
	keyBytes []byte
	variant  keytest.Variant
	// id is the ID of the entry in the keyset. If variant has an ID requirement,
	// this is also the ID requirement of the key.
	id        uint32
	status    keyset.KeyStatus
	isPrimary bool
}

func mustCreateEqualTestHandle(t *testing.T, entries []equalTestEntry, annotations map[string]string) *keyset.Handle {
	t.Helper()
	km := keyset.NewManager()
	for _, e := range entries {
		params, err := keytest.NewParameters(e.variant)
		if err != nil {
			t.Fatalf("keytest.NewParameters(%v) err = %v, want nil", e.variant, err)
		}
		idRequirement := e.id
		if !params.HasIDRequirement() {
			idRequirement = 0
		}
		key, err := keytest.NewKey(secretdata.NewBytesFromData(e.keyBytes, insecuresecretdataaccess.Token{}), idRequirement, params)
		if err != nil {
			t.Fatalf("keytest.NewKey() err = %v, want nil", err)
		}
		opts := []keyset.KeyOpts{keyset.WithFixedID(e.id), keyset.WithStatus(e.status)}
		if e.isPrimary {
			opts = append(opts, keyset.AsPrimary())
		}
		if _, err := km.AddKeyWithOpts(key, internalapi.Token{}, opts...); err != nil {
			t.Fatalf("km.AddKeyWithOpts() err = %v, want nil", err)
		}
	}
	if annotations != nil {
		if err := km.SetAnnotations(annotations); err != nil {
			t.Fatalf("km.SetAnnotations() err = %v, want nil", err)
		}
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	return handle
}

// equalTestEntries returns the entries of a keyset with a primary key and a
// disabled key.
func equalTestEntries() []equalTestEntry {
	return []equalTestEntry{
		{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
		{keyBytes: equalTestKeyBytes2, variant: keytest.VariantNoPrefix, id: 2, status: keyset.Disabled},
	}
}

func mustSerializeHandle(t *testing.T, handle *keyset.Handle) []byte {
	t.Helper()
	buf := &bytes.Buffer{}
	if err := insecurecleartextkeyset.Write(handle, keyset.NewBinaryWriter(buf)); err != nil {
		t.Fatalf("insecurecleartextkeyset.Write() err = %v, want nil", err)
	}
	return buf.Bytes()
}

func TestHandleEqual_SameEntries(t *testing.T) {
	handle1 := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	handle2 := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	if got, want := handle1.Equal(handle1), true; got != want {
		t.Errorf("handle1.Equal(handle1) = %v, want %v", got, want)
	}
	if got, want := handle1.Equal(handle2), true; got != want {
		t.Errorf("handle1.Equal(handle2) = %v, want %v", got, want)
	}
	if got, want := handle2.Equal(handle1), true; got != want {
		t.Errorf("handle2.Equal(handle1) = %v, want %v", got, want)
	}
}

func TestHandleEqual_SerializedAndParsed(t *testing.T) {
	handle := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	serialized := mustSerializeHandle(t, handle)

	parsed, err := insecurecleartextkeyset.Read(keyset.NewBinaryReader(bytes.NewReader(serialized)))
	if err != nil {
		t.Fatalf("insecurecleartextkeyset.Read() err = %v, want nil", err)
	}
	if got, want := handle.Equal(parsed), true; got != want {
		t.Errorf("handle.Equal(parsed) = %v, want %v", got, want)
	}
	if got, want := parsed.Equal(handle), true; got != want {
		t.Errorf("parsed.Equal(handle) = %v, want %v", got, want)
	}
}

func TestHandleEqual_IgnoresAnnotations(t *testing.T) {
	handle := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	serialized := mustSerializeHandle(t, handle)

	annotated, err := insecurecleartextkeyset.Read(keyset.NewBinaryReader(bytes.NewReader(serialized)), keyset.WithAnnotations(map[string]string{"foo": "bar"}))
	if err != nil {
		t.Fatalf("insecurecleartextkeyset.Read() err = %v, want nil", err)
	}
	otherAnnotated, err := insecurecleartextkeyset.Read(keyset.NewBinaryReader(bytes.NewReader(serialized)), keyset.WithAnnotations(map[string]string{"baz": "qux"}))
	if err != nil {
		t.Fatalf("insecurecleartextkeyset.Read() err = %v, want nil", err)
	}
	if got, want := handle.Equal(annotated), true; got != want {
		t.Errorf("handle.Equal(annotated) = %v, want %v", got, want)
	}
	if got, want := annotated.Equal(handle), true; got != want {
		t.Errorf("annotated.Equal(handle) = %v, want %v", got, want)
	}
	if got, want := annotated.Equal(otherAnnotated), true; got != want {
		t.Errorf("annotated.Equal(otherAnnotated) = %v, want %v", got, want)
	}
}

// notEqualTestCases returns pairs of keysets that differ in exactly one
// aspect.
func notEqualTestCases() []struct {
	name     string
	entries1 []equalTestEntry
	entries2 []equalTestEntry
} {
	return []struct {
		name     string
		entries1 []equalTestEntry
		entries2 []equalTestEntry
	}{
		{
			name: "different_key_bytes",
			entries1: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
			},
			entries2: []equalTestEntry{
				{keyBytes: equalTestKeyBytes2, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
			},
		},
		{
			// The keys have no ID requirement, so they are equal and only the IDs of
			// the entries differ.
			name: "different_key_id",
			entries1: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantNoPrefix, id: 1, status: keyset.Enabled, isPrimary: true},
			},
			entries2: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantNoPrefix, id: 2, status: keyset.Enabled, isPrimary: true},
			},
		},
		{
			name: "different_variant",
			entries1: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
			},
			entries2: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantCrunchy, id: 1, status: keyset.Enabled, isPrimary: true},
			},
		},
		{
			name: "different_status",
			entries1: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
				{keyBytes: equalTestKeyBytes2, variant: keytest.VariantTink, id: 2, status: keyset.Enabled},
			},
			entries2: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
				{keyBytes: equalTestKeyBytes2, variant: keytest.VariantTink, id: 2, status: keyset.Disabled},
			},
		},
		{
			name: "different_primary",
			entries1: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
				{keyBytes: equalTestKeyBytes2, variant: keytest.VariantTink, id: 2, status: keyset.Enabled},
			},
			entries2: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled},
				{keyBytes: equalTestKeyBytes2, variant: keytest.VariantTink, id: 2, status: keyset.Enabled, isPrimary: true},
			},
		},
		{
			name: "different_number_of_entries",
			entries1: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
			},
			entries2: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
				{keyBytes: equalTestKeyBytes2, variant: keytest.VariantTink, id: 2, status: keyset.Enabled},
			},
		},
		{
			name: "same_entries_in_different_order",
			entries1: []equalTestEntry{
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
				{keyBytes: equalTestKeyBytes2, variant: keytest.VariantTink, id: 2, status: keyset.Enabled},
			},
			entries2: []equalTestEntry{
				{keyBytes: equalTestKeyBytes2, variant: keytest.VariantTink, id: 2, status: keyset.Enabled},
				{keyBytes: equalTestKeyBytes1, variant: keytest.VariantTink, id: 1, status: keyset.Enabled, isPrimary: true},
			},
		},
	}
}

func TestHandleEqual_DifferentEntries(t *testing.T) {
	for _, tc := range notEqualTestCases() {
		t.Run(tc.name, func(t *testing.T) {
			handle1 := mustCreateEqualTestHandle(t, tc.entries1, nil)
			handle2 := mustCreateEqualTestHandle(t, tc.entries2, nil)
			if got, want := handle1.Equal(handle2), false; got != want {
				t.Errorf("handle1.Equal(handle2) = %v, want %v", got, want)
			}
			if got, want := handle2.Equal(handle1), false; got != want {
				t.Errorf("handle2.Equal(handle1) = %v, want %v", got, want)
			}
		})
	}
}

func TestHandleEqual_NilAndEmptyHandles(t *testing.T) {
	handle := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	var nilHandle *keyset.Handle
	if got, want := handle.Equal(nil), false; got != want {
		t.Errorf("handle.Equal(nil) = %v, want %v", got, want)
	}
	if got, want := nilHandle.Equal(handle), false; got != want {
		t.Errorf("nilHandle.Equal(handle) = %v, want %v", got, want)
	}
	if got, want := nilHandle.Equal(nil), true; got != want {
		t.Errorf("nilHandle.Equal(nil) = %v, want %v", got, want)
	}
	// A zero value handle has no entries.
	emptyHandle := &keyset.Handle{}
	if got, want := emptyHandle.Equal(nil), false; got != want {
		t.Errorf("emptyHandle.Equal(nil) = %v, want %v", got, want)
	}
	if got, want := nilHandle.Equal(emptyHandle), false; got != want {
		t.Errorf("nilHandle.Equal(emptyHandle) = %v, want %v", got, want)
	}
	if got, want := emptyHandle.Equal(handle), false; got != want {
		t.Errorf("emptyHandle.Equal(handle) = %v, want %v", got, want)
	}
	if got, want := handle.Equal(emptyHandle), false; got != want {
		t.Errorf("handle.Equal(emptyHandle) = %v, want %v", got, want)
	}
	if got, want := emptyHandle.Equal(emptyHandle), false; got != want {
		t.Errorf("emptyHandle.Equal(emptyHandle) = %v, want %v", got, want)
	}
	if got, want := emptyHandle.Equal(&keyset.Handle{}), false; got != want {
		t.Errorf("emptyHandle.Equal(&keyset.Handle{}) = %v, want %v", got, want)
	}
}

func mustCreateFallbackKeyHandle(t *testing.T, keyValue []byte) *keyset.Handle {
	t.Helper()
	handle, err := testkeyset.NewHandle(&tinkpb.Keyset{
		PrimaryKeyId: 1,
		Key: []*tinkpb.Keyset_Key{
			{
				KeyId:            1,
				Status:           tinkpb.KeyStatusType_ENABLED,
				OutputPrefixType: tinkpb.OutputPrefixType_TINK,
				KeyData:          testutil.NewKeyData("some type url", keyValue, tinkpb.KeyData_SYMMETRIC),
			},
		},
	})
	if err != nil {
		t.Fatalf("testkeyset.NewHandle() err = %v, want nil", err)
	}
	entry, err := handle.Entry(0)
	if err != nil {
		t.Fatalf("handle.Entry(0) err = %v, want nil", err)
	}
	if _, ok := entry.Key().(*protoserialization.FallbackProtoKey); !ok {
		t.Fatalf("entry.Key() is of type %T, want *protoserialization.FallbackProtoKey", entry.Key())
	}
	return handle
}

func TestHandleEqual_FallbackProtoKeys(t *testing.T) {
	handle1 := mustCreateFallbackKeyHandle(t, []byte{0})
	handle2 := mustCreateFallbackKeyHandle(t, []byte{0})
	handleWithDifferentValue := mustCreateFallbackKeyHandle(t, []byte{1})
	if got, want := handle1.Equal(handle2), true; got != want {
		t.Errorf("handle1.Equal(handle2) = %v, want %v", got, want)
	}
	if got, want := handle1.Equal(handleWithDifferentValue), false; got != want {
		t.Errorf("handle1.Equal(handleWithDifferentValue) = %v, want %v", got, want)
	}
}

func TestEntryEqual(t *testing.T) {
	handle1 := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	handle2 := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	for i := 0; i < handle1.Len(); i++ {
		entry1, err := handle1.Entry(i)
		if err != nil {
			t.Fatalf("handle1.Entry(%d) err = %v, want nil", i, err)
		}
		entry2, err := handle2.Entry(i)
		if err != nil {
			t.Fatalf("handle2.Entry(%d) err = %v, want nil", i, err)
		}
		if got, want := entry1.Equal(entry1), true; got != want {
			t.Errorf("entry1.Equal(entry1) = %v, want %v (index %d)", got, want, i)
		}
		if got, want := entry1.Equal(entry2), true; got != want {
			t.Errorf("entry1.Equal(entry2) = %v, want %v (index %d)", got, want, i)
		}
		if got, want := entry2.Equal(entry1), true; got != want {
			t.Errorf("entry2.Equal(entry1) = %v, want %v (index %d)", got, want, i)
		}
	}

	primary1, err := handle1.Primary()
	if err != nil {
		t.Fatalf("handle1.Primary() err = %v, want nil", err)
	}
	primary2, err := handle2.Primary()
	if err != nil {
		t.Fatalf("handle2.Primary() err = %v, want nil", err)
	}
	if got, want := primary1.Equal(primary2), true; got != want {
		t.Errorf("primary1.Equal(primary2) = %v, want %v", got, want)
	}
	nonPrimary, err := handle1.Entry(1)
	if err != nil {
		t.Fatalf("handle1.Entry(1) err = %v, want nil", err)
	}
	if got, want := primary1.Equal(nonPrimary), false; got != want {
		t.Errorf("primary1.Equal(nonPrimary) = %v, want %v", got, want)
	}
}

func TestEntryEqual_DifferentEntries(t *testing.T) {
	for _, tc := range notEqualTestCases() {
		if len(tc.entries1) != len(tc.entries2) {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			handle1 := mustCreateEqualTestHandle(t, tc.entries1, nil)
			handle2 := mustCreateEqualTestHandle(t, tc.entries2, nil)
			// In all these test cases, the last entries of the two keysets differ.
			i := handle1.Len() - 1
			entry1, err := handle1.Entry(i)
			if err != nil {
				t.Fatalf("handle1.Entry(%d) err = %v, want nil", i, err)
			}
			entry2, err := handle2.Entry(i)
			if err != nil {
				t.Fatalf("handle2.Entry(%d) err = %v, want nil", i, err)
			}
			if got, want := entry1.Equal(entry2), false; got != want {
				t.Errorf("entry1.Equal(entry2) = %v, want %v", got, want)
			}
			if got, want := entry2.Equal(entry1), false; got != want {
				t.Errorf("entry2.Equal(entry1) = %v, want %v", got, want)
			}
		})
	}
}

func TestEntryEqual_NilAndZeroValueEntries(t *testing.T) {
	handle := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	entry, err := handle.Primary()
	if err != nil {
		t.Fatalf("handle.Primary() err = %v, want nil", err)
	}
	var nilEntry *keyset.Entry
	if got, want := entry.Equal(nil), false; got != want {
		t.Errorf("entry.Equal(nil) = %v, want %v", got, want)
	}
	if got, want := nilEntry.Equal(entry), false; got != want {
		t.Errorf("nilEntry.Equal(entry) = %v, want %v", got, want)
	}
	if got, want := nilEntry.Equal(nil), true; got != want {
		t.Errorf("nilEntry.Equal(nil) = %v, want %v", got, want)
	}
	// A zero value entry has no key.
	zeroEntry := &keyset.Entry{}
	if got, want := zeroEntry.Equal(nil), false; got != want {
		t.Errorf("zeroEntry.Equal(nil) = %v, want %v", got, want)
	}
	if got, want := nilEntry.Equal(zeroEntry), false; got != want {
		t.Errorf("nilEntry.Equal(zeroEntry) = %v, want %v", got, want)
	}
	if got, want := zeroEntry.Equal(entry), false; got != want {
		t.Errorf("zeroEntry.Equal(entry) = %v, want %v", got, want)
	}
	if got, want := entry.Equal(zeroEntry), false; got != want {
		t.Errorf("entry.Equal(zeroEntry) = %v, want %v", got, want)
	}
	if got, want := zeroEntry.Equal(&keyset.Entry{}), false; got != want {
		t.Errorf("zeroEntry.Equal(&keyset.Entry{}) = %v, want %v", got, want)
	}
}

func TestEqualGeneratesNoKeyExport(t *testing.T) {
	defer internalregistry.ClearMonitoringClient()
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}
	annotations := map[string]string{"foo": "bar"}
	handle1 := mustCreateEqualTestHandle(t, equalTestEntries(), annotations)
	handle2 := mustCreateEqualTestHandle(t, equalTestEntries(), annotations)
	entry1, err := handle1.Primary()
	if err != nil {
		t.Fatalf("handle1.Primary() err = %v, want nil", err)
	}
	entry2, err := handle2.Primary()
	if err != nil {
		t.Fatalf("handle2.Primary() err = %v, want nil", err)
	}

	if got, want := handle1.Equal(handle2), true; got != want {
		t.Errorf("handle1.Equal(handle2) = %v, want %v", got, want)
	}
	if got, want := entry1.Equal(entry2), true; got != want {
		t.Errorf("entry1.Equal(entry2) = %v, want %v", got, want)
	}
	if got, want := len(fakeClient.KeyExportsLogs()), 0; got != want {
		t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want %d", got, want)
	}

	// Make sure key exports are monitored for these handles.
	_ = entry1.Key()
	if got, want := len(fakeClient.KeyExportsLogs()), 1; got != want {
		t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want %d", got, want)
	}
}

// structWithHandle and nestedStructWithHandle mirror how keyset handles are
// held by structs that tests compare with go-cmp, which uses the Equal method
// of the fields that have one.
type structWithHandle struct {
	Name   string
	Handle *keyset.Handle
}

type nestedStructWithHandle struct {
	Name  string
	Inner *structWithHandle
}

type structWithEntry struct {
	Name  string
	Entry *keyset.Entry
}

func TestHandleEqual_WorksWithCmp(t *testing.T) {
	handle1 := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	handle2 := mustCreateEqualTestHandle(t, equalTestEntries(), nil)

	nilWant := &nestedStructWithHandle{Name: "name", Inner: &structWithHandle{Name: "inner"}}
	nilGot := &nestedStructWithHandle{Name: "name", Inner: &structWithHandle{Name: "inner"}}
	if diff := cmp.Diff(nilWant, nilGot); diff != "" {
		t.Errorf("cmp.Diff() of structs with nil handles returned unexpected diff (-want +got):\n%s", diff)
	}

	want := &nestedStructWithHandle{Name: "name", Inner: &structWithHandle{Name: "inner", Handle: handle1}}
	got := &nestedStructWithHandle{Name: "name", Inner: &structWithHandle{Name: "inner", Handle: handle2}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("cmp.Diff() of structs with equal handles returned unexpected diff (-want +got):\n%s", diff)
	}

	if got, want := cmp.Equal(nilWant, want), false; got != want {
		t.Errorf("cmp.Equal() of structs with a nil and a non-nil handle = %v, want %v", got, want)
	}
}

func TestEntryEqual_WorksWithCmp(t *testing.T) {
	handle1 := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	handle2 := mustCreateEqualTestHandle(t, equalTestEntries(), nil)
	entry1, err := handle1.Primary()
	if err != nil {
		t.Fatalf("handle1.Primary() err = %v, want nil", err)
	}
	entry2, err := handle2.Primary()
	if err != nil {
		t.Fatalf("handle2.Primary() err = %v, want nil", err)
	}

	nilWant := structWithEntry{Name: "name"}
	nilGot := structWithEntry{Name: "name"}
	if diff := cmp.Diff(nilWant, nilGot); diff != "" {
		t.Errorf("cmp.Diff() of structs with nil entries returned unexpected diff (-want +got):\n%s", diff)
	}

	want := structWithEntry{Name: "name", Entry: entry1}
	got := structWithEntry{Name: "name", Entry: entry2}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("cmp.Diff() of structs with equal entries returned unexpected diff (-want +got):\n%s", diff)
	}

	if got, want := cmp.Equal(nilWant, want), false; got != want {
		t.Errorf("cmp.Equal() of structs with a nil and a non-nil entry = %v, want %v", got, want)
	}
}

func TestNilOptionReturnsError(t *testing.T) {
	handle, err := keyset.NewHandle(keytest.TinkLegacyKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle(keytest.TinkLegacyKeyTemplate()) err = %v, want nil", err)
	}
	serialized := mustSerializeHandle(t, handle)

	tests := []struct {
		name string
		opts []keyset.Option
	}{
		{
			name: "nil_only",
			opts: []keyset.Option{nil},
		},
		{
			name: "nil_before_valid",
			opts: []keyset.Option{nil, keyset.WithAnnotations(map[string]string{"foo": "bar"})},
		},
		{
			name: "nil_after_valid",
			opts: []keyset.Option{keyset.WithAnnotations(map[string]string{"foo": "bar"}), nil},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := insecurecleartextkeyset.Read(keyset.NewBinaryReader(bytes.NewReader(serialized)), tc.opts...); err == nil {
				t.Errorf("insecurecleartextkeyset.Read(reader, %v) err = nil, want non-nil error", tc.opts)
			}
		})
	}
}

func TestInternalNewUnmonitoredEntryDoesNotLogExport(t *testing.T) {
	defer internalregistry.ClearMonitoringClient()
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}

	newEntry := internal.NewUnmonitoredEntry.(func(key.Key, bool, uint32, keyset.KeyStatus) *keyset.Entry)
	tinkParams, err := keytest.NewParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewParameters(VariantTink) err = %v, want nil", err)
	}
	k, err := keytest.NewKey(secretdata.NewBytesFromData(equalTestKeyBytes1, insecuresecretdataaccess.Token{}), 1, tinkParams)
	if err != nil {
		t.Fatalf("keytest.NewKey() err = %v, want nil", err)
	}

	entry := newEntry(k, true, 1, keyset.Enabled)
	if !entry.Key().Equal(k) {
		t.Errorf("entry.Key().Equal(k) = false, want true")
	}
	if got := entry.IsPrimary(); !got {
		t.Errorf("entry.IsPrimary() = %v, want true", got)
	}
	if got := entry.KeyID(); got != 1 {
		t.Errorf("entry.KeyID() = %d, want 1", got)
	}
	if got := entry.KeyStatus(); got != keyset.Enabled {
		t.Errorf("entry.KeyStatus() = %v, want %v", got, keyset.Enabled)
	}
	if got := len(fakeClient.KeyExportsLogs()); got != 0 {
		t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want 0", got)
	}
}

func TestInternalNewHandleFromEntries(t *testing.T) {
	defer internalregistry.ClearMonitoringClient()
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}

	newEntry := internal.NewUnmonitoredEntry.(func(key.Key, bool, uint32, keyset.KeyStatus) *keyset.Entry)
	newHandle := internal.NewHandleFromEntries.(func([]*keyset.Entry, ...keyset.Option) (*keyset.Handle, error))

	tinkParams, err := keytest.NewParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewParameters(VariantTink) err = %v, want nil", err)
	}
	rawParams, err := keytest.NewParameters(keytest.VariantNoPrefix)
	if err != nil {
		t.Fatalf("keytest.NewParameters(VariantNoPrefix) err = %v, want nil", err)
	}
	k1, err := keytest.NewKey(secretdata.NewBytesFromData(equalTestKeyBytes1, insecuresecretdataaccess.Token{}), 1, tinkParams)
	if err != nil {
		t.Fatalf("keytest.NewKey(k1) err = %v, want nil", err)
	}
	k2, err := keytest.NewKey(secretdata.NewBytesFromData(equalTestKeyBytes2, insecuresecretdataaccess.Token{}), 0, rawParams)
	if err != nil {
		t.Fatalf("keytest.NewKey(k2) err = %v, want nil", err)
	}

	e1 := newEntry(k1, true, 1, keyset.Enabled)
	e2 := newEntry(k2, false, 2, keyset.Disabled)
	annotations := map[string]string{"env": "test"}

	gotHandle, err := newHandle([]*keyset.Entry{e1, e2}, keyset.WithAnnotations(annotations))
	if err != nil {
		t.Fatalf("newHandle() err = %v, want nil", err)
	}

	wantHandle := mustCreateEqualTestHandle(t, equalTestEntries(), annotations)
	if !gotHandle.Equal(wantHandle) {
		t.Errorf("gotHandle.Equal(wantHandle) = false, want true")
	}
	if diff := cmp.Diff(annotations, gotHandle.Annotations(internalapi.Token{})); diff != "" {
		t.Errorf("gotHandle.Annotations() diff (-want +got):\n%s", diff)
	}

	primary, err := gotHandle.Primary()
	if err != nil {
		t.Fatalf("gotHandle.Primary() err = %v, want nil", err)
	}
	_ = primary.Key()
	if got := len(fakeClient.KeyExportsLogs()); got != 1 {
		t.Errorf("len(fakeClient.KeyExportsLogs()) after primary.Key() = %d, want 1", got)
	}
}

func TestInternalNewHandleFromEntries_Failure(t *testing.T) {
	newEntry := internal.NewUnmonitoredEntry.(func(key.Key, bool, uint32, keyset.KeyStatus) *keyset.Entry)
	newHandle := internal.NewHandleFromEntries.(func([]*keyset.Entry, ...keyset.Option) (*keyset.Handle, error))

	tinkParams, err := keytest.NewParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewParameters(VariantTink) err = %v, want nil", err)
	}
	rawParams, err := keytest.NewParameters(keytest.VariantNoPrefix)
	if err != nil {
		t.Fatalf("keytest.NewParameters(VariantNoPrefix) err = %v, want nil", err)
	}
	k1, err := keytest.NewKey(secretdata.NewBytesFromData(equalTestKeyBytes1, insecuresecretdataaccess.Token{}), 1, tinkParams)
	if err != nil {
		t.Fatalf("keytest.NewKey(k1) err = %v, want nil", err)
	}
	k2, err := keytest.NewKey(secretdata.NewBytesFromData(equalTestKeyBytes2, insecuresecretdataaccess.Token{}), 0, rawParams)
	if err != nil {
		t.Fatalf("keytest.NewKey(k2) err = %v, want nil", err)
	}

	dupOpt := keyset.WithAnnotations(map[string]string{"env": "test"})
	tests := []struct {
		name    string
		entries []*keyset.Entry
		opts    []keyset.Option
	}{
		{
			name:    "empty_entries",
			entries: nil,
		},
		{
			name:    "nil_entry",
			entries: []*keyset.Entry{nil},
		},
		{
			name:    "nil_key",
			entries: []*keyset.Entry{newEntry(nil, true, 1, keyset.Enabled)},
		},
		{
			name:    "id_requirement_mismatch",
			entries: []*keyset.Entry{newEntry(k1, true, 2, keyset.Enabled)},
		},
		{
			name:    "unknown_status",
			entries: []*keyset.Entry{newEntry(k1, true, 1, keyset.Unknown)},
		},
		{
			name: "out_of_range_status",
			entries: []*keyset.Entry{
				newEntry(k1, true, 1, keyset.Enabled),
				newEntry(k2, false, 2, keyset.KeyStatus(99)),
			},
		},
		{
			name:    "no_primary_key",
			entries: []*keyset.Entry{newEntry(k2, false, 2, keyset.Enabled)},
		},
		{
			name: "multiple_primary_keys",
			entries: []*keyset.Entry{
				newEntry(k1, true, 1, keyset.Enabled),
				newEntry(k2, true, 2, keyset.Enabled),
			},
		},
		{
			name: "disabled_primary_key",
			entries: []*keyset.Entry{
				newEntry(k1, true, 1, keyset.Disabled),
				newEntry(k2, false, 2, keyset.Enabled),
			},
		},
		{
			name: "destroyed_primary_key",
			entries: []*keyset.Entry{
				newEntry(k1, true, 1, keyset.Destroyed),
				newEntry(k2, false, 2, keyset.Enabled),
			},
		},
		{
			name:    "duplicate_with_annotations",
			entries: []*keyset.Entry{newEntry(k1, true, 1, keyset.Enabled)},
			opts:    []keyset.Option{dupOpt, dupOpt},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newHandle(tc.entries, tc.opts...); err == nil {
				t.Errorf("newHandle(%s) err = nil, want error", tc.name)
			}
		})
	}
}

type stubKeyGenConfig struct {
	keyFromParameters func(params key.Parameters, idRequirement uint32) (key.Key, error)
}

var _ keyset.KeyGenConfig = (*stubKeyGenConfig)(nil)

func (c *stubKeyGenConfig) KeyFromParameters(params key.Parameters, idRequirement uint32, _ internalapi.Token) (key.Key, error) {
	return c.keyFromParameters(params, idRequirement)
}

func mustNewKeyGenTestConfig(t *testing.T) *config.Config {
	t.Helper()
	b := config.NewBuilder()
	if err := keytest.AddKeyCreator(b, internalapi.Token{}); err != nil {
		t.Fatalf("keytest.AddKeyCreator() err = %v, want nil", err)
	}
	if err := keytest.RegisterPrimitiveConstructor(b, internalapi.Token{}); err != nil {
		t.Fatalf("keytest.RegisterPrimitiveConstructor() err = %v, want nil", err)
	}
	cfg := b.Build()
	return &cfg
}

func mustNewKeytestParameters(t *testing.T, variant keytest.Variant) *keytest.Parameters {
	t.Helper()
	params, err := keytest.NewParameters(variant)
	if err != nil {
		t.Fatalf("keytest.NewParameters(%v) err = %v, want nil", variant, err)
	}
	return params
}

func TestNewHandleFromParameters(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	regCfg := &registryconfig.RegistryConfig{}

	tests := []struct {
		name    string
		variant keytest.Variant
		kgc     keyset.KeyGenConfig
		pc      keyset.PrimitivesConfig
	}{
		{name: "config_tink", variant: keytest.VariantTink, kgc: cfg, pc: cfg},
		{name: "config_crunchy", variant: keytest.VariantCrunchy, kgc: cfg, pc: cfg},
		{name: "config_no_prefix", variant: keytest.VariantNoPrefix, kgc: cfg, pc: cfg},
		{name: "registry_config_tink", variant: keytest.VariantTink, kgc: regCfg, pc: regCfg},
		{name: "registry_config_crunchy", variant: keytest.VariantCrunchy, kgc: regCfg, pc: regCfg},
		{name: "registry_config_no_prefix", variant: keytest.VariantNoPrefix, kgc: regCfg, pc: regCfg},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			params := mustNewKeytestParameters(t, tc.variant)
			h, err := keyset.NewHandleFromParameters(params, tc.kgc)
			if err != nil {
				t.Fatalf("keyset.NewHandleFromParameters(%v, %T) err = %v, want nil", params, tc.kgc, err)
			}
			if got := h.Len(); got != 1 {
				t.Fatalf("h.Len() = %d, want 1", got)
			}
			primary, err := h.Primary()
			if err != nil {
				t.Fatalf("h.Primary() err = %v, want nil", err)
			}
			entry, err := h.Entry(0)
			if err != nil {
				t.Fatalf("h.Entry(0) err = %v, want nil", err)
			}
			if !primary.Equal(entry) {
				t.Errorf("h.Primary() = %v, want equal to h.Entry(0) = %v", primary, entry)
			}
			if !primary.IsPrimary() {
				t.Errorf("primary.IsPrimary() = false, want true")
			}
			if got := primary.KeyStatus(); got != keyset.Enabled {
				t.Errorf("primary.KeyStatus() = %v, want %v", got, keyset.Enabled)
			}

			k := primary.Key()
			if !k.Parameters().Equal(params) {
				t.Errorf("primary.Key().Parameters() = %v, want %v", k.Parameters(), params)
			}
			wantIDReq := uint32(0)
			if params.HasIDRequirement() {
				wantIDReq = primary.KeyID()
			}
			if idReq, hasIDReq := k.IDRequirement(); idReq != wantIDReq || hasIDReq != params.HasIDRequirement() {
				t.Errorf("primary.Key().IDRequirement() = (%d, %v), want (%d, %v)", idReq, hasIDReq, wantIDReq, params.HasIDRequirement())
			}

			a, err := aead.NewWithConfig(h, tc.pc)
			if err != nil {
				t.Fatalf("aead.NewWithConfig(h, %T) err = %v, want nil", tc.pc, err)
			}
			plaintext := []byte("plaintext")
			aad := []byte("aad")
			ct, err := a.Encrypt(plaintext, aad)
			if err != nil {
				t.Fatalf("a.Encrypt(%q, %q) err = %v, want nil", plaintext, aad, err)
			}
			got, err := a.Decrypt(ct, aad)
			if err != nil {
				t.Fatalf("a.Decrypt(ct, %q) err = %v, want nil", aad, err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Errorf("a.Decrypt(ct, %q) = %q, want %q", aad, got, plaintext)
			}
		})
	}
}

func TestNewHandleFromParameters_ProducesDistinctKeys(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	tests := []struct {
		name    string
		variant keytest.Variant
	}{
		{name: "tink", variant: keytest.VariantTink},
		{name: "crunchy", variant: keytest.VariantCrunchy},
		{name: "no_prefix", variant: keytest.VariantNoPrefix},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			params := mustNewKeytestParameters(t, tc.variant)
			h1, err := keyset.NewHandleFromParameters(params, cfg)
			if err != nil {
				t.Fatalf("first keyset.NewHandleFromParameters(%v, cfg) err = %v, want nil", params, err)
			}
			h2, err := keyset.NewHandleFromParameters(params, cfg)
			if err != nil {
				t.Fatalf("second keyset.NewHandleFromParameters(%v, cfg) err = %v, want nil", params, err)
			}
			p1, err := h1.Primary()
			if err != nil {
				t.Fatalf("h1.Primary() err = %v, want nil", err)
			}
			p2, err := h2.Primary()
			if err != nil {
				t.Fatalf("h2.Primary() err = %v, want nil", err)
			}
			if p1.Key().Equal(p2.Key()) {
				t.Errorf("two calls to keyset.NewHandleFromParameters(%v, cfg) produced equal keys: %v", params, p1.Key())
			}
		})
	}
}

func TestNewHandleFromParameters_WithAnnotations(t *testing.T) {
	t.Cleanup(func() { internalregistry.ClearMonitoringClient() })
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient() err = %v, want nil", err)
	}

	cfg := mustNewKeyGenTestConfig(t)
	params := mustNewKeytestParameters(t, keytest.VariantTink)
	annotations := map[string]string{"env": "test"}

	h, err := keyset.NewHandleFromParameters(params, cfg, keyset.WithAnnotations(annotations))
	if err != nil {
		t.Fatalf("keyset.NewHandleFromParameters(%v, cfg, WithAnnotations(%v)) err = %v, want nil", params, annotations, err)
	}
	if diff := cmp.Diff(annotations, h.Annotations(internalapi.Token{})); diff != "" {
		t.Errorf("h.Annotations() diff (-want +got):\n%s", diff)
	}
	if got := len(fakeClient.KeyExportsLogs()); got != 0 {
		t.Errorf("len(fakeClient.KeyExportsLogs()) before entry.Key() = %d, want 0", got)
	}

	entry, err := h.Primary()
	if err != nil {
		t.Fatalf("h.Primary() err = %v, want nil", err)
	}
	k := entry.Key()

	wantInfo := &monitoring.KeysetInfo{
		Annotations:  annotations,
		PrimaryKeyID: entry.KeyID(),
		Entries: []*monitoring.Entry{
			{Status: monitoring.Enabled, KeyID: entry.KeyID(), Key: k},
		},
	}
	want := []*fakemonitoring.LogKeyExport{
		{
			KeyID: entry.KeyID(),
			Context: &monitoring.Context{
				Primitive:   "keyset_handle",
				APIFunction: "get_key",
				KeysetInfo:  wantInfo,
			},
		},
	}
	if diff := cmp.Diff(want, fakeClient.KeyExportsLogs()); diff != "" {
		t.Errorf("fakeClient.KeyExportsLogs() diff (-want +got):\n%s", diff)
	}
}

func TestNewHandleFromParameters_Errors(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	emptyCfg := config.NewBuilder().Build()
	tinkParams := mustNewKeytestParameters(t, keytest.VariantTink)

	errorCfg := &stubKeyGenConfig{
		keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
			return nil, errors.New("key generation failed")
		},
	}
	nilKeyCfg := &stubKeyGenConfig{
		keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
			return nil, nil
		},
	}
	wrongIDCfg := &stubKeyGenConfig{
		keyFromParameters: func(_ key.Parameters, idRequirement uint32) (key.Key, error) {
			wrongID := idRequirement ^ 1
			if wrongID == 0 {
				wrongID = 2
			}
			return keytest.NewKey(secretdata.NewBytesFromData(equalTestKeyBytes1, insecuresecretdataaccess.Token{}), wrongID, tinkParams)
		},
	}

	dupOpt := keyset.WithAnnotations(map[string]string{"env": "test"})
	tests := []struct {
		name   string
		params key.Parameters
		kgc    keyset.KeyGenConfig
		opts   []keyset.Option
	}{
		{
			name:   "nil_params",
			params: nil,
			kgc:    cfg,
		},
		{
			name:   "nil_kgc",
			params: tinkParams,
			kgc:    nil,
		},
		{
			name:   "unregistered_params",
			params: tinkParams,
			kgc:    &emptyCfg,
		},
		{
			name:   "key_from_parameters_error",
			params: tinkParams,
			kgc:    errorCfg,
		},
		{
			name:   "key_from_parameters_returns_nil_key",
			params: tinkParams,
			kgc:    nilKeyCfg,
		},
		{
			name:   "key_from_parameters_wrong_id_requirement",
			params: tinkParams,
			kgc:    wrongIDCfg,
		},
		{
			name:   "nil_option",
			params: tinkParams,
			kgc:    cfg,
			opts:   []keyset.Option{nil},
		},
		{
			name:   "duplicate_with_annotations",
			params: tinkParams,
			kgc:    cfg,
			opts:   []keyset.Option{dupOpt, dupOpt},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := keyset.NewHandleFromParameters(tc.params, tc.kgc, tc.opts...); err == nil {
				t.Errorf("keyset.NewHandleFromParameters(%v, %T, %v) err = nil, want error", tc.params, tc.kgc, tc.opts)
			}
		})
	}
}
