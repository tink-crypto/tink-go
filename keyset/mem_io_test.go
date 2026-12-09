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

package keyset

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"github.com/tink-crypto/tink-go/v2/tink"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

// The TestConvert tests in this file are examples of how to replace uses of
// MemReaderWriter.
//
// This file is in package keyset, so it cannot import packages that depend on
// keyset. The examples therefore use:
//   - insecureRead and insecureWrite, which do what insecurecleartextkeyset.Read
//     and insecurecleartextkeyset.Write do;
//   - newKeysetHandleFromProto and keysetMaterial, which are what
//     testkeyset.NewHandle and testkeyset.KeysetMaterial call;
//   - keysets with made-up key material, and an AEAD that does not encrypt.

// insecureRead does what insecurecleartextkeyset.Read does.
func insecureRead(r Reader) (*Handle, error) {
	ks, err := r.Read()
	if err != nil {
		return nil, err
	}
	return newKeysetHandleFromProto(ks)
}

// insecureWrite does what insecurecleartextkeyset.Write does.
func insecureWrite(h *Handle, w Writer) error {
	return w.Write(keysetMaterial(h))
}

// fakeAEAD is a tink.AEAD that prepends a fixed header to the plaintext.
type fakeAEAD struct{}

var _ tink.AEAD = (*fakeAEAD)(nil)

const fakeAEADHeader = "fakeAEAD ciphertext:"

func (a *fakeAEAD) Encrypt(plaintext, associatedData []byte) ([]byte, error) {
	return slices.Concat([]byte(fakeAEADHeader), plaintext), nil
}

func (a *fakeAEAD) Decrypt(ciphertext, associatedData []byte) ([]byte, error) {
	plaintext, ok := bytes.CutPrefix(ciphertext, []byte(fakeAEADHeader))
	if !ok {
		return nil, errors.New("fakeAEAD: invalid ciphertext")
	}
	return plaintext, nil
}

// testKeysetProto returns a keyset with one symmetric key.
//
// The type URL and the key material are made up. The type URL must not be the
// one of a real key type: with "go test", this file is linked with the tests in
// package keyset_test, which register the key types of the packages they import.
func testKeysetProto() *tinkpb.Keyset {
	return &tinkpb.Keyset{
		PrimaryKeyId: 42,
		Key: []*tinkpb.Keyset_Key{
			{
				KeyData: &tinkpb.KeyData{
					TypeUrl:         "type.googleapis.com/google.crypto.tink.MemIOTestKey",
					Value:           []byte("not a real key"),
					KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
				},
				Status:           tinkpb.KeyStatusType_ENABLED,
				KeyId:            42,
				OutputPrefixType: tinkpb.OutputPrefixType_TINK,
			},
		},
	}
}

// testPublicKeysetProto returns a keyset with one public key. As in
// testKeysetProto, the type URL and the key material are made up.
func testPublicKeysetProto() *tinkpb.Keyset {
	return &tinkpb.Keyset{
		PrimaryKeyId: 43,
		Key: []*tinkpb.Keyset_Key{
			{
				KeyData: &tinkpb.KeyData{
					TypeUrl:         "type.googleapis.com/google.crypto.tink.MemIOTestPublicKey",
					Value:           []byte("not a real public key"),
					KeyMaterialType: tinkpb.KeyData_ASYMMETRIC_PUBLIC,
				},
				Status:           tinkpb.KeyStatusType_ENABLED,
				KeyId:            43,
				OutputPrefixType: tinkpb.OutputPrefixType_TINK,
			},
		},
	}
}

func testEncryptedKeysetProto() *tinkpb.EncryptedKeyset {
	return &tinkpb.EncryptedKeyset{
		EncryptedKeyset: []byte("not a real encrypted keyset"),
		KeysetInfo: &tinkpb.KeysetInfo{
			PrimaryKeyId: 42,
		},
	}
}

func TestMemReaderWriterRead(t *testing.T) {
	want := testKeysetProto()
	var r Reader = &MemReaderWriter{Keyset: want}
	got, err := r.Read()
	if err != nil {
		t.Fatalf("r.Read() err = %v, want nil", err)
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("r.Read() returned unexpected diff (-want +got):\n%s", diff)
	}
}

func TestMemReaderWriterReadEncrypted(t *testing.T) {
	want := testEncryptedKeysetProto()
	var r Reader = &MemReaderWriter{EncryptedKeyset: want}
	got, err := r.ReadEncrypted()
	if err != nil {
		t.Fatalf("r.ReadEncrypted() err = %v, want nil", err)
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("r.ReadEncrypted() returned unexpected diff (-want +got):\n%s", diff)
	}
}

func TestMemReaderWriterWrite(t *testing.T) {
	want := testKeysetProto()
	m := &MemReaderWriter{}
	var w Writer = m
	if err := w.Write(want); err != nil {
		t.Fatalf("w.Write() err = %v, want nil", err)
	}
	if diff := cmp.Diff(want, m.Keyset, protocmp.Transform()); diff != "" {
		t.Errorf("m.Keyset has unexpected diff after w.Write() (-want +got):\n%s", diff)
	}
	if m.EncryptedKeyset != nil {
		t.Errorf("m.EncryptedKeyset = %v after w.Write(), want nil", m.EncryptedKeyset)
	}
	got, err := m.Read()
	if err != nil {
		t.Fatalf("m.Read() err = %v, want nil", err)
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("m.Read() returned unexpected diff after w.Write() (-want +got):\n%s", diff)
	}
}

func TestMemReaderWriterWriteEncrypted(t *testing.T) {
	want := testEncryptedKeysetProto()
	m := &MemReaderWriter{}
	var w Writer = m
	if err := w.WriteEncrypted(want); err != nil {
		t.Fatalf("w.WriteEncrypted() err = %v, want nil", err)
	}
	if diff := cmp.Diff(want, m.EncryptedKeyset, protocmp.Transform()); diff != "" {
		t.Errorf("m.EncryptedKeyset has unexpected diff after w.WriteEncrypted() (-want +got):\n%s", diff)
	}
	if m.Keyset != nil {
		t.Errorf("m.Keyset = %v after w.WriteEncrypted(), want nil", m.Keyset)
	}
	got, err := m.ReadEncrypted()
	if err != nil {
		t.Fatalf("m.ReadEncrypted() err = %v, want nil", err)
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("m.ReadEncrypted() returned unexpected diff after w.WriteEncrypted() (-want +got):\n%s", diff)
	}
}

func TestConvertProtoKeysetIntoHandleInTests(t *testing.T) {
	protoKeyset := testKeysetProto()

	// In tests, this:
	wantHandle, err := insecureRead(&MemReaderWriter{Keyset: protoKeyset})
	if err != nil {
		t.Fatal(err)
	}

	// can be replaced by this, which is testkeyset.NewHandle(protoKeyset):
	gotHandle, err := newKeysetHandleFromProto(protoKeyset)
	if err != nil {
		t.Fatal(err)
	}

	if got, want := keysetMaterial(gotHandle), keysetMaterial(wantHandle); !proto.Equal(got, want) {
		t.Errorf("gotHandle contains %s, want %s", got, want)
	}
}

func TestConvertHandleKeysetIntoProtoKeysetInTests(t *testing.T) {
	handle, err := newKeysetHandleFromProto(testKeysetProto())
	if err != nil {
		t.Fatal(err)
	}

	// In tests, this:
	writer := &MemReaderWriter{}
	if err := insecureWrite(handle, writer); err != nil {
		t.Fatal(err)
	}
	wantKeyset := writer.Keyset

	// can be replaced by this, which is testkeyset.KeysetMaterial(handle):
	gotKeyset := keysetMaterial(handle)

	if !proto.Equal(gotKeyset, wantKeyset) {
		t.Errorf("keysetMaterial(handle) = %v, want %v", gotKeyset, wantKeyset)
	}
}

func TestConvertProtoKeysetIntoHandle(t *testing.T) {
	protoKeyset := testKeysetProto()

	// This:
	wantHandle, err := insecureRead(&MemReaderWriter{Keyset: protoKeyset})
	if err != nil {
		t.Fatal(err)
	}

	// can be replaced by this:
	serializedKeyset, err := proto.Marshal(protoKeyset)
	if err != nil {
		t.Fatal(err)
	}
	gotHandle, err := insecureRead(NewBinaryReader(bytes.NewBuffer(serializedKeyset)))
	if err != nil {
		t.Fatal(err)
	}

	if got, want := keysetMaterial(gotHandle), keysetMaterial(wantHandle); !proto.Equal(got, want) {
		t.Errorf("gotHandle contains %s, want %s", got, want)
	}
}

func TestConvertHandleKeysetIntoProtoKeyset(t *testing.T) {
	handle, err := newKeysetHandleFromProto(testKeysetProto())
	if err != nil {
		t.Fatal(err)
	}

	// This:
	writer := &MemReaderWriter{}
	if err := insecureWrite(handle, writer); err != nil {
		t.Fatal(err)
	}
	wantKeyset := writer.Keyset

	// can be replaced by this, which is testkeyset.KeysetMaterial(handle):
	gotKeyset := keysetMaterial(handle)

	if !proto.Equal(gotKeyset, wantKeyset) {
		t.Errorf("keysetMaterial(handle) = %v, want %v", gotKeyset, wantKeyset)
	}
}

func TestConvertHandleKeysetIntoSerializedKeyset(t *testing.T) {
	handle, err := newKeysetHandleFromProto(testKeysetProto())
	if err != nil {
		t.Fatal(err)
	}

	// This:
	writer := &MemReaderWriter{}
	if err := insecureWrite(handle, writer); err != nil {
		t.Fatal(err)
	}
	wantSerializedKeyset, err := proto.Marshal(writer.Keyset)
	if err != nil {
		t.Fatal(err)
	}

	// can be replaced by this:
	buff := &bytes.Buffer{}
	if err := insecureWrite(handle, NewBinaryWriter(buff)); err != nil {
		t.Fatal(err)
	}
	gotSerializedKeyset := buff.Bytes()

	// Since serialization may not be deterministic, we parse the keyset and compare the protos.
	wantKeyset := new(tinkpb.Keyset)
	err = proto.Unmarshal(wantSerializedKeyset, wantKeyset)
	if err != nil {
		t.Fatal(err)
	}
	gotKeyset := new(tinkpb.Keyset)
	err = proto.Unmarshal(gotSerializedKeyset, gotKeyset)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(gotKeyset, wantKeyset) {
		t.Errorf("gotKeyset = %v, want %v", gotKeyset, wantKeyset)
	}
}

func TestConvertPublicKeyProtoKeysetIntoHandle(t *testing.T) {
	protoPublicKeyset := testPublicKeysetProto()

	// This:
	wantHandle, err := ReadWithNoSecrets(&MemReaderWriter{Keyset: protoPublicKeyset})
	if err != nil {
		t.Fatal(err)
	}

	// can be replaced by this:
	serializedKeyset, err := proto.Marshal(protoPublicKeyset)
	if err != nil {
		t.Fatal(err)
	}
	gotHandle, err := ReadWithNoSecrets(NewBinaryReader(bytes.NewBuffer(serializedKeyset)))
	if err != nil {
		t.Fatal(err)
	}

	if got, want := keysetMaterial(gotHandle), keysetMaterial(wantHandle); !proto.Equal(got, want) {
		t.Errorf("gotHandle contains %s, want %s", got, want)
	}
}

func TestConvertPublicKeysetHandleIntoProtoKeyset(t *testing.T) {
	publicHandle, err := NewHandleWithNoSecrets(testPublicKeysetProto())
	if err != nil {
		t.Fatal(err)
	}

	// This:
	writer := &MemReaderWriter{}
	if err := publicHandle.WriteWithNoSecrets(writer); err != nil {
		t.Fatal(err)
	}
	wantKeyset := writer.Keyset

	// can be replaced by this:
	buff := &bytes.Buffer{}
	if err := publicHandle.WriteWithNoSecrets(NewBinaryWriter(buff)); err != nil {
		t.Fatal(err)
	}
	serializedKeyset := buff.Bytes()
	gotKeyset := new(tinkpb.Keyset)
	err = proto.Unmarshal(serializedKeyset, gotKeyset)
	if err != nil {
		t.Fatal(err)
	}

	if !proto.Equal(gotKeyset, wantKeyset) {
		t.Errorf("gotKeyset = %v, want %v", gotKeyset, wantKeyset)
	}
}

func decryptKeyset(encrypted *tinkpb.EncryptedKeyset, keysetEncryptionAEAD tink.AEAD) (*tinkpb.Keyset, error) {
	decrypted, err := keysetEncryptionAEAD.Decrypt(encrypted.GetEncryptedKeyset(), nil)
	if err != nil {
		return nil, err
	}
	k := new(tinkpb.Keyset)
	err = proto.Unmarshal(decrypted, k)
	if err != nil {
		return nil, err
	}
	return k, err
}

func TestConvertHandleKeysetIntoProtoEncryptedKeyset(t *testing.T) {
	keysetEncryptionAEAD := &fakeAEAD{}
	handle, err := newKeysetHandleFromProto(testKeysetProto())
	if err != nil {
		t.Fatal(err)
	}

	// This:
	memWriter := &MemReaderWriter{}
	if err := handle.Write(memWriter, keysetEncryptionAEAD); err != nil {
		t.Fatal(err)
	}
	wantEncryptedKeyset := memWriter.EncryptedKeyset

	// can be replaced by this:
	buff := &bytes.Buffer{}
	if err := handle.Write(NewBinaryWriter(buff), keysetEncryptionAEAD); err != nil {
		t.Fatal(err)
	}
	serializedKeyset := buff.Bytes()
	gotEncryptedKeyset := new(tinkpb.EncryptedKeyset)
	err = proto.Unmarshal(serializedKeyset, gotEncryptedKeyset)
	if err != nil {
		t.Fatal(err)
	}

	wantKeyset, err := decryptKeyset(wantEncryptedKeyset, keysetEncryptionAEAD)
	if err != nil {
		t.Fatal(err)
	}
	gotKeyset, err := decryptKeyset(gotEncryptedKeyset, keysetEncryptionAEAD)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(gotKeyset, wantKeyset) {
		t.Errorf("gotKeyset = %v, want %v", gotKeyset, wantKeyset)
	}
}

func TestConvertProtoEncryptedKeysetIntoHandle(t *testing.T) {
	keysetEncryptionAEAD := &fakeAEAD{}
	handle, err := newKeysetHandleFromProto(testKeysetProto())
	if err != nil {
		t.Fatal(err)
	}
	buff := &bytes.Buffer{}
	if err := handle.Write(NewBinaryWriter(buff), keysetEncryptionAEAD); err != nil {
		t.Fatal(err)
	}
	encryptedKeyset := new(tinkpb.EncryptedKeyset)
	err = proto.Unmarshal(buff.Bytes(), encryptedKeyset)
	if err != nil {
		t.Fatal(err)
	}

	// This:
	memReader := &MemReaderWriter{
		EncryptedKeyset: encryptedKeyset,
	}
	wantHandle, err := Read(memReader, keysetEncryptionAEAD)
	if err != nil {
		t.Fatal(err)
	}

	// can be replaced by this:
	serializedKeyset, err := proto.Marshal(encryptedKeyset)
	if err != nil {
		t.Fatal(err)
	}
	gotHandle, err := Read(NewBinaryReader(bytes.NewBuffer(serializedKeyset)), keysetEncryptionAEAD)
	if err != nil {
		t.Fatal(err)
	}

	if got, want := keysetMaterial(gotHandle), keysetMaterial(wantHandle); !proto.Equal(got, want) {
		t.Errorf("gotHandle contains %s, want %s", got, want)
	}
}
