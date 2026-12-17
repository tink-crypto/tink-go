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

package registry

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"github.com/tink-crypto/tink-go/v2/internal/keymanagerregistry"
	"github.com/tink-crypto/tink-go/v2/tink"
	testonlypb "github.com/tink-crypto/tink-go/v2/proto/test_only_key_go_proto"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

// The key manager used by these tests is in fake_key_manager_test.go.

// registerFakeKeyManager registers a fakeKeyManager until the end of the test.
func registerFakeKeyManager(t *testing.T) {
	t.Helper()
	if err := RegisterKeyManager(&fakeKeyManager{}); err != nil {
		t.Fatalf("RegisterKeyManager(&fakeKeyManager{}) err = %v, want nil", err)
	}
	t.Cleanup(func() { keymanagerregistry.Unregister(fakeKeyManagerTypeURL) })
}

func TestNewKeyReturnsKeyFromKeyManager(t *testing.T) {
	registerFakeKeyManager(t)

	for _, keySize := range []uint32{16, 32} {
		serializedKeyFormat, err := proto.Marshal(&testonlypb.TestOnlyKeyFormat{KeySize: keySize})
		if err != nil {
			t.Fatalf("proto.Marshal() err = %v, want nil", err)
		}
		template := &tinkpb.KeyTemplate{
			TypeUrl: fakeKeyManagerTypeURL,
			Value:   serializedKeyFormat,
		}

		got, err := NewKey(template)
		if err != nil {
			t.Fatalf("NewKey(%v) err = %v, want nil", template, err)
		}

		want := &testonlypb.TestOnlyLegacyKey{
			KeyValue: bytes.Repeat([]byte{fakeKeyValueByte}, int(keySize)),
		}
		if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
			t.Errorf("NewKey(%v) returned unexpected diff (-want +got):\n%s", template, diff)
		}
	}
}

func TestNewKeyFailsIfKeyManagerFails(t *testing.T) {
	registerFakeKeyManager(t)
	// 0xff is not a serialized testonlypb.TestOnlyKeyFormat.
	template := &tinkpb.KeyTemplate{
		TypeUrl: fakeKeyManagerTypeURL,
		Value:   []byte{0xff},
	}

	if _, err := NewKey(template); err == nil {
		t.Errorf("NewKey(%v) err = nil, want error", template)
	}
}

func TestNewKeyFailsWithNilTemplate(t *testing.T) {
	if _, err := NewKey(nil); err == nil {
		t.Errorf("NewKey(nil) err = nil, want error")
	}
}

func TestNewKeyFailsWithUnregisteredTypeURL(t *testing.T) {
	template := &tinkpb.KeyTemplate{
		TypeUrl: "type.googleapis.com/google.crypto.tink.RegistryUnregisteredTestKey",
		Value:   []byte{0},
	}

	if _, err := NewKey(template); err == nil {
		t.Errorf("NewKey(%v) err = nil, want error", template)
	}
}

type stubKMSClient struct {
	prefix string
}

var _ KMSClient = (*stubKMSClient)(nil)

func (c *stubKMSClient) Supported(keyURI string) bool {
	return strings.HasPrefix(keyURI, c.prefix)
}

func (c *stubKMSClient) GetAEAD(keyURI string) (tink.AEAD, error) {
	return nil, errors.New("stubKMSClient: GetAEAD is not implemented")
}

func TestClearKMSClients(t *testing.T) {
	t.Cleanup(ClearKMSClients)

	client1 := &stubKMSClient{prefix: "stub-kms://prefix1/"}
	client2 := &stubKMSClient{prefix: "stub-kms://prefix2/"}
	RegisterKMSClient(client1)
	RegisterKMSClient(client2)

	uri1 := "stub-kms://prefix1/key"
	uri2 := "stub-kms://prefix2/key"
	got1, err := GetKMSClient(uri1)
	if err != nil {
		t.Fatalf("GetKMSClient(%q) before ClearKMSClients() err = %v, want nil", uri1, err)
	}
	if got1 != client1 {
		t.Errorf("GetKMSClient(%q) before ClearKMSClients() = %v, want %v", uri1, got1, client1)
	}
	got2, err := GetKMSClient(uri2)
	if err != nil {
		t.Fatalf("GetKMSClient(%q) before ClearKMSClients() err = %v, want nil", uri2, err)
	}
	if got2 != client2 {
		t.Errorf("GetKMSClient(%q) before ClearKMSClients() = %v, want %v", uri2, got2, client2)
	}

	ClearKMSClients()

	if _, err := GetKMSClient(uri1); err == nil {
		t.Errorf("GetKMSClient(%q) after ClearKMSClients() err = nil, want error", uri1)
	}
	if _, err := GetKMSClient(uri2); err == nil {
		t.Errorf("GetKMSClient(%q) after ClearKMSClients() err = nil, want error", uri2)
	}
}

func TestGetKeyManagerReturnsRegisteredKeyManager(t *testing.T) {
	registerFakeKeyManager(t)

	got, err := GetKeyManager(fakeKeyManagerTypeURL)
	if err != nil {
		t.Fatalf("GetKeyManager(%q) err = %v, want nil", fakeKeyManagerTypeURL, err)
	}
	if _, ok := got.(*fakeKeyManager); !ok {
		t.Errorf("GetKeyManager(%q) = %T, want *fakeKeyManager", fakeKeyManagerTypeURL, got)
	}
}

func TestGetKeyManagerFailsWithUnregisteredTypeURL(t *testing.T) {
	const typeURL = "type.googleapis.com/google.crypto.tink.RegistryUnregisteredTestKey"
	if got, err := GetKeyManager(typeURL); err == nil {
		t.Errorf("GetKeyManager(%q) = (%v, nil), want error", typeURL, got)
	}
}
