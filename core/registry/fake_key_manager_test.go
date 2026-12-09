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
	"fmt"

	"google.golang.org/protobuf/proto"
	testonlypb "github.com/tink-crypto/tink-go/v2/proto/test_only_key_go_proto"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

// This file is in package registry, so it cannot import packages that depend
// on registry, such as keytest.

// fakeKeyManagerTypeURL is the type URL of fakeKeyManager.
//
// It must not be the type URL of a key manager that Tink registers: with
// "go test", this file is linked with the tests in package registry_test, whose
// imports register key managers in the same registry.
const fakeKeyManagerTypeURL = "type.googleapis.com/google.crypto.tink.RegistryToDeleteTestKey"

// fakeKeyValueByte is the value of every byte of the keys that fakeKeyManager
// generates.
const fakeKeyValueByte = 0x42

// fakeKeyManager is a KeyManager that generates keys from a serialized
// testonlypb.TestOnlyKeyFormat.
type fakeKeyManager struct{}

var _ KeyManager = (*fakeKeyManager)(nil)

func (m *fakeKeyManager) TypeURL() string { return fakeKeyManagerTypeURL }

func (m *fakeKeyManager) DoesSupport(typeURL string) bool {
	return typeURL == fakeKeyManagerTypeURL
}

// NewKey returns a key whose value has the size given in serializedKeyFormat.
func (m *fakeKeyManager) NewKey(serializedKeyFormat []byte) (proto.Message, error) {
	keyFormat := new(testonlypb.TestOnlyKeyFormat)
	if err := proto.Unmarshal(serializedKeyFormat, keyFormat); err != nil {
		return nil, fmt.Errorf("fakeKeyManager: invalid key format: %v", err)
	}
	return &testonlypb.TestOnlyLegacyKey{
		KeyValue: bytes.Repeat([]byte{fakeKeyValueByte}, int(keyFormat.GetKeySize())),
	}, nil
}

func (m *fakeKeyManager) NewKeyData(serializedKeyFormat []byte) (*tinkpb.KeyData, error) {
	return nil, errors.New("fakeKeyManager: NewKeyData is not implemented")
}

func (m *fakeKeyManager) Primitive(serializedKey []byte) (any, error) {
	return nil, errors.New("fakeKeyManager: Primitive is not implemented")
}
