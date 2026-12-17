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

// Package keymanagerregistry provides an internal global registry of legacy key
// managers.
package keymanagerregistry

import (
	"fmt"

	"google.golang.org/protobuf/proto"
	"github.com/tink-crypto/tink-go/v2/internal/syncmap"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

// KeyManager understands keys of a specific key type: it can generate keys of a
// supported type and create primitives for supported keys.
type KeyManager interface {
	// Primitive constructs a primitive instance for the key given in
	// serializedKey, which must be a serialized key protocol buffer handled by
	// this manager.
	Primitive(serializedKey []byte) (any, error)

	// NewKey generates a new key according to the specification in
	// serializedKeyFormat, which must be supported by this manager.
	NewKey(serializedKeyFormat []byte) (proto.Message, error)

	// DoesSupport returns true iff this KeyManager supports the key type
	// identified by typeURL.
	DoesSupport(typeURL string) bool

	// TypeURL returns the type URL that identifies the key type of keys managed
	// by this key manager.
	TypeURL() string

	// NewKeyData generates a new KeyData according to the specification in
	// serializedKeyFormat.
	NewKeyData(serializedKeyFormat []byte) (*tinkpb.KeyData, error)
}

// PrivateKeyManager is a [KeyManager] that understands private key types.
type PrivateKeyManager interface {
	KeyManager

	// PublicKeyData extracts the public key data from the private key.
	PublicKeyData(serializedKey []byte) (*tinkpb.KeyData, error)
}

var keyManagers = syncmap.New[string, KeyManager]() // typeURL -> KeyManager

// Register registers km in the global key manager registry.
//
// Does not allow overwriting existing key managers.
func Register(km KeyManager) error {
	if km == nil {
		return fmt.Errorf("keymanagerregistry.Register: key manager is nil")
	}
	typeURL := km.TypeURL()
	if _, existed := keyManagers.LoadOrStore(typeURL, km); existed {
		return fmt.Errorf("keymanagerregistry.Register: type %s already registered", typeURL)
	}
	return nil
}

// Lookup returns the registered [KeyManager] for typeURL.
func Lookup(typeURL string) (KeyManager, error) {
	km, existed := keyManagers.Load(typeURL)
	if !existed {
		return nil, fmt.Errorf("keymanagerregistry.Lookup: unsupported key type: %s", typeURL)
	}
	return km, nil
}

// Unregister removes the key manager for typeURL from the registry.
// Does nothing if no key manager is registered for typeURL.
//
// This function is intended to be used in tests only.
func Unregister(typeURL string) {
	keyManagers.Delete(typeURL)
}
