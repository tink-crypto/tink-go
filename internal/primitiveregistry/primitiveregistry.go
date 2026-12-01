// Copyright 2025 Google LLC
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

// Package primitiveregistry provides a registry for primitive constructors.
package primitiveregistry

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/tink-crypto/tink-go/v2/internal/syncmap"
	"github.com/tink-crypto/tink-go/v2/key"
)

// ErrNoPrimitiveConstructor is returned by [PrimitiveFromKey] when no
// constructor is registered for the given (key type, primitive type) pair.
var ErrNoPrimitiveConstructor = errors.New("no primitive constructor registered")

type index struct {
	keyType       reflect.Type
	primitiveType reflect.Type
}

var (
	legacyPrimitiveConstructors = syncmap.New[reflect.Type, primitiveConstructor]()
	primitiveConstructors       = syncmap.New[index, primitiveConstructor]()
)

type primitiveConstructor func(key key.Key) (any, error)

// RegisterLegacyPrimitiveConstructor registers a function that constructs primitives
// from a given [key.Key] to the global registry.
func RegisterLegacyPrimitiveConstructor[K key.Key](constructor primitiveConstructor) error {
	keyType := reflect.TypeFor[K]()
	existing, loaded := legacyPrimitiveConstructors.LoadOrStore(keyType, constructor)
	if loaded && reflect.ValueOf(existing).Pointer() != reflect.ValueOf(constructor).Pointer() {
		return fmt.Errorf("a different constructor already registered for %v", keyType)
	}
	return nil
}

// UnregisterLegacyPrimitiveConstructor removes the primitive constructor for the
// given key type.
//
// This function is intended to be used in tests only.
func UnregisterLegacyPrimitiveConstructor[K key.Key]() {
	legacyPrimitiveConstructors.Delete(reflect.TypeFor[K]())
}

// LegacyPrimitiveFromKey constructs a primitive from a given [key.Key].
func LegacyPrimitiveFromKey(key key.Key) (any, error) {
	if key == nil {
		return nil, fmt.Errorf("key is nil")
	}
	constructor, found := legacyPrimitiveConstructors.Load(reflect.TypeOf(key))
	if !found {
		return nil, fmt.Errorf("no constructor found for key %T", key)
	}
	return constructor(key)
}

// RegisterPrimitiveConstructor registers a function that constructs primitives
// of type P from keys of type K to the global registry.
func RegisterPrimitiveConstructor[K key.Key, P any](constructor primitiveConstructor) error {
	if constructor == nil {
		return fmt.Errorf("constructor is nil")
	}
	idx := index{
		keyType:       reflect.TypeFor[K](),
		primitiveType: reflect.TypeFor[P](),
	}
	existing, loaded := primitiveConstructors.LoadOrStore(idx, constructor)
	if loaded && reflect.ValueOf(existing).Pointer() != reflect.ValueOf(constructor).Pointer() {
		return fmt.Errorf("a different constructor already registered for (%v, %v)", idx.keyType, idx.primitiveType)
	}
	return nil
}

// UnregisterPrimitiveConstructor removes the primitive constructor for the
// given (key type, primitive type) pair.
//
// This function is intended to be used in tests only.
func UnregisterPrimitiveConstructor[K key.Key, P any]() {
	primitiveConstructors.Delete(index{
		keyType:       reflect.TypeFor[K](),
		primitiveType: reflect.TypeFor[P](),
	})
}

// PrimitiveFromKey constructs a primitive of type primitiveType from a given
// [key.Key].
//
// Returns an error wrapping [ErrNoPrimitiveConstructor] (checkable via
// [errors.Is]) if no constructor is registered for the (key, primitiveType)
// pair. Unlike [LegacyPrimitiveFromKey], it never consults constructors
// registered with [RegisterLegacyPrimitiveConstructor].
func PrimitiveFromKey(key key.Key, primitiveType reflect.Type) (any, error) {
	if key == nil {
		return nil, fmt.Errorf("key is nil")
	}
	if primitiveType == nil {
		return nil, fmt.Errorf("primitiveType is nil")
	}
	idx := index{
		keyType:       reflect.TypeOf(key),
		primitiveType: primitiveType,
	}
	constructor, found := primitiveConstructors.Load(idx)
	if !found {
		return nil, fmt.Errorf("%w for key %T and primitive %v", ErrNoPrimitiveConstructor, key, primitiveType)
	}
	return constructor(key)
}
