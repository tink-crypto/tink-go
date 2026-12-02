// Copyright 2024 Google LLC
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

// Package config provides internal implementation of Configs.
package config

import (
	"fmt"
	"maps"
	"reflect"

	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/key"
)

type index struct {
	keyType       reflect.Type
	primitiveType reflect.Type
}

// Config keeps a collection of functions that create a primitive from
// [key.Key].
type Config struct {
	legacyPrimitiveConstructors map[reflect.Type]func(key key.Key) (any, error)
	primitiveConstructors       map[index]func(key key.Key) (any, error)
}

// LegacyPrimitiveFromKey creates a primitive from the given [key.Key]. Returns an
// error if there is no primitiveConstructor registered for the given key.
//
// This implements [keyset.PrimitivesConfig].
func (c *Config) LegacyPrimitiveFromKey(k key.Key, _ internalapi.Token) (any, error) {
	keyType := reflect.TypeOf(k)
	creator, ok := c.legacyPrimitiveConstructors[keyType]
	if !ok {
		return nil, fmt.Errorf("LegacyPrimitiveFromKey: no primitive creator from key %v registered", keyType)
	}
	return creator(k)
}

// PrimitiveFromKey creates a primitive of type primitiveType from the given
// [key.Key]. Returns an error if there is no primitiveConstructor registered
// for the given (key, primitiveType) pair.
//
// This implements [keyset.PrimitivesConfig].
func (c *Config) PrimitiveFromKey(k key.Key, primitiveType reflect.Type, _ internalapi.Token) (any, error) {
	keyType := reflect.TypeOf(k)
	creator, ok := c.primitiveConstructors[index{keyType: keyType, primitiveType: primitiveType}]
	if !ok {
		return nil, fmt.Errorf("PrimitiveFromKey: no primitive creator from key %v to %v registered", keyType, primitiveType)
	}
	return creator(k)
}

// Builder keeps a collection of functions that create a primitive from
// [key.Key].
type Builder struct {
	config Config
}

// RegisterLegacyPrimitiveConstructor registers a primitiveConstructor for the keyType.
// Not thread-safe.
//
// Returns an error if a primitiveConstructor for the keyType already
// registered (no matter whether it's the same object or different, since
// constructors are of type [Func] and they are never considered equal in Go
// unless they are nil).
func (b *Builder) RegisterLegacyPrimitiveConstructor(keyType reflect.Type, constructor func(key key.Key) (any, error), _ internalapi.Token) error {
	if _, ok := b.config.legacyPrimitiveConstructors[keyType]; ok {
		return fmt.Errorf("RegisterLegacyPrimitiveConstructor: attempt to register a different primitive constructor for the same key type %v", keyType)
	}
	b.config.legacyPrimitiveConstructors[keyType] = constructor
	return nil
}

// AddPrimitiveConstructor adds a constructor that creates primitives of type P
// from keys of type K to b. Not thread-safe.
//
// Returns an error if b or constructor is nil, or if a constructor for the
// (K, P) pair is already registered (no matter whether it's the same object or
// different, since constructors are of type [Func] and they are never
// considered equal in Go unless they are nil).
//
// TODO: b/590997162 - Make this a generic method on [Builder] once Tink requires
// Go 1.27, which supports type parameters on methods.
func AddPrimitiveConstructor[K key.Key, P any](b *Builder, constructor func(key key.Key) (any, error), _ internalapi.Token) error {
	if b == nil || constructor == nil {
		return fmt.Errorf("AddPrimitiveConstructor: builder and constructor must be non-nil")
	}
	idx := index{keyType: reflect.TypeFor[K](), primitiveType: reflect.TypeFor[P]()}
	if _, ok := b.config.primitiveConstructors[idx]; ok {
		return fmt.Errorf("AddPrimitiveConstructor: attempt to register a different primitive constructor for the same (key, primitive) pair (%v, %v)", idx.keyType, idx.primitiveType)
	}
	b.config.primitiveConstructors[idx] = constructor
	return nil
}

// Build creates a [Config] from the [Builder].
func (b *Builder) Build() Config {
	c := Config{
		legacyPrimitiveConstructors: maps.Clone(b.config.legacyPrimitiveConstructors),
		primitiveConstructors:       maps.Clone(b.config.primitiveConstructors),
	}
	return c
}

// NewBuilder creates an empty [Builder].
func NewBuilder() *Builder {
	return &Builder{
		config: Config{
			legacyPrimitiveConstructors: map[reflect.Type]func(key key.Key) (any, error){},
			primitiveConstructors:       map[index]func(key key.Key) (any, error){},
		},
	}
}
