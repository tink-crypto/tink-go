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
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/key"
)

type index struct {
	keyType       reflect.Type
	primitiveType reflect.Type
}

// Config keeps a collection of functions and objects for creating primitives
// from keys, creating keys from parameters, and serializing and parsing keys
// and parameters.
//
// A Config returned by [Builder.Build] is immutable and safe for concurrent
// use.
type Config struct {
	primitiveConstructors map[index]func(key key.Key) (any, error)
	keyCreators           map[reflect.Type]func(params key.Parameters, idRequirement uint32) (key.Key, error)
	keySerializers        map[reflect.Type]protoserialization.KeySerializer
	keyParsers            map[string]protoserialization.KeyParser
	parametersSerializers map[reflect.Type]protoserialization.ParametersSerializer
	parametersParsers     map[string]protoserialization.ParametersParser
	parametersFilters     map[reflect.Type]func(key.Parameters) error
}

func (c *Config) checkParameters(p key.Parameters) error {
	if p == nil {
		return nil
	}
	filter, ok := c.parametersFilters[reflect.TypeOf(p)]
	if !ok {
		return nil
	}
	return filter(p)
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
	if err := c.checkParameters(k.Parameters()); err != nil {
		return nil, fmt.Errorf("PrimitiveFromKey: %w", err)
	}
	return creator(k)
}

// KeyFromParameters creates a new [key.Key] from params with idRequirement.
//
// It returns an error if params is nil or if no key creator is registered for
// the concrete type of params.
func (c *Config) KeyFromParameters(params key.Parameters, idRequirement uint32, _ internalapi.Token) (key.Key, error) {
	if params == nil {
		return nil, fmt.Errorf("KeyFromParameters: params must be non-nil")
	}
	paramsType := reflect.TypeOf(params)
	creator, ok := c.keyCreators[paramsType]
	if !ok {
		return nil, fmt.Errorf("KeyFromParameters: no key creator for parameters %v registered", paramsType)
	}
	if err := c.checkParameters(params); err != nil {
		return nil, fmt.Errorf("KeyFromParameters: %w", err)
	}
	return creator(params, idRequirement)
}

// SerializeKey serializes k into a [protoserialization.KeySerialization].
//
// It returns an error if k is nil or if no key serializer is registered for the
// concrete type of k.
func (c *Config) SerializeKey(k key.Key, _ internalapi.Token) (*protoserialization.KeySerialization, error) {
	if k == nil {
		return nil, fmt.Errorf("SerializeKey: k must be non-nil")
	}
	keyType := reflect.TypeOf(k)
	serializer, ok := c.keySerializers[keyType]
	if !ok {
		return nil, fmt.Errorf("SerializeKey: no key serializer for key %v registered", keyType)
	}
	if err := c.checkParameters(k.Parameters()); err != nil {
		return nil, fmt.Errorf("SerializeKey: %w", err)
	}
	return serializer.SerializeKey(k)
}

// ParseKey parses s into a [key.Key].
//
// It returns an error if s is nil or if no key parser is registered for the
// type URL of s.
func (c *Config) ParseKey(s *protoserialization.KeySerialization, _ internalapi.Token) (key.Key, error) {
	if s == nil {
		return nil, fmt.Errorf("ParseKey: s must be non-nil")
	}
	typeURL := s.KeyData().GetTypeUrl()
	parser, ok := c.keyParsers[typeURL]
	if !ok {
		return nil, fmt.Errorf("ParseKey: no key parser for type URL %q registered", typeURL)
	}
	k, err := parser.ParseKey(s)
	if err != nil {
		return nil, err
	}
	if k != nil {
		if err := c.checkParameters(k.Parameters()); err != nil {
			return nil, fmt.Errorf("ParseKey: %w", err)
		}
	}
	return k, nil
}

// SerializeParameters serializes p into a
// [protoserialization.ParametersSerialization].
//
// It returns an error if p is nil or if no parameters serializer is registered
// for the concrete type of p.
func (c *Config) SerializeParameters(p key.Parameters, _ internalapi.Token) (*protoserialization.ParametersSerialization, error) {
	if p == nil {
		return nil, fmt.Errorf("SerializeParameters: p must be non-nil")
	}
	paramsType := reflect.TypeOf(p)
	serializer, ok := c.parametersSerializers[paramsType]
	if !ok {
		return nil, fmt.Errorf("SerializeParameters: no parameters serializer for parameters %v registered", paramsType)
	}
	if err := c.checkParameters(p); err != nil {
		return nil, fmt.Errorf("SerializeParameters: %w", err)
	}
	kt, err := serializer.Serialize(p)
	if err != nil {
		return nil, err
	}
	return protoserialization.NewParametersSerialization(kt)
}

// ParseParameters parses s into a [key.Parameters].
//
// It returns an error if s is nil or if no parameters parser is registered for
// the type URL of s.
func (c *Config) ParseParameters(s *protoserialization.ParametersSerialization, _ internalapi.Token) (key.Parameters, error) {
	if s == nil {
		return nil, fmt.Errorf("ParseParameters: s must be non-nil")
	}
	kt := s.KeyTemplate()
	if kt == nil {
		return nil, fmt.Errorf("ParseParameters: s.KeyTemplate() must be non-nil")
	}
	typeURL := kt.GetTypeUrl()
	parser, ok := c.parametersParsers[typeURL]
	if !ok {
		return nil, fmt.Errorf("ParseParameters: no parameters parser for type URL %q registered", typeURL)
	}
	p, err := parser.Parse(kt)
	if err != nil {
		return nil, err
	}
	if err := c.checkParameters(p); err != nil {
		return nil, fmt.Errorf("ParseParameters: %w", err)
	}
	return p, nil
}

// Builder constructs a [Config].
//
// The zero value of Builder is an empty builder ready to use. Builder is not
// safe for concurrent use.
type Builder struct {
	config Config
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
	if b.config.primitiveConstructors == nil {
		b.config.primitiveConstructors = make(map[index]func(key key.Key) (any, error))
	}
	b.config.primitiveConstructors[idx] = constructor
	return nil
}

// AddKeyCreator adds a key creator for parameters of type P to b. Not
// thread-safe.
//
// Returns an error if b or creator is nil, or if a key creator for P is
// already registered (no matter whether it's the same object or different,
// since creators are of type [Func] and they are never considered equal in Go
// unless they are nil).
//
// TODO: b/590373716 - Make this a generic method on [Builder] once Tink requires
// Go 1.27, which supports type parameters on methods.
func AddKeyCreator[P key.Parameters](b *Builder, creator func(params key.Parameters, idRequirement uint32) (key.Key, error), _ internalapi.Token) error {
	if b == nil || creator == nil {
		return fmt.Errorf("AddKeyCreator: builder and creator must be non-nil")
	}
	paramsType := reflect.TypeFor[P]()
	if _, ok := b.config.keyCreators[paramsType]; ok {
		return fmt.Errorf("AddKeyCreator: attempt to register a different key creator for the same parameters type %v", paramsType)
	}
	if b.config.keyCreators == nil {
		b.config.keyCreators = make(map[reflect.Type]func(params key.Parameters, idRequirement uint32) (key.Key, error))
	}
	b.config.keyCreators[paramsType] = creator
	return nil
}

// AddKeySerializer adds a key serializer for keys of type K to b. Not
// thread-safe.
//
// Returns an error if b or serializer is nil, or if a key serializer for K is
// already registered.
//
// TODO: b/590373716 - Make this a generic method on [Builder] once Tink requires
// Go 1.27, which supports type parameters on methods.
func AddKeySerializer[K key.Key](b *Builder, serializer protoserialization.KeySerializer, _ internalapi.Token) error {
	if b == nil || serializer == nil {
		return fmt.Errorf("AddKeySerializer: builder and serializer must be non-nil")
	}
	keyType := reflect.TypeFor[K]()
	if _, ok := b.config.keySerializers[keyType]; ok {
		return fmt.Errorf("AddKeySerializer: attempt to register a key serializer for already-registered key type %v", keyType)
	}
	if b.config.keySerializers == nil {
		b.config.keySerializers = make(map[reflect.Type]protoserialization.KeySerializer)
	}
	b.config.keySerializers[keyType] = serializer
	return nil
}

// AddKeyParser adds a key parser for typeURL to b. Not thread-safe.
//
// Returns an error if b or parser is nil, typeURL is empty, or if a key parser
// for typeURL is already registered.
func AddKeyParser(b *Builder, typeURL string, parser protoserialization.KeyParser, _ internalapi.Token) error {
	if b == nil || typeURL == "" || parser == nil {
		return fmt.Errorf("AddKeyParser: builder and parser must be non-nil and typeURL must be non-empty")
	}
	if _, ok := b.config.keyParsers[typeURL]; ok {
		return fmt.Errorf("AddKeyParser: attempt to register a key parser for already-registered type URL %q", typeURL)
	}
	if b.config.keyParsers == nil {
		b.config.keyParsers = make(map[string]protoserialization.KeyParser)
	}
	b.config.keyParsers[typeURL] = parser
	return nil
}

// AddParametersSerializer adds a parameters serializer for parameters of type P
// to b. Not thread-safe.
//
// Returns an error if b or serializer is nil, or if a parameters serializer for
// P is already registered.
//
// TODO: b/590373716 - Make this a generic method on [Builder] once Tink requires
// Go 1.27, which supports type parameters on methods.
func AddParametersSerializer[P key.Parameters](b *Builder, serializer protoserialization.ParametersSerializer, _ internalapi.Token) error {
	if b == nil || serializer == nil {
		return fmt.Errorf("AddParametersSerializer: builder and serializer must be non-nil")
	}
	paramsType := reflect.TypeFor[P]()
	if _, ok := b.config.parametersSerializers[paramsType]; ok {
		return fmt.Errorf("AddParametersSerializer: attempt to register a parameters serializer for already-registered parameters type %v", paramsType)
	}
	if b.config.parametersSerializers == nil {
		b.config.parametersSerializers = make(map[reflect.Type]protoserialization.ParametersSerializer)
	}
	b.config.parametersSerializers[paramsType] = serializer
	return nil
}

// AddParametersParser adds a parameters parser for typeURL to b. Not
// thread-safe.
//
// Returns an error if b or parser is nil, typeURL is empty, or if a parameters
// parser for typeURL is already registered.
func AddParametersParser(b *Builder, typeURL string, parser protoserialization.ParametersParser, _ internalapi.Token) error {
	if b == nil || typeURL == "" || parser == nil {
		return fmt.Errorf("AddParametersParser: builder and parser must be non-nil and typeURL must be non-empty")
	}
	if _, ok := b.config.parametersParsers[typeURL]; ok {
		return fmt.Errorf("AddParametersParser: attempt to register a parameters parser for already-registered type URL %q", typeURL)
	}
	if b.config.parametersParsers == nil {
		b.config.parametersParsers = make(map[string]protoserialization.ParametersParser)
	}
	b.config.parametersParsers[typeURL] = parser
	return nil
}

// AddParametersFilter adds a filter for parameters of type P to b. Not
// thread-safe.
//
// When a filter is registered for P, any operation on the built [Config] with
// parameters of type P (including keys whose [key.Key.Parameters] returns P)
// rejects the operation if filter returns an error.
//
// Returns an error if b or filter is nil, if P is an interface type, or if a
// parameters filter for P is already registered.
//
// TODO: b/590373716 - Make this a generic method on [Builder] once Tink requires
// Go 1.27, which supports type parameters on methods.
func AddParametersFilter[P key.Parameters](b *Builder, filter func(P) error, _ internalapi.Token) error {
	if b == nil || filter == nil {
		return fmt.Errorf("AddParametersFilter: builder and filter must be non-nil")
	}
	paramsType := reflect.TypeFor[P]()
	if paramsType.Kind() == reflect.Interface {
		return fmt.Errorf("AddParametersFilter: parameters type %v must be a concrete type, not an interface", paramsType)
	}
	if _, ok := b.config.parametersFilters[paramsType]; ok {
		return fmt.Errorf("AddParametersFilter: attempt to register a parameters filter for already-registered parameters type %v", paramsType)
	}
	if b.config.parametersFilters == nil {
		b.config.parametersFilters = make(map[reflect.Type]func(key.Parameters) error)
	}
	b.config.parametersFilters[paramsType] = func(p key.Parameters) error {
		typed, ok := p.(P)
		if !ok {
			return fmt.Errorf("unexpected parameters type %T, want %v", p, paramsType)
		}
		return filter(typed)
	}
	return nil
}

// Build creates a [Config] from the [Builder].
func (b *Builder) Build() Config {
	return Config{
		primitiveConstructors: maps.Clone(b.config.primitiveConstructors),
		keyCreators:           maps.Clone(b.config.keyCreators),
		keySerializers:        maps.Clone(b.config.keySerializers),
		keyParsers:            maps.Clone(b.config.keyParsers),
		parametersSerializers: maps.Clone(b.config.parametersSerializers),
		parametersParsers:     maps.Clone(b.config.parametersParsers),
		parametersFilters:     maps.Clone(b.config.parametersFilters),
	}
}

// NewBuilder creates an empty [Builder].
func NewBuilder() *Builder {
	return &Builder{
		config: Config{
			primitiveConstructors: map[index]func(key key.Key) (any, error){},
			keyCreators:           map[reflect.Type]func(params key.Parameters, idRequirement uint32) (key.Key, error){},
			keySerializers:        map[reflect.Type]protoserialization.KeySerializer{},
			keyParsers:            map[string]protoserialization.KeyParser{},
			parametersSerializers: map[reflect.Type]protoserialization.ParametersSerializer{},
			parametersParsers:     map[string]protoserialization.ParametersParser{},
			parametersFilters:     map[reflect.Type]func(key.Parameters) error{},
		},
	}
}
