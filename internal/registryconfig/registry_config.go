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

// Package registryconfig is a transitioning stepping stone used by the
// keyset handle in cases where a configuration is not provided by the user,
// so it needs to resort to using the old global registry methods.
package registryconfig

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keygenregistry"
	"github.com/tink-crypto/tink-go/v2/internal/keymanagerregistry"
	"github.com/tink-crypto/tink-go/v2/internal/primitiveregistry"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/internal/registryconfig/legacyprimitive"
	"github.com/tink-crypto/tink-go/v2/key"
)

// RegistryConfig is an internal way for the keyset handle to access the
// old global Registry through the new Configuration interface.
type RegistryConfig struct{}

// PrimitiveFromKey constructs a primitive of type primitiveType from a
// [key.Key] using the registry.
//
// It first looks up a typed constructor via
// [primitiveregistry.PrimitiveFromKey]. Only when no typed constructor is
// registered for (key, primitiveType) does it fall back to the legacy
// [keymanagerregistry.KeyManager] path, checking that the resulting primitive is
// assignable to primitiveType.
func (c *RegistryConfig) PrimitiveFromKey(key key.Key, primitiveType reflect.Type, _ internalapi.Token) (any, error) {
	if primitiveType == nil {
		return nil, fmt.Errorf("primitiveType is nil")
	}
	p, err := primitiveregistry.PrimitiveFromKey(key, primitiveType)
	if err == nil {
		return p, nil
	}
	if !errors.Is(err, primitiveregistry.ErrNoPrimitiveConstructor) {
		return nil, err
	}
	legacyPrimitive, err := rawLegacyKeyManagerPrimitive(key)
	if err != nil {
		return nil, err
	}
	if legacyPrimitive == nil || !reflect.TypeOf(legacyPrimitive).AssignableTo(primitiveType) {
		return nil, fmt.Errorf("legacy primitive of type %T is not assignable to %v", legacyPrimitive, primitiveType)
	}
	return legacyprimitive.New(legacyPrimitive), nil
}

// KeyFromParameters creates a new [key.Key] from params using the global key
// generation registry.
func (c *RegistryConfig) KeyFromParameters(params key.Parameters, idRequirement uint32, _ internalapi.Token) (key.Key, error) {
	if params == nil {
		return nil, fmt.Errorf("params is nil")
	}
	return keygenregistry.CreateKey(params, idRequirement)
}

// SerializeKey serializes k into a [protoserialization.KeySerialization] using
// the global serialization registry.
func (c *RegistryConfig) SerializeKey(k key.Key, _ internalapi.Token) (*protoserialization.KeySerialization, error) {
	if k == nil {
		return nil, fmt.Errorf("key is nil")
	}
	return protoserialization.SerializeKey(k)
}

// ParseKey parses s into a [key.Key] using the global serialization registry.
//
// If no parser is registered for the key's type URL, ParseKey returns a
// fallback key, preserving global registry behavior.
func (c *RegistryConfig) ParseKey(s *protoserialization.KeySerialization, _ internalapi.Token) (key.Key, error) {
	if s == nil {
		return nil, fmt.Errorf("key serialization is nil")
	}
	return protoserialization.ParseKey(s)
}

// SerializeParameters serializes p into a
// [protoserialization.ParametersSerialization] using the global serialization
// registry.
func (c *RegistryConfig) SerializeParameters(p key.Parameters, _ internalapi.Token) (*protoserialization.ParametersSerialization, error) {
	if p == nil {
		return nil, fmt.Errorf("parameters is nil")
	}
	kt, err := protoserialization.SerializeParameters(p)
	if err != nil {
		return nil, err
	}
	return protoserialization.NewParametersSerialization(kt)
}

// ParseParameters parses s into a [key.Parameters] using the global
// serialization registry.
//
// If no parser is registered for the type URL of s, ParseParameters returns an
// error.
func (c *RegistryConfig) ParseParameters(s *protoserialization.ParametersSerialization, _ internalapi.Token) (key.Parameters, error) {
	if s == nil {
		return nil, fmt.Errorf("parameters serialization is nil")
	}
	kt := s.KeyTemplate()
	if kt == nil {
		return nil, fmt.Errorf("parameters serialization key template is nil")
	}
	return protoserialization.ParseParameters(kt)
}

func rawLegacyKeyManagerPrimitive(k key.Key) (any, error) {
	ps, err := protoserialization.SerializeKey(k)
	if err != nil {
		return nil, err
	}
	keyData := ps.KeyData()
	if keyData == nil {
		return nil, fmt.Errorf("registryconfig: invalid key data")
	}
	if len(keyData.GetValue()) == 0 {
		return nil, fmt.Errorf("registryconfig: invalid serialized key")
	}
	km, err := keymanagerregistry.Lookup(keyData.GetTypeUrl())
	if err != nil {
		return nil, err
	}
	return km.Primitive(keyData.GetValue())
}
