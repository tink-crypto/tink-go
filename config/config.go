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

// Package config provides opaque algorithm configurations for Tink.
package config

import (
	"errors"
	"reflect"

	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/key"
)

// Config is an immutable set of algorithms created by Tink.
//
// It implements [keyset.PrimitivesConfig], [keyset.KeyGenConfig], and
// [protokeysetformat.ProtoSerializationConfig].
type Config struct {
	cfg *internalconfig.Config
}

// New wraps c in a [Config].
//
// Only Tink can call it, because it needs an [internalapi.Token].
func New(c *internalconfig.Config, _ internalapi.Token) *Config {
	return &Config{cfg: c}
}

// PrimitiveFromKey creates a primitive of type primitiveType from k.
//
// It implements [keyset.PrimitivesConfig].
func (c *Config) PrimitiveFromKey(k key.Key, primitiveType reflect.Type, t internalapi.Token) (any, error) {
	if c == nil || c.cfg == nil {
		return nil, errors.New("config.PrimitiveFromKey: config is nil or uninitialized")
	}
	return c.cfg.PrimitiveFromKey(k, primitiveType, t)
}

// KeyFromParameters creates a new [key.Key] from p with idRequirement.
//
// It implements [keyset.KeyGenConfig].
func (c *Config) KeyFromParameters(p key.Parameters, idRequirement uint32, t internalapi.Token) (key.Key, error) {
	if c == nil || c.cfg == nil {
		return nil, errors.New("config.KeyFromParameters: config is nil or uninitialized")
	}
	return c.cfg.KeyFromParameters(p, idRequirement, t)
}

// SerializeKey serializes k into a [protoserialization.KeySerialization].
//
// It implements [protokeysetformat.ProtoSerializationConfig].
func (c *Config) SerializeKey(k key.Key, t internalapi.Token) (*protoserialization.KeySerialization, error) {
	if c == nil || c.cfg == nil {
		return nil, errors.New("config.SerializeKey: config is nil or uninitialized")
	}
	return c.cfg.SerializeKey(k, t)
}

// ParseKey parses s into a [key.Key].
//
// It implements [protokeysetformat.ProtoSerializationConfig].
func (c *Config) ParseKey(s *protoserialization.KeySerialization, t internalapi.Token) (key.Key, error) {
	if c == nil || c.cfg == nil {
		return nil, errors.New("config.ParseKey: config is nil or uninitialized")
	}
	return c.cfg.ParseKey(s, t)
}

// SerializeParameters serializes p into a
// [protoserialization.ParametersSerialization].
//
// It implements [protokeysetformat.ProtoSerializationConfig].
func (c *Config) SerializeParameters(p key.Parameters, t internalapi.Token) (*protoserialization.ParametersSerialization, error) {
	if c == nil || c.cfg == nil {
		return nil, errors.New("config.SerializeParameters: config is nil or uninitialized")
	}
	return c.cfg.SerializeParameters(p, t)
}

// ParseParameters parses ps into a [key.Parameters].
//
// It implements [protokeysetformat.ProtoSerializationConfig].
func (c *Config) ParseParameters(ps *protoserialization.ParametersSerialization, t internalapi.Token) (key.Parameters, error) {
	if c == nil || c.cfg == nil {
		return nil, errors.New("config.ParseParameters: config is nil or uninitialized")
	}
	return c.cfg.ParseParameters(ps, t)
}
