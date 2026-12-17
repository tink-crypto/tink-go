// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package prfbasedkeyderivation provides a key derivation function that is based on a PRF.
package prfbasedkeyderivation

import (
	"fmt"

	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keygenregistry"
	"github.com/tink-crypto/tink-go/v2/internal/keymanagerregistry"
	"github.com/tink-crypto/tink-go/v2/internal/primitiveregistry"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/keyderivation/internal/keyderiver"
)

// RegisterPrimitiveConstructor accepts a config object and registers the
// PRF-based key derivation primitive constructor to the provided config.
//
// It is *NOT* part of the public API.
func RegisterPrimitiveConstructor(b *config.Builder, t internalapi.Token) error {
	return config.AddPrimitiveConstructor[*Key, keyderiver.KeyDeriver](b, primitiveConstructor, t)
}

// RegisterKeyCreator registers the PRF-based key derivation key creator to b.
//
// It is *NOT* part of the public API.
func RegisterKeyCreator(b *config.Builder, t internalapi.Token) error {
	return config.AddKeyCreator[*Parameters](b, createKey, t)
}

// RegisterProtoSerialization registers the PRF-based key derivation proto
// serializers and parsers to b.
//
// It is *NOT* part of the public API.
func RegisterProtoSerialization(b *config.Builder, t internalapi.Token) error {
	if err := config.AddKeySerializer[*Key](b, &keySerializer{}, t); err != nil {
		return err
	}
	if err := config.AddKeyParser(b, typeURL, &keyParser{}, t); err != nil {
		return err
	}
	if err := config.AddParametersSerializer[*Parameters](b, &parametersSerializer{}, t); err != nil {
		return err
	}
	return config.AddParametersParser(b, typeURL, &parametersParser{}, t)
}

func init() {
	if err := protoserialization.RegisterKeyParser(typeURL, new(keyParser)); err != nil {
		panic(fmt.Sprintf("prfbasedkeyderivation.init() failed: %v", err))
	}
	if err := protoserialization.RegisterKeySerializer[*Key](new(keySerializer)); err != nil {
		panic(fmt.Sprintf("prfbasedkeyderivation.init() failed: %v", err))
	}
	if err := primitiveregistry.RegisterPrimitiveConstructor[*Key, keyderiver.KeyDeriver](primitiveConstructor); err != nil {
		panic(fmt.Sprintf("prfbasedkeyderivation.init() failed: %v", err))
	}
	if err := protoserialization.RegisterParametersSerializer[*Parameters](new(parametersSerializer)); err != nil {
		panic(fmt.Sprintf("prfbasedkeyderivation.init() failed: %v", err))
	}
	if err := protoserialization.RegisterParametersParser(typeURL, &parametersParser{}); err != nil {
		panic(fmt.Sprintf("prfbasedkeyderivation.init() failed: %v", err))
	}
	if err := keymanagerregistry.Register(new(keyManager)); err != nil {
		panic(fmt.Sprintf("prfbasedkeyderivation.init() failed: %v", err))
	}
	if err := keygenregistry.RegisterKeyCreator[*Parameters](createKey); err != nil {
		panic(fmt.Sprintf("prfbasedkeyderivation.init() failed: %v", err))
	}
}
