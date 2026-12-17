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

// Package xchacha20poly1305 provides a Tink key manager for XChaCha20Poly1305
// keys.
package xchacha20poly1305

import (
	"fmt"

	"google.golang.org/protobuf/proto"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keygenregistry"
	"github.com/tink-crypto/tink-go/v2/internal/keymanagerregistry"
	"github.com/tink-crypto/tink-go/v2/internal/legacykeymanager"
	"github.com/tink-crypto/tink-go/v2/internal/primitiveregistry"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/tink"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
	xchacha20poly1305pb "github.com/tink-crypto/tink-go/v2/proto/xchacha20_poly1305_go_proto"
)

func newKeyManager() keymanagerregistry.KeyManager {
	return legacykeymanager.New(typeURL, primitiveConstructor, tinkpb.KeyData_SYMMETRIC, func(b []byte) (proto.Message, error) {
		protoKey := &xchacha20poly1305pb.XChaCha20Poly1305Key{}
		if err := proto.Unmarshal(b, protoKey); err != nil {
			return nil, err
		}
		return protoKey, nil
	})
}

// RegisterPrimitiveConstructor accepts a config object and registers the
// X-CHACHA20-POLY1305 [tink.AEAD] primitive constructor to the provided config.
//
// It is *NOT* part of the public API.
func RegisterPrimitiveConstructor(b *config.Builder, t internalapi.Token) error {
	return config.AddPrimitiveConstructor[*Key, tink.AEAD](b, primitiveConstructor, t)
}

// RegisterKeyCreator registers the XChaCha20-Poly1305 key creator on b.
//
// It is *NOT* part of the public API.
func RegisterKeyCreator(b *config.Builder, t internalapi.Token) error {
	return config.AddKeyCreator[*Parameters](b, createKey, t)
}

// RegisterProtoSerialization registers the XChaCha20-Poly1305 key and
// parameters serializers and parsers on b.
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
	if err := keymanagerregistry.Register(newKeyManager()); err != nil {
		panic(fmt.Sprintf("xchacha20poly1305.init() failed: %v", err))
	}
	if err := protoserialization.RegisterKeySerializer[*Key](&keySerializer{}); err != nil {
		panic(fmt.Sprintf("xchacha20poly1305.init() failed: %v", err))
	}
	if err := protoserialization.RegisterKeyParser(typeURL, &keyParser{}); err != nil {
		panic(fmt.Sprintf("xchacha20poly1305.init() failed: %v", err))
	}
	if err := protoserialization.RegisterParametersSerializer[*Parameters](&parametersSerializer{}); err != nil {
		panic(fmt.Sprintf("xchacha20poly1305.init() failed: %v", err))
	}
	if err := protoserialization.RegisterParametersParser(typeURL, &parametersParser{}); err != nil {
		panic(fmt.Sprintf("xchacha20poly1305.init() failed: %v", err))
	}
	if err := primitiveregistry.RegisterPrimitiveConstructor[*Key, tink.AEAD](primitiveConstructor); err != nil {
		panic(fmt.Sprintf("xchacha20poly1305.init() failed: %v", err))
	}
	if err := keygenregistry.RegisterKeyCreator[*Parameters](createKey); err != nil {
		panic(fmt.Sprintf("xchacha20poly1305.init() failed: %v", err))
	}
}
