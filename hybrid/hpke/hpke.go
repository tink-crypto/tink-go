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

// Package hpke contains HPKE (Hybrid Public Key Encryption) key managers.
package hpke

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
	hpkepb "github.com/tink-crypto/tink-go/v2/proto/hpke_go_proto"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func unmarshalHpkePublicKey(b []byte) (*hpkepb.HpkePublicKey, error) {
	protoKey := &hpkepb.HpkePublicKey{}
	if err := proto.Unmarshal(b, protoKey); err != nil {
		return nil, err
	}
	return protoKey, nil
}

func unmarshalHpkePrivateKey(b []byte) (*hpkepb.HpkePrivateKey, error) {
	protoKey := &hpkepb.HpkePrivateKey{}
	if err := proto.Unmarshal(b, protoKey); err != nil {
		return nil, err
	}
	return protoKey, nil
}

func init() {
	if err := protoserialization.RegisterKeySerializer[*PublicKey](&publicKeySerializer{}); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
	if err := protoserialization.RegisterKeyParser(publicKeyTypeURL, &publicKeyParser{}); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
	if err := protoserialization.RegisterKeySerializer[*PrivateKey](&privateKeySerializer{}); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
	if err := protoserialization.RegisterKeyParser(privateKeyTypeURL, &privateKeyParser{}); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
	if err := protoserialization.RegisterParametersSerializer[*Parameters](&parametersSerializer{}); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
	if err := protoserialization.RegisterParametersParser(privateKeyTypeURL, &parametersParser{}); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
	if err := primitiveregistry.RegisterPrimitiveConstructor[*PublicKey, tink.HybridEncrypt](hybridEncryptConstructor); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
	if err := primitiveregistry.RegisterPrimitiveConstructor[*PrivateKey, tink.HybridDecrypt](hybridDecryptConstructor); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
	if err := keygenregistry.RegisterKeyCreator[*Parameters](createPrivateKey); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
	if err := keymanagerregistry.Register(legacykeymanager.NewPrivateKeyManager(privateKeyTypeURL, hybridDecryptConstructor, tinkpb.KeyData_ASYMMETRIC_PRIVATE, func(b []byte) (proto.Message, error) {
		return unmarshalHpkePrivateKey(b)
	})); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
	if err := keymanagerregistry.Register(legacykeymanager.New(publicKeyTypeURL, hybridEncryptConstructor, tinkpb.KeyData_ASYMMETRIC_PUBLIC, func(b []byte) (proto.Message, error) {
		return unmarshalHpkePublicKey(b)
	})); err != nil {
		panic(fmt.Sprintf("hpke.init() failed: %v", err))
	}
}

// RegisterPrimitiveConstructor accepts a config object and registers the
// HPKE primitive constructors to the provided config.
//
// It is *NOT* part of the public API.
func RegisterPrimitiveConstructor(c *config.Builder, t internalapi.Token) error {
	if err := config.AddPrimitiveConstructor[*PrivateKey, tink.HybridDecrypt](c, hybridDecryptConstructor, t); err != nil {
		return err
	}
	return config.AddPrimitiveConstructor[*PublicKey, tink.HybridEncrypt](c, hybridEncryptConstructor, t)
}

// RegisterKeyCreator registers the HPKE key creator to b.
//
// It is *NOT* part of the public API.
func RegisterKeyCreator(b *config.Builder, t internalapi.Token) error {
	return config.AddKeyCreator[*Parameters](b, createPrivateKey, t)
}

// RegisterProtoSerialization registers the HPKE proto serializers and parsers
// to b.
//
// It is *NOT* part of the public API.
func RegisterProtoSerialization(b *config.Builder, t internalapi.Token) error {
	if err := config.AddKeySerializer[*PublicKey](b, &publicKeySerializer{}, t); err != nil {
		return err
	}
	if err := config.AddKeyParser(b, publicKeyTypeURL, &publicKeyParser{}, t); err != nil {
		return err
	}
	if err := config.AddKeySerializer[*PrivateKey](b, &privateKeySerializer{}, t); err != nil {
		return err
	}
	if err := config.AddKeyParser(b, privateKeyTypeURL, &privateKeyParser{}, t); err != nil {
		return err
	}
	if err := config.AddParametersSerializer[*Parameters](b, &parametersSerializer{}, t); err != nil {
		return err
	}
	return config.AddParametersParser(b, privateKeyTypeURL, &parametersParser{}, t)
}
