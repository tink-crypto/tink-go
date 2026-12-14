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

// Package signatureconfig provides Tink configurations for digital signature
// primitives.
package signatureconfig

import (
	"fmt"
	"sync"

	"github.com/tink-crypto/tink-go/v2/config"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/signature/compositemldsa"
	"github.com/tink-crypto/tink-go/v2/signature/ecdsa"
	"github.com/tink-crypto/tink-go/v2/signature/ed25519"
	"github.com/tink-crypto/tink-go/v2/signature/mldsa"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapss"
	"github.com/tink-crypto/tink-go/v2/signature/slhdsa"
	signprehashmldsa "github.com/tink-crypto/tink-go/v2/signprehash/mldsa"
)

var config2026 = sync.OnceValue(mustCreateConfig2026)

// Config2026 returns a [config.Config] with the 2026 set of signature
// algorithms.
func Config2026() *config.Config { return config2026() }

func mustCreateConfig2026() *config.Config {
	b := internalconfig.NewBuilder()
	token := internalapi.Token{}

	registrations := []struct {
		name string
		fn   func(*internalconfig.Builder, internalapi.Token) error
	}{
		{name: "ECDSA primitive constructor", fn: ecdsa.RegisterPrimitiveConstructor},
		{name: "ECDSA key creator", fn: ecdsa.RegisterKeyCreator},
		{name: "ECDSA proto serialization", fn: ecdsa.RegisterProtoSerialization},
		{name: "Ed25519 primitive constructor", fn: ed25519.RegisterPrimitiveConstructor},
		{name: "Ed25519 key creator", fn: ed25519.RegisterKeyCreator},
		{name: "Ed25519 proto serialization", fn: ed25519.RegisterProtoSerialization},
		{name: "RSA-SSA-PKCS1 primitive constructor", fn: rsassapkcs1.RegisterPrimitiveConstructor},
		{name: "RSA-SSA-PKCS1 key creator", fn: rsassapkcs1.RegisterKeyCreator},
		{name: "RSA-SSA-PKCS1 proto serialization", fn: rsassapkcs1.RegisterProtoSerialization},
		{name: "RSA-SSA-PSS primitive constructor", fn: rsassapss.RegisterPrimitiveConstructor},
		{name: "RSA-SSA-PSS key creator", fn: rsassapss.RegisterKeyCreator},
		{name: "RSA-SSA-PSS proto serialization", fn: rsassapss.RegisterProtoSerialization},
		{name: "ML-DSA primitive constructor", fn: mldsa.RegisterPrimitiveConstructor},
		{name: "ML-DSA key creator", fn: mldsa.RegisterKeyCreator},
		{name: "ML-DSA proto serialization", fn: mldsa.RegisterProtoSerialization},
		{name: "SLH-DSA primitive constructor", fn: slhdsa.RegisterPrimitiveConstructor},
		{name: "SLH-DSA key creator", fn: slhdsa.RegisterKeyCreator},
		{name: "SLH-DSA proto serialization", fn: slhdsa.RegisterProtoSerialization},
		{name: "Composite ML-DSA primitive constructor", fn: compositemldsa.RegisterPrimitiveConstructor},
		{name: "Composite ML-DSA key creator", fn: compositemldsa.RegisterKeyCreator},
		{name: "Composite ML-DSA proto serialization", fn: compositemldsa.RegisterProtoSerialization},
		{name: "ML-DSA prehash primitive constructor", fn: signprehashmldsa.RegisterPrimitiveConstructor},
	}
	for _, r := range registrations {
		if err := r.fn(b, token); err != nil {
			panic(fmt.Sprintf("signatureconfig.Config2026: failed to register %s: %v", r.name, err))
		}
	}

	cfg := b.Build()
	return config.New(&cfg, token)
}
