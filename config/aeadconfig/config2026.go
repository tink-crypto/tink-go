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

// Package aeadconfig provides Tink configurations for AEAD primitives.
package aeadconfig

import (
	"fmt"
	"sync"

	"github.com/tink-crypto/tink-go/v2/aead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcmsiv"
	"github.com/tink-crypto/tink-go/v2/aead/chacha20poly1305"
	"github.com/tink-crypto/tink-go/v2/aead/xaesgcm"
	"github.com/tink-crypto/tink-go/v2/aead/xchacha20poly1305"
	"github.com/tink-crypto/tink-go/v2/config"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
)

var config2026 = sync.OnceValue(mustCreateConfig2026)

// Config2026 returns a [config.Config] with the 2026 set of AEAD algorithms.
func Config2026() *config.Config { return config2026() }

func mustCreateConfig2026() *config.Config {
	b := internalconfig.NewBuilder()
	token := internalapi.Token{}

	registrations := []struct {
		name string
		fn   func(*internalconfig.Builder, internalapi.Token) error
	}{
		{name: "AES-CTR-HMAC primitive constructor", fn: aesctrhmac.RegisterPrimitiveConstructor},
		{name: "AES-CTR-HMAC key creator", fn: aesctrhmac.RegisterKeyCreator},
		{name: "AES-CTR-HMAC proto serialization", fn: aesctrhmac.RegisterProtoSerialization},
		{name: "AES-GCM primitive constructor", fn: aesgcm.RegisterPrimitiveConstructor},
		{name: "AES-GCM key creator", fn: aesgcm.RegisterKeyCreator},
		{name: "AES-GCM proto serialization", fn: aesgcm.RegisterProtoSerialization},
		{name: "AES-GCM-SIV primitive constructor", fn: aesgcmsiv.RegisterPrimitiveConstructor},
		{name: "AES-GCM-SIV key creator", fn: aesgcmsiv.RegisterKeyCreator},
		{name: "AES-GCM-SIV proto serialization", fn: aesgcmsiv.RegisterProtoSerialization},
		{name: "ChaCha20-Poly1305 primitive constructor", fn: chacha20poly1305.RegisterPrimitiveConstructor},
		{name: "ChaCha20-Poly1305 key creator", fn: chacha20poly1305.RegisterKeyCreator},
		{name: "ChaCha20-Poly1305 proto serialization", fn: chacha20poly1305.RegisterProtoSerialization},
		{name: "X-AES-GCM primitive constructor", fn: xaesgcm.RegisterPrimitiveConstructor},
		{name: "X-AES-GCM key creator", fn: xaesgcm.RegisterKeyCreator},
		{name: "X-AES-GCM proto serialization", fn: xaesgcm.RegisterProtoSerialization},
		{name: "XChaCha20-Poly1305 primitive constructor", fn: xchacha20poly1305.RegisterPrimitiveConstructor},
		{name: "XChaCha20-Poly1305 key creator", fn: xchacha20poly1305.RegisterKeyCreator},
		{name: "XChaCha20-Poly1305 proto serialization", fn: xchacha20poly1305.RegisterProtoSerialization},
	}
	for _, r := range registrations {
		if err := r.fn(b, token); err != nil {
			panic(fmt.Sprintf("aeadconfig.Config2026: failed to register %s: %v", r.name, err))
		}
	}

	cfg := b.Build()
	return config.New(&cfg, token)
}
