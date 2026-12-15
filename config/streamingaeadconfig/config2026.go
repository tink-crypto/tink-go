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

// Package streamingaeadconfig provides Tink configurations for Streaming AEAD
// primitives.
package streamingaeadconfig

import (
	"fmt"
	"sync"

	"github.com/tink-crypto/tink-go/v2/config"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/streamingaead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/streamingaead/aesgcmhkdf"
)

var config2026 = sync.OnceValue(mustCreateConfig2026)

// Config2026 returns a [config.Config] with the 2026 set of Streaming AEAD
// algorithms.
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
		{name: "AES-GCM-HKDF primitive constructor", fn: aesgcmhkdf.RegisterPrimitiveConstructor},
		{name: "AES-GCM-HKDF key creator", fn: aesgcmhkdf.RegisterKeyCreator},
		{name: "AES-GCM-HKDF proto serialization", fn: aesgcmhkdf.RegisterProtoSerialization},
	}
	for _, r := range registrations {
		if err := r.fn(b, token); err != nil {
			panic(fmt.Sprintf("streamingaeadconfig.Config2026: failed to register %s: %v", r.name, err))
		}
	}

	cfg := b.Build()
	return config.New(&cfg, token)
}
