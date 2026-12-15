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

// Package prfconfig provides Tink configurations for PRF primitives.
package prfconfig

import (
	"fmt"
	"sync"

	"github.com/tink-crypto/tink-go/v2/config"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/prf/aescmacprf"
	"github.com/tink-crypto/tink-go/v2/prf/hkdfprf"
	"github.com/tink-crypto/tink-go/v2/prf/hmacprf"
	"github.com/tink-crypto/tink-go/v2/prf"
)

var config2026 = sync.OnceValue(mustCreateConfig2026)

// Config2026 returns a [config.Config] with the 2026 set of PRF algorithms.
func Config2026() *config.Config { return config2026() }

func mustCreateConfig2026() *config.Config {
	b := internalconfig.NewBuilder()
	token := internalapi.Token{}

	registrations := []struct {
		name string
		fn   func(*internalconfig.Builder, internalapi.Token) error
	}{
		{name: "AES-CMAC PRF primitive constructor", fn: prf.RegisterAESCMACPRFPrimitiveConstructor},
		{name: "AES-CMAC PRF key creator", fn: aescmacprf.RegisterKeyCreator},
		{name: "AES-CMAC PRF proto serialization", fn: aescmacprf.RegisterProtoSerialization},
		{name: "HKDF PRF primitive constructor", fn: prf.RegisterHKDFPRFPrimitiveConstructor},
		{name: "HKDF PRF key creator", fn: hkdfprf.RegisterKeyCreator},
		{name: "HKDF PRF proto serialization", fn: hkdfprf.RegisterProtoSerialization},
		{name: "HMAC PRF primitive constructor", fn: prf.RegisterHMACPRFPrimitiveConstructor},
		{name: "HMAC PRF key creator", fn: hmacprf.RegisterKeyCreator},
		{name: "HMAC PRF proto serialization", fn: hmacprf.RegisterProtoSerialization},
	}
	for _, r := range registrations {
		if err := r.fn(b, token); err != nil {
			panic(fmt.Sprintf("prfconfig.Config2026: failed to register %s: %v", r.name, err))
		}
	}

	cfg := b.Build()
	return config.New(&cfg, token)
}
