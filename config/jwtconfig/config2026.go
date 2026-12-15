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

// Package jwtconfig provides Tink configurations for JWT primitives.
package jwtconfig

import (
	"fmt"
	"sync"

	"github.com/tink-crypto/tink-go/v2/config"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/jwt"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtecdsa"
	"github.com/tink-crypto/tink-go/v2/jwt/jwthmac"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtmldsa"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapss"
)

var config2026 = sync.OnceValue(mustCreateConfig2026)

// Config2026 returns a [config.Config] with the 2026 set of JWT algorithms.
func Config2026() *config.Config { return config2026() }

func mustCreateConfig2026() *config.Config {
	b := internalconfig.NewBuilder()
	token := internalapi.Token{}

	registrations := []struct {
		name string
		fn   func(*internalconfig.Builder, internalapi.Token) error
	}{
		{name: "JWT HMAC primitive constructor", fn: jwt.RegisterJWTHMACPrimitiveConstructor},
		{name: "JWT HMAC key creator", fn: jwthmac.RegisterKeyCreator},
		{name: "JWT HMAC proto serialization", fn: jwthmac.RegisterProtoSerialization},
		{name: "JWT ECDSA primitive constructor", fn: jwt.RegisterJWTECDSAPrimitiveConstructor},
		{name: "JWT ECDSA key creator", fn: jwtecdsa.RegisterKeyCreator},
		{name: "JWT ECDSA proto serialization", fn: jwtecdsa.RegisterProtoSerialization},
		{name: "JWT RSA-SSA-PKCS1 primitive constructor", fn: jwt.RegisterJWTRSASSAPKCS1PrimitiveConstructor},
		{name: "JWT RSA-SSA-PKCS1 key creator", fn: jwtrsassapkcs1.RegisterKeyCreator},
		{name: "JWT RSA-SSA-PKCS1 proto serialization", fn: jwtrsassapkcs1.RegisterProtoSerialization},
		{name: "JWT RSA-SSA-PSS primitive constructor", fn: jwt.RegisterJWTRSASSAPSSPrimitiveConstructor},
		{name: "JWT RSA-SSA-PSS key creator", fn: jwtrsassapss.RegisterKeyCreator},
		{name: "JWT RSA-SSA-PSS proto serialization", fn: jwtrsassapss.RegisterProtoSerialization},
		{name: "JWT ML-DSA primitive constructor", fn: jwt.RegisterJWTMLDSAPrimitiveConstructor},
		{name: "JWT ML-DSA key creator", fn: jwtmldsa.RegisterKeyCreator},
		{name: "JWT ML-DSA proto serialization", fn: jwtmldsa.RegisterProtoSerialization},
	}
	for _, r := range registrations {
		if err := r.fn(b, token); err != nil {
			panic(fmt.Sprintf("jwtconfig.Config2026: failed to register %s: %v", r.name, err))
		}
	}

	cfg := b.Build()
	return config.New(&cfg, token)
}
