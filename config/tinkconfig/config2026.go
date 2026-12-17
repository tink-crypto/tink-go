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

// Package tinkconfig provides all-in-one Tink configurations covering all
// supported primitives.
package tinkconfig

import (
	"fmt"
	"sync"

	aeadaesctrhmac "github.com/tink-crypto/tink-go/v2/aead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcmsiv"
	"github.com/tink-crypto/tink-go/v2/aead/chacha20poly1305"
	"github.com/tink-crypto/tink-go/v2/aead/xaesgcm"
	"github.com/tink-crypto/tink-go/v2/aead/xchacha20poly1305"
	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/daead/aessiv"
	"github.com/tink-crypto/tink-go/v2/hybrid/ecies"
	"github.com/tink-crypto/tink-go/v2/hybrid/hpke"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/jwt"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtecdsa"
	"github.com/tink-crypto/tink-go/v2/jwt/jwthmac"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtmldsa"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapss"
	"github.com/tink-crypto/tink-go/v2/keyderivation/prfbasedkeyderivation"
	"github.com/tink-crypto/tink-go/v2/mac/aescmac"
	"github.com/tink-crypto/tink-go/v2/mac/hmac"
	"github.com/tink-crypto/tink-go/v2/prf/aescmacprf"
	"github.com/tink-crypto/tink-go/v2/prf/hkdfprf"
	"github.com/tink-crypto/tink-go/v2/prf/hmacprf"
	"github.com/tink-crypto/tink-go/v2/prf"
	"github.com/tink-crypto/tink-go/v2/signature/compositemldsa"
	"github.com/tink-crypto/tink-go/v2/signature/ecdsa"
	"github.com/tink-crypto/tink-go/v2/signature/ed25519"
	"github.com/tink-crypto/tink-go/v2/signature/mldsa"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapss"
	"github.com/tink-crypto/tink-go/v2/signature/slhdsa"
	signprehashmldsa "github.com/tink-crypto/tink-go/v2/signprehash/mldsa"
	streamingaesctrhmac "github.com/tink-crypto/tink-go/v2/streamingaead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/streamingaead/aesgcmhkdf"
)

var config2026 = sync.OnceValue(mustCreateConfig2026)

// Config2026 returns a [config.Config] with the 2026 set of algorithms across
// all Tink primitives.
func Config2026() *config.Config { return config2026() }

func mustCreateConfig2026() *config.Config {
	b := internalconfig.NewBuilder()
	token := internalapi.Token{}

	registrations := []struct {
		name string
		fn   func(*internalconfig.Builder, internalapi.Token) error
	}{
		// AEAD.
		{name: "AEAD AES-CTR-HMAC primitive constructor", fn: aeadaesctrhmac.RegisterPrimitiveConstructor},
		{name: "AEAD AES-CTR-HMAC key creator", fn: aeadaesctrhmac.RegisterKeyCreator},
		{name: "AEAD AES-CTR-HMAC proto serialization", fn: aeadaesctrhmac.RegisterProtoSerialization},
		{name: "AEAD AES-GCM primitive constructor", fn: aesgcm.RegisterPrimitiveConstructor},
		{name: "AEAD AES-GCM key creator", fn: aesgcm.RegisterKeyCreator},
		{name: "AEAD AES-GCM proto serialization", fn: aesgcm.RegisterProtoSerialization},
		{name: "AEAD AES-GCM-SIV primitive constructor", fn: aesgcmsiv.RegisterPrimitiveConstructor},
		{name: "AEAD AES-GCM-SIV key creator", fn: aesgcmsiv.RegisterKeyCreator},
		{name: "AEAD AES-GCM-SIV proto serialization", fn: aesgcmsiv.RegisterProtoSerialization},
		{name: "AEAD ChaCha20-Poly1305 primitive constructor", fn: chacha20poly1305.RegisterPrimitiveConstructor},
		{name: "AEAD ChaCha20-Poly1305 key creator", fn: chacha20poly1305.RegisterKeyCreator},
		{name: "AEAD ChaCha20-Poly1305 proto serialization", fn: chacha20poly1305.RegisterProtoSerialization},
		{name: "AEAD X-AES-GCM primitive constructor", fn: xaesgcm.RegisterPrimitiveConstructor},
		{name: "AEAD X-AES-GCM key creator", fn: xaesgcm.RegisterKeyCreator},
		{name: "AEAD X-AES-GCM proto serialization", fn: xaesgcm.RegisterProtoSerialization},
		{name: "AEAD XChaCha20-Poly1305 primitive constructor", fn: xchacha20poly1305.RegisterPrimitiveConstructor},
		{name: "AEAD XChaCha20-Poly1305 key creator", fn: xchacha20poly1305.RegisterKeyCreator},
		{name: "AEAD XChaCha20-Poly1305 proto serialization", fn: xchacha20poly1305.RegisterProtoSerialization},

		// Deterministic AEAD.
		{name: "AES-SIV primitive constructor", fn: aessiv.RegisterPrimitiveConstructor},
		{name: "AES-SIV key creator", fn: aessiv.RegisterKeyCreator},
		{name: "AES-SIV proto serialization", fn: aessiv.RegisterProtoSerialization},

		// Hybrid.
		{name: "ECIES primitive constructor", fn: ecies.RegisterPrimitiveConstructor},
		{name: "ECIES key creator", fn: ecies.RegisterKeyCreator},
		{name: "ECIES proto serialization", fn: ecies.RegisterProtoSerialization},
		{name: "HPKE primitive constructor", fn: hpke.RegisterPrimitiveConstructor},
		{name: "HPKE key creator", fn: hpke.RegisterKeyCreator},
		{name: "HPKE proto serialization", fn: hpke.RegisterProtoSerialization},

		// JWT.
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

		// Key derivation.
		{name: "PRF-based key derivation primitive constructor", fn: prfbasedkeyderivation.RegisterPrimitiveConstructor},
		{name: "PRF-based key derivation key creator", fn: prfbasedkeyderivation.RegisterKeyCreator},
		{name: "PRF-based key derivation proto serialization", fn: prfbasedkeyderivation.RegisterProtoSerialization},

		// MAC.
		{name: "AES-CMAC primitive constructor", fn: aescmac.RegisterPrimitiveConstructor},
		{name: "AES-CMAC key creator", fn: aescmac.RegisterKeyCreator},
		{name: "AES-CMAC proto serialization", fn: aescmac.RegisterProtoSerialization},
		{name: "HMAC primitive constructor", fn: hmac.RegisterPrimitiveConstructor},
		{name: "HMAC key creator", fn: hmac.RegisterKeyCreator},
		{name: "HMAC proto serialization", fn: hmac.RegisterProtoSerialization},

		// PRF.
		{name: "AES-CMAC PRF primitive constructor", fn: prf.RegisterAESCMACPRFPrimitiveConstructor},
		{name: "AES-CMAC PRF key creator", fn: aescmacprf.RegisterKeyCreator},
		{name: "AES-CMAC PRF proto serialization", fn: aescmacprf.RegisterProtoSerialization},
		{name: "HKDF PRF primitive constructor", fn: prf.RegisterHKDFPRFPrimitiveConstructor},
		{name: "HKDF PRF key creator", fn: hkdfprf.RegisterKeyCreator},
		{name: "HKDF PRF proto serialization", fn: hkdfprf.RegisterProtoSerialization},
		{name: "HMAC PRF primitive constructor", fn: prf.RegisterHMACPRFPrimitiveConstructor},
		{name: "HMAC PRF key creator", fn: hmacprf.RegisterKeyCreator},
		{name: "HMAC PRF proto serialization", fn: hmacprf.RegisterProtoSerialization},

		// Signature.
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

		// Streaming AEAD.
		{name: "Streaming AEAD AES-CTR-HMAC primitive constructor", fn: streamingaesctrhmac.RegisterPrimitiveConstructor},
		{name: "Streaming AEAD AES-CTR-HMAC key creator", fn: streamingaesctrhmac.RegisterKeyCreator},
		{name: "Streaming AEAD AES-CTR-HMAC proto serialization", fn: streamingaesctrhmac.RegisterProtoSerialization},
		{name: "Streaming AEAD AES-GCM-HKDF primitive constructor", fn: aesgcmhkdf.RegisterPrimitiveConstructor},
		{name: "Streaming AEAD AES-GCM-HKDF key creator", fn: aesgcmhkdf.RegisterKeyCreator},
		{name: "Streaming AEAD AES-GCM-HKDF proto serialization", fn: aesgcmhkdf.RegisterProtoSerialization},
	}
	for _, r := range registrations {
		if err := r.fn(b, token); err != nil {
			panic(fmt.Sprintf("tinkconfig.Config2026: failed to register %s: %v", r.name, err))
		}
	}

	cfg := b.Build()
	return config.New(&cfg, token)
}
