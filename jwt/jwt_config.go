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

package jwt

import (
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtecdsa"
	"github.com/tink-crypto/tink-go/v2/jwt/jwthmac"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtmldsa"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapss"
)

// RegisterJWTHMACPrimitiveConstructor registers the JWT MAC primitive constructor
// to the provided config.
// It is not part of Tink's public API.
func RegisterJWTHMACPrimitiveConstructor(c *config.Builder, t internalapi.Token) error {
	return config.AddPrimitiveConstructor[*jwthmac.Key, MAC](c, createJWTHMAC, t)
}

// RegisterJWTECDSAPrimitiveConstructor registers the JWT Signature primitive constructors
// to the provided config.
// It is not part of Tink's public API.
func RegisterJWTECDSAPrimitiveConstructor(c *config.Builder, t internalapi.Token) error {
	if err := config.AddPrimitiveConstructor[*jwtecdsa.PublicKey, Verifier](c, createJWTECDSAVerifier, t); err != nil {
		return err
	}
	return config.AddPrimitiveConstructor[*jwtecdsa.PrivateKey, Signer](c, createJWTECDSASigner, t)
}

// RegisterJWTRSASSAPKCS1PrimitiveConstructor registers the JWT Signature primitive constructors
// to the provided config.
// It is not part of Tink's public API.
func RegisterJWTRSASSAPKCS1PrimitiveConstructor(c *config.Builder, t internalapi.Token) error {
	if err := config.AddPrimitiveConstructor[*jwtrsassapkcs1.PublicKey, Verifier](c, createJWTRSASSAPKCS1Verifier, t); err != nil {
		return err
	}
	return config.AddPrimitiveConstructor[*jwtrsassapkcs1.PrivateKey, Signer](c, createJWTRSASSAPKCS1Signer, t)
}

// RegisterJWTRSASSAPSSPrimitiveConstructor registers the JWT Signature primitive constructors
// to the provided config.
// It is not part of Tink's public API.
func RegisterJWTRSASSAPSSPrimitiveConstructor(c *config.Builder, t internalapi.Token) error {
	if err := config.AddPrimitiveConstructor[*jwtrsassapss.PublicKey, Verifier](c, createJWTRSASSAPSSVerifier, t); err != nil {
		return err
	}
	return config.AddPrimitiveConstructor[*jwtrsassapss.PrivateKey, Signer](c, createJWTRSASSAPSSSigner, t)
}

// RegisterJWTMLDSAPrimitiveConstructor registers the JWT Signature primitive constructors
// to the provided config.
// It is not part of Tink's public API.
func RegisterJWTMLDSAPrimitiveConstructor(c *config.Builder, t internalapi.Token) error {
	if err := config.AddPrimitiveConstructor[*jwtmldsa.PublicKey, Verifier](c, createJWTMLDSAVerifier, t); err != nil {
		return err
	}
	return config.AddPrimitiveConstructor[*jwtmldsa.PrivateKey, Signer](c, createJWTMLDSASigner, t)
}
