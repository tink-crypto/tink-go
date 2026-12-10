// Copyright 2019 Google LLC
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

// Package signature provides implementations of the Signer and Verifier
// primitives.
//
// To sign data using Tink you can use ECDSA, ED25519 or RSA-SSA-PSS or
// RSA-SSA-PKCS1 key templates.
//
// # Predefined parameters
//
// The signature key type packages provide functions that return commonly used
// parameters, which can be passed to keyset.NewHandleFromParameters:
//
//   - ecdsa: P256SHA256DERParams, P256SHA256DERNoPrefixParams,
//     P256SHA256IEEEP1363NoPrefixParams, P384SHA384DERParams,
//     P384SHA384DERNoPrefixParams, P384SHA512DERParams,
//     P384SHA512DERNoPrefixParams, P521SHA512DERParams and
//     P521SHA512DERNoPrefixParams.
//   - ed25519: TinkParams and NoPrefixParams.
//   - rsassapkcs1: Mod3072SHA256Params, Mod3072SHA256NoPrefixParams,
//     Mod4096SHA512Params and Mod4096SHA512NoPrefixParams.
//   - rsassapss: Mod3072SHA256Params, Mod3072SHA256NoPrefixParams,
//     Mod4096SHA512Params and Mod4096SHA512NoPrefixParams.
package signature

import (
	_ "github.com/tink-crypto/tink-go/v2/signature/ecdsa"             // register ecdsa key managers and keys
	_ "github.com/tink-crypto/tink-go/v2/signature/ed25519"         // register ed25519 key managers and keys
	_ "github.com/tink-crypto/tink-go/v2/signature/mldsa"             // register mldsa key managers
	_ "github.com/tink-crypto/tink-go/v2/signature/rsassapkcs1" // register rsassapkcs1 key managers
	_ "github.com/tink-crypto/tink-go/v2/signature/rsassapss"     // register rsassapss key managers
	_ "github.com/tink-crypto/tink-go/v2/signature/slhdsa"           // register slhdsa key managers
)
