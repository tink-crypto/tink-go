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

package ecdsa

import (
	"fmt"
)

// P256SHA256DERParams returns parameters for ECDSA with the following values:
//   - Curve: NIST P-256
//   - Hash function: SHA256
//   - Signature encoding: DER
//   - Variant: [VariantTink]
//
// Replaces signature.ECDSAP256KeyTemplate().
func P256SHA256DERParams() *Parameters {
	return mustNewParameters(NistP256, SHA256, DER, VariantTink)
}

// P256SHA256DERNoPrefixParams returns parameters for ECDSA with the following
// values:
//   - Curve: NIST P-256
//   - Hash function: SHA256
//   - Signature encoding: DER
//   - Variant: [VariantNoPrefix]
//
// Replaces signature.ECDSAP256KeyWithoutPrefixTemplate().
func P256SHA256DERNoPrefixParams() *Parameters {
	return mustNewParameters(NistP256, SHA256, DER, VariantNoPrefix)
}

// P256SHA256IEEEP1363NoPrefixParams returns parameters for ECDSA with the
// following values:
//   - Curve: NIST P-256
//   - Hash function: SHA256
//   - Signature encoding: IEEE P1363
//   - Variant: [VariantNoPrefix]
//
// Replaces signature.ECDSAP256RawKeyTemplate().
func P256SHA256IEEEP1363NoPrefixParams() *Parameters {
	return mustNewParameters(NistP256, SHA256, IEEEP1363, VariantNoPrefix)
}

// P384SHA384DERParams returns parameters for ECDSA with the following values:
//   - Curve: NIST P-384
//   - Hash function: SHA384
//   - Signature encoding: DER
//   - Variant: [VariantTink]
//
// Replaces signature.ECDSAP384SHA384KeyTemplate().
func P384SHA384DERParams() *Parameters {
	return mustNewParameters(NistP384, SHA384, DER, VariantTink)
}

// P384SHA384DERNoPrefixParams returns parameters for ECDSA with the following
// values:
//   - Curve: NIST P-384
//   - Hash function: SHA384
//   - Signature encoding: DER
//   - Variant: [VariantNoPrefix]
//
// Replaces signature.ECDSAP384SHA384KeyWithoutPrefixTemplate().
func P384SHA384DERNoPrefixParams() *Parameters {
	return mustNewParameters(NistP384, SHA384, DER, VariantNoPrefix)
}

// P384SHA512DERParams returns parameters for ECDSA with the following values:
//   - Curve: NIST P-384
//   - Hash function: SHA512
//   - Signature encoding: DER
//   - Variant: [VariantTink]
//
// Replaces signature.ECDSAP384SHA512KeyTemplate().
func P384SHA512DERParams() *Parameters {
	return mustNewParameters(NistP384, SHA512, DER, VariantTink)
}

// P384SHA512DERNoPrefixParams returns parameters for ECDSA with the following
// values:
//   - Curve: NIST P-384
//   - Hash function: SHA512
//   - Signature encoding: DER
//   - Variant: [VariantNoPrefix]
//
// Replaces signature.ECDSAP384KeyWithoutPrefixTemplate().
func P384SHA512DERNoPrefixParams() *Parameters {
	return mustNewParameters(NistP384, SHA512, DER, VariantNoPrefix)
}

// P521SHA512DERParams returns parameters for ECDSA with the following values:
//   - Curve: NIST P-521
//   - Hash function: SHA512
//   - Signature encoding: DER
//   - Variant: [VariantTink]
//
// Replaces signature.ECDSAP521KeyTemplate().
func P521SHA512DERParams() *Parameters {
	return mustNewParameters(NistP521, SHA512, DER, VariantTink)
}

// P521SHA512DERNoPrefixParams returns parameters for ECDSA with the following
// values:
//   - Curve: NIST P-521
//   - Hash function: SHA512
//   - Signature encoding: DER
//   - Variant: [VariantNoPrefix]
//
// Replaces signature.ECDSAP521KeyWithoutPrefixTemplate().
func P521SHA512DERNoPrefixParams() *Parameters {
	return mustNewParameters(NistP521, SHA512, DER, VariantNoPrefix)
}

// mustNewParameters is like [NewParameters] but panics if the parameters are
// invalid.
func mustNewParameters(curveType CurveType, hashType HashType, encoding SignatureEncoding, variant Variant) *Parameters {
	p, err := NewParameters(curveType, hashType, encoding, variant)
	if err != nil {
		panic(fmt.Sprintf("ecdsa: invalid predefined parameters: %v", err))
	}
	return p
}
