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

package rsassapkcs1

import (
	"fmt"
)

// Mod3072SHA256Params returns parameters for RSA-SSA-PKCS1 with the following
// values:
//   - Modulus size in bits: 3072
//   - Hash function: SHA256
//   - Public exponent: 65537 (F4)
//   - Variant: [VariantTink]
//
// Replaces signature.RSA_SSA_PKCS1_3072_SHA256_F4_Key_Template().
func Mod3072SHA256Params() *Parameters {
	return mustNewParameters(3072, SHA256, f4, VariantTink)
}

// Mod3072SHA256NoPrefixParams returns parameters for RSA-SSA-PKCS1 with the
// following values:
//   - Modulus size in bits: 3072
//   - Hash function: SHA256
//   - Public exponent: 65537 (F4)
//   - Variant: [VariantNoPrefix]
//
// Replaces signature.RSA_SSA_PKCS1_3072_SHA256_F4_RAW_Key_Template().
func Mod3072SHA256NoPrefixParams() *Parameters {
	return mustNewParameters(3072, SHA256, f4, VariantNoPrefix)
}

// Mod4096SHA512Params returns parameters for RSA-SSA-PKCS1 with the following
// values:
//   - Modulus size in bits: 4096
//   - Hash function: SHA512
//   - Public exponent: 65537 (F4)
//   - Variant: [VariantTink]
//
// Replaces signature.RSA_SSA_PKCS1_4096_SHA512_F4_Key_Template().
func Mod4096SHA512Params() *Parameters {
	return mustNewParameters(4096, SHA512, f4, VariantTink)
}

// Mod4096SHA512NoPrefixParams returns parameters for RSA-SSA-PKCS1 with the
// following values:
//   - Modulus size in bits: 4096
//   - Hash function: SHA512
//   - Public exponent: 65537 (F4)
//   - Variant: [VariantNoPrefix]
//
// Replaces signature.RSA_SSA_PKCS1_4096_SHA512_F4_RAW_Key_Template().
func Mod4096SHA512NoPrefixParams() *Parameters {
	return mustNewParameters(4096, SHA512, f4, VariantNoPrefix)
}

// mustNewParameters is like [NewParameters] but panics if the parameters are
// invalid.
func mustNewParameters(modulusSizeBits int, hashType HashType, publicExponent int, variant Variant) *Parameters {
	p, err := NewParameters(modulusSizeBits, hashType, publicExponent, variant)
	if err != nil {
		panic(fmt.Sprintf("rsassapkcs1: invalid predefined parameters: %v", err))
	}
	return p
}
