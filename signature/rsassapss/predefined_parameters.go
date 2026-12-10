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

package rsassapss

import (
	"fmt"
)

var (
	mod3072SHA256Values = ParametersValues{
		ModulusSizeBits: 3072,
		SigHashType:     SHA256,
		MGF1HashType:    SHA256,
		PublicExponent:  f4,
		SaltLengthBytes: 32,
	}
	mod4096SHA512Values = ParametersValues{
		ModulusSizeBits: 4096,
		SigHashType:     SHA512,
		MGF1HashType:    SHA512,
		PublicExponent:  f4,
		SaltLengthBytes: 64,
	}
)

// Mod3072SHA256Params returns parameters for RSA-SSA-PSS with the following
// values:
//   - Modulus size in bits: 3072
//   - Signature hash: SHA256
//   - MGF1 hash: SHA256
//   - Salt length in bytes: 32
//   - Public exponent: 65537 (F4)
//   - Variant: [VariantTink]
//
// Replaces signature.RSA_SSA_PSS_3072_SHA256_32_F4_Key_Template().
func Mod3072SHA256Params() *Parameters {
	return mustNewParameters(mod3072SHA256Values, VariantTink)
}

// Mod3072SHA256NoPrefixParams returns parameters for RSA-SSA-PSS with the
// following values:
//   - Modulus size in bits: 3072
//   - Signature hash: SHA256
//   - MGF1 hash: SHA256
//   - Salt length in bytes: 32
//   - Public exponent: 65537 (F4)
//   - Variant: [VariantNoPrefix]
//
// Replaces signature.RSA_SSA_PSS_3072_SHA256_32_F4_Raw_Key_Template().
func Mod3072SHA256NoPrefixParams() *Parameters {
	return mustNewParameters(mod3072SHA256Values, VariantNoPrefix)
}

// Mod4096SHA512Params returns parameters for RSA-SSA-PSS with the following
// values:
//   - Modulus size in bits: 4096
//   - Signature hash: SHA512
//   - MGF1 hash: SHA512
//   - Salt length in bytes: 64
//   - Public exponent: 65537 (F4)
//   - Variant: [VariantTink]
//
// Replaces signature.RSA_SSA_PSS_4096_SHA512_64_F4_Key_Template().
func Mod4096SHA512Params() *Parameters {
	return mustNewParameters(mod4096SHA512Values, VariantTink)
}

// Mod4096SHA512NoPrefixParams returns parameters for RSA-SSA-PSS with the
// following values:
//   - Modulus size in bits: 4096
//   - Signature hash: SHA512
//   - MGF1 hash: SHA512
//   - Salt length in bytes: 64
//   - Public exponent: 65537 (F4)
//   - Variant: [VariantNoPrefix]
//
// Replaces signature.RSA_SSA_PSS_4096_SHA512_64_F4_Raw_Key_Template().
func Mod4096SHA512NoPrefixParams() *Parameters {
	return mustNewParameters(mod4096SHA512Values, VariantNoPrefix)
}

// mustNewParameters is like [NewParameters] but panics if the parameters are
// invalid.
func mustNewParameters(values ParametersValues, variant Variant) *Parameters {
	p, err := NewParameters(values, variant)
	if err != nil {
		panic(fmt.Sprintf("rsassapss: invalid predefined parameters: %v", err))
	}
	return p
}
