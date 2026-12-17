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

package jwtrsassapss

import (
	"fmt"
)

// PS256Mod3072Params returns parameters for JWT RSA-SSA-PSS with the following
// values:
//   - Algorithm: [PS256]
//   - Modulus size in bits: 3072
//   - Public exponent: 65537 (F4)
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.PS256_3072_F4_Key_Template().
func PS256Mod3072Params() *Parameters {
	return mustNewParameters(PS256, 3072, Base64EncodedKeyIDAsKID)
}

// PS256Mod3072IgnoredKIDParams returns parameters for JWT RSA-SSA-PSS with the
// following values:
//   - Algorithm: [PS256]
//   - Modulus size in bits: 3072
//   - Public exponent: 65537 (F4)
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawPS256_3072_F4_Key_Template().
func PS256Mod3072IgnoredKIDParams() *Parameters {
	return mustNewParameters(PS256, 3072, IgnoredKID)
}

// PS384Mod3072Params returns parameters for JWT RSA-SSA-PSS with the following
// values:
//   - Algorithm: [PS384]
//   - Modulus size in bits: 3072
//   - Public exponent: 65537 (F4)
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.PS384_3072_F4_Key_Template().
func PS384Mod3072Params() *Parameters {
	return mustNewParameters(PS384, 3072, Base64EncodedKeyIDAsKID)
}

// PS384Mod3072IgnoredKIDParams returns parameters for JWT RSA-SSA-PSS with the
// following values:
//   - Algorithm: [PS384]
//   - Modulus size in bits: 3072
//   - Public exponent: 65537 (F4)
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawPS384_3072_F4_Key_Template().
func PS384Mod3072IgnoredKIDParams() *Parameters {
	return mustNewParameters(PS384, 3072, IgnoredKID)
}

// PS512Mod4096Params returns parameters for JWT RSA-SSA-PSS with the following
// values:
//   - Algorithm: [PS512]
//   - Modulus size in bits: 4096
//   - Public exponent: 65537 (F4)
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.PS512_4096_F4_Key_Template().
func PS512Mod4096Params() *Parameters {
	return mustNewParameters(PS512, 4096, Base64EncodedKeyIDAsKID)
}

// PS512Mod4096IgnoredKIDParams returns parameters for JWT RSA-SSA-PSS with the
// following values:
//   - Algorithm: [PS512]
//   - Modulus size in bits: 4096
//   - Public exponent: 65537 (F4)
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawPS512_4096_F4_Key_Template().
func PS512Mod4096IgnoredKIDParams() *Parameters {
	return mustNewParameters(PS512, 4096, IgnoredKID)
}

// mustNewParameters is like [NewParameters] but panics if the parameters are
// invalid.
func mustNewParameters(algorithm Algorithm, modulusSizeInBits int, kidStrategy KIDStrategy) *Parameters {
	p, err := NewParameters(ParametersOpts{
		ModulusSizeInBits: modulusSizeInBits,
		PublicExponent:    f4,
		Algorithm:         algorithm,
		KidStrategy:       kidStrategy,
	})
	if err != nil {
		panic(fmt.Sprintf("jwtrsassapss: invalid predefined parameters: %v", err))
	}
	return p
}
