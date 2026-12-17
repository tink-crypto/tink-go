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

package jwtrsassapkcs1

import (
	"fmt"
)

// RS256Mod3072Params returns parameters for JWT RSA-SSA-PKCS1 with the
// following values:
//   - Algorithm: [RS256]
//   - Modulus size in bits: 3072
//   - Public exponent: 65537 (F4)
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.RS256_3072_F4_Key_Template().
func RS256Mod3072Params() *Parameters {
	return mustNewParameters(RS256, 3072, Base64EncodedKeyIDAsKID)
}

// RS256Mod3072IgnoredKIDParams returns parameters for JWT RSA-SSA-PKCS1 with
// the following values:
//   - Algorithm: [RS256]
//   - Modulus size in bits: 3072
//   - Public exponent: 65537 (F4)
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawRS256_3072_F4_Key_Template().
func RS256Mod3072IgnoredKIDParams() *Parameters {
	return mustNewParameters(RS256, 3072, IgnoredKID)
}

// RS384Mod3072Params returns parameters for JWT RSA-SSA-PKCS1 with the
// following values:
//   - Algorithm: [RS384]
//   - Modulus size in bits: 3072
//   - Public exponent: 65537 (F4)
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.RS384_3072_F4_Key_Template().
func RS384Mod3072Params() *Parameters {
	return mustNewParameters(RS384, 3072, Base64EncodedKeyIDAsKID)
}

// RS384Mod3072IgnoredKIDParams returns parameters for JWT RSA-SSA-PKCS1 with
// the following values:
//   - Algorithm: [RS384]
//   - Modulus size in bits: 3072
//   - Public exponent: 65537 (F4)
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawRS384_3072_F4_Key_Template().
func RS384Mod3072IgnoredKIDParams() *Parameters {
	return mustNewParameters(RS384, 3072, IgnoredKID)
}

// RS512Mod4096Params returns parameters for JWT RSA-SSA-PKCS1 with the
// following values:
//   - Algorithm: [RS512]
//   - Modulus size in bits: 4096
//   - Public exponent: 65537 (F4)
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.RS512_4096_F4_Key_Template().
func RS512Mod4096Params() *Parameters {
	return mustNewParameters(RS512, 4096, Base64EncodedKeyIDAsKID)
}

// RS512Mod4096IgnoredKIDParams returns parameters for JWT RSA-SSA-PKCS1 with
// the following values:
//   - Algorithm: [RS512]
//   - Modulus size in bits: 4096
//   - Public exponent: 65537 (F4)
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawRS512_4096_F4_Key_Template().
func RS512Mod4096IgnoredKIDParams() *Parameters {
	return mustNewParameters(RS512, 4096, IgnoredKID)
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
		panic(fmt.Sprintf("jwtrsassapkcs1: invalid predefined parameters: %v", err))
	}
	return p
}
