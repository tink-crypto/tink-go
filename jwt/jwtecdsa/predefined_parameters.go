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

package jwtecdsa

import (
	"fmt"
)

// ES384Params returns parameters for JWT ECDSA with the following values:
//   - Algorithm: [ES384] (NIST P-384, SHA384)
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.ES384Template().
func ES384Params() *Parameters {
	return mustNewParameters(Base64EncodedKeyIDAsKID, ES384)
}

// ES384IgnoredKIDParams returns parameters for JWT ECDSA with the following
// values:
//   - Algorithm: [ES384] (NIST P-384, SHA384)
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawES384Template().
func ES384IgnoredKIDParams() *Parameters {
	return mustNewParameters(IgnoredKID, ES384)
}

// ES512Params returns parameters for JWT ECDSA with the following values:
//   - Algorithm: [ES512] (NIST P-521, SHA512)
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.ES512Template().
func ES512Params() *Parameters {
	return mustNewParameters(Base64EncodedKeyIDAsKID, ES512)
}

// ES512IgnoredKIDParams returns parameters for JWT ECDSA with the following
// values:
//   - Algorithm: [ES512] (NIST P-521, SHA512)
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawES512Template().
func ES512IgnoredKIDParams() *Parameters {
	return mustNewParameters(IgnoredKID, ES512)
}

// mustNewParameters is like [NewParameters] but panics if the parameters are
// invalid.
func mustNewParameters(kidStrategy KIDStrategy, algorithm Algorithm) *Parameters {
	p, err := NewParameters(kidStrategy, algorithm)
	if err != nil {
		panic(fmt.Sprintf("jwtecdsa: invalid predefined parameters: %v", err))
	}
	return p
}
