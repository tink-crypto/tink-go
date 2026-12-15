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

package jwthmac

import (
	"fmt"
)

// HS256Params returns parameters for JWT HMAC with the following values:
//   - Algorithm: [HS256]
//   - Key size in bytes: 32
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.HS256Template().
func HS256Params() *Parameters {
	return mustNewParameters(32, Base64EncodedKeyIDAsKID, HS256)
}

// HS256IgnoredKIDParams returns parameters for JWT HMAC with the following
// values:
//   - Algorithm: [HS256]
//   - Key size in bytes: 32
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawHS256Template().
func HS256IgnoredKIDParams() *Parameters {
	return mustNewParameters(32, IgnoredKID, HS256)
}

// HS384Params returns parameters for JWT HMAC with the following values:
//   - Algorithm: [HS384]
//   - Key size in bytes: 48
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.HS384Template().
func HS384Params() *Parameters {
	return mustNewParameters(48, Base64EncodedKeyIDAsKID, HS384)
}

// HS384IgnoredKIDParams returns parameters for JWT HMAC with the following
// values:
//   - Algorithm: [HS384]
//   - Key size in bytes: 48
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawHS384Template().
func HS384IgnoredKIDParams() *Parameters {
	return mustNewParameters(48, IgnoredKID, HS384)
}

// HS512Params returns parameters for JWT HMAC with the following values:
//   - Algorithm: [HS512]
//   - Key size in bytes: 64
//   - KID strategy: [Base64EncodedKeyIDAsKID]
//
// Replaces jwt.HS512Template().
func HS512Params() *Parameters {
	return mustNewParameters(64, Base64EncodedKeyIDAsKID, HS512)
}

// HS512IgnoredKIDParams returns parameters for JWT HMAC with the following
// values:
//   - Algorithm: [HS512]
//   - Key size in bytes: 64
//   - KID strategy: [IgnoredKID]
//
// Replaces jwt.RawHS512Template().
func HS512IgnoredKIDParams() *Parameters {
	return mustNewParameters(64, IgnoredKID, HS512)
}

// mustNewParameters is like [NewParameters] but panics if the parameters are
// invalid.
func mustNewParameters(keySizeInBytes int, kidStrategy KIDStrategy, algorithm Algorithm) *Parameters {
	p, err := NewParameters(keySizeInBytes, kidStrategy, algorithm)
	if err != nil {
		panic(fmt.Sprintf("jwthmac: invalid predefined parameters: %v", err))
	}
	return p
}
