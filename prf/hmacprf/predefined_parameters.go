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

package hmacprf

import (
	"fmt"
)

// Key256SHA256Params returns HMAC-PRF parameters with the following values:
//   - Key size: 32 bytes
//   - Hash function: SHA256
//
// Replaces prf.HMACSHA256PRFKeyTemplate().
func Key256SHA256Params() *Parameters {
	return mustNewParameters(32, SHA256)
}

// Key512SHA512Params returns HMAC-PRF parameters with the following values:
//   - Key size: 64 bytes
//   - Hash function: SHA512
//
// Replaces prf.HMACSHA512PRFKeyTemplate().
func Key512SHA512Params() *Parameters {
	return mustNewParameters(64, SHA512)
}

// mustNewParameters is like [NewParameters] but panics if the parameters are
// invalid.
func mustNewParameters(keySizeInBytes int, hashType HashType) *Parameters {
	params, err := NewParameters(keySizeInBytes, hashType)
	if err != nil {
		panic(fmt.Sprintf("hmacprf: invalid predefined parameters: %v", err))
	}
	return params
}
