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

package hkdfprf

import (
	"fmt"
)

// Key256SHA256Params returns HKDF-PRF parameters with the following values:
//   - Key size: 32 bytes
//   - Hash function: SHA256
//   - Salt: empty
//
// Replaces prf.HKDFSHA256PRFKeyTemplate().
func Key256SHA256Params() *Parameters {
	return mustNewParameters(32, SHA256, nil)
}

// mustNewParameters is like [NewParameters] but panics if the parameters are
// invalid.
func mustNewParameters(keySizeInBytes int, hashType HashType, salt []byte) *Parameters {
	params, err := NewParameters(keySizeInBytes, hashType, salt)
	if err != nil {
		panic(fmt.Sprintf("hkdfprf: invalid predefined parameters: %v", err))
	}
	return params
}
