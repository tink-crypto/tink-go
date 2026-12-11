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

package aescmac

import (
	"fmt"
)

// Key256Tag128Params returns AES-CMAC parameters with a 32-byte key, a 16-byte
// tag and [VariantTink].
//
// Replaces mac.AESCMACTag128KeyTemplate().
func Key256Tag128Params() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 16,
		Variant:        VariantTink,
	})
}

// mustNewParameters is like [NewParameters] but panics if opts are invalid.
func mustNewParameters(opts ParametersOpts) *Parameters {
	params, err := NewParameters(opts)
	if err != nil {
		panic(fmt.Sprintf("aescmac: invalid predefined parameters: %v", err))
	}
	return params
}
