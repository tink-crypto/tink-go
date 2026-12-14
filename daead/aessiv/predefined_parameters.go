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

package aessiv

import (
	"fmt"
)

// Key512Params returns AES-SIV parameters with a 64-byte key and
// [VariantTink].
//
// Replaces daead.AESSIVKeyTemplate().
func Key512Params() *Parameters {
	return mustNewParameters(64, VariantTink)
}

// mustNewParameters is like [NewParameters] but panics if the parameters are
// invalid.
func mustNewParameters(keySizeInBytes int, variant Variant) *Parameters {
	params, err := NewParameters(keySizeInBytes, variant)
	if err != nil {
		panic(fmt.Sprintf("aessiv: invalid predefined parameters: %v", err))
	}
	return params
}
