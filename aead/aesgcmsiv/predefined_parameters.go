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

package aesgcmsiv

import (
	"fmt"
)

// Key128Params returns AES-GCM-SIV parameters with a 16-byte key and
// [VariantTink].
//
// Replaces aead.AES128GCMSIVKeyTemplate().
func Key128Params() *Parameters {
	return mustNewParameters(16, VariantTink)
}

// Key256Params returns AES-GCM-SIV parameters with a 32-byte key and
// [VariantTink].
//
// Replaces aead.AES256GCMSIVKeyTemplate().
func Key256Params() *Parameters {
	return mustNewParameters(32, VariantTink)
}

// Key256NoPrefixParams returns AES-GCM-SIV parameters with a 32-byte key and
// [VariantNoPrefix].
//
// Replaces aead.AES256GCMSIVNoPrefixKeyTemplate().
func Key256NoPrefixParams() *Parameters {
	return mustNewParameters(32, VariantNoPrefix)
}

// mustNewParameters is like [NewParameters] but panics if the arguments are
// invalid.
func mustNewParameters(keySizeInBytes int, variant Variant) *Parameters {
	params, err := NewParameters(keySizeInBytes, variant)
	if err != nil {
		panic(fmt.Sprintf("aesgcmsiv: invalid predefined parameters: %v", err))
	}
	return params
}
