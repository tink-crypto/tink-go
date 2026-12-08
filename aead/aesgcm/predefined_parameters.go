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

package aesgcm

import (
	"fmt"
)

// Key128Params returns AES-GCM parameters with a 16-byte key, a 12-byte IV, a
// 16-byte tag and [VariantTink].
//
// Replaces aead.AES128GCMKeyTemplate().
func Key128Params() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes: 16,
		IVSizeInBytes:  12,
		TagSizeInBytes: 16,
		Variant:        VariantTink,
	})
}

// Key128NoPrefixParams returns AES-GCM parameters with a 16-byte key, a 12-byte
// IV, a 16-byte tag and [VariantNoPrefix].
//
// Replaces aead.AES128GCMNoPrefixKeyTemplate().
func Key128NoPrefixParams() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes: 16,
		IVSizeInBytes:  12,
		TagSizeInBytes: 16,
		Variant:        VariantNoPrefix,
	})
}

// Key256Params returns AES-GCM parameters with a 32-byte key, a 12-byte IV, a
// 16-byte tag and [VariantTink].
//
// Replaces aead.AES256GCMKeyTemplate().
func Key256Params() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes: 32,
		IVSizeInBytes:  12,
		TagSizeInBytes: 16,
		Variant:        VariantTink,
	})
}

// Key256NoPrefixParams returns AES-GCM parameters with a 32-byte key, a 12-byte
// IV, a 16-byte tag and [VariantNoPrefix].
//
// Replaces aead.AES256GCMNoPrefixKeyTemplate().
func Key256NoPrefixParams() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes: 32,
		IVSizeInBytes:  12,
		TagSizeInBytes: 16,
		Variant:        VariantNoPrefix,
	})
}

// mustNewParameters is like [NewParameters] but panics if opts are invalid.
func mustNewParameters(opts ParametersOpts) *Parameters {
	params, err := NewParameters(opts)
	if err != nil {
		panic(fmt.Sprintf("aesgcm: invalid predefined parameters: %v", err))
	}
	return params
}
