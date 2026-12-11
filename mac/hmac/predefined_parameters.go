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

package hmac

import (
	"fmt"
)

// SHA256Tag128Params returns HMAC parameters with a 32-byte key, a 16-byte
// tag, [SHA256] and [VariantTink].
//
// Replaces mac.HMACSHA256Tag128KeyTemplate().
func SHA256Tag128Params() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 16,
		HashType:       SHA256,
		Variant:        VariantTink,
	})
}

// SHA256Tag256Params returns HMAC parameters with a 32-byte key, a 32-byte
// tag, [SHA256] and [VariantTink].
//
// Replaces mac.HMACSHA256Tag256KeyTemplate().
func SHA256Tag256Params() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes: 32,
		TagSizeInBytes: 32,
		HashType:       SHA256,
		Variant:        VariantTink,
	})
}

// SHA512Tag256Params returns HMAC parameters with a 64-byte key, a 32-byte
// tag, [SHA512] and [VariantTink].
//
// Replaces mac.HMACSHA512Tag256KeyTemplate().
func SHA512Tag256Params() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes: 64,
		TagSizeInBytes: 32,
		HashType:       SHA512,
		Variant:        VariantTink,
	})
}

// SHA512Tag512Params returns HMAC parameters with a 64-byte key, a 64-byte
// tag, [SHA512] and [VariantTink].
//
// Replaces mac.HMACSHA512Tag512KeyTemplate().
func SHA512Tag512Params() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes: 64,
		TagSizeInBytes: 64,
		HashType:       SHA512,
		Variant:        VariantTink,
	})
}

// mustNewParameters is like [NewParameters] but panics if opts are invalid.
func mustNewParameters(opts ParametersOpts) *Parameters {
	params, err := NewParameters(opts)
	if err != nil {
		panic(fmt.Sprintf("hmac: invalid predefined parameters: %v", err))
	}
	return params
}
