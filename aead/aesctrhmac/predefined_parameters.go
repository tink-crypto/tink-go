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

package aesctrhmac

import (
	"fmt"
)

// AES128SHA256Tag128Params returns AES-CTR-HMAC parameters with a 16-byte
// AES key, a 16-byte IV, a 32-byte HMAC key, a 16-byte tag, [SHA256] as the
// HMAC hash function and [VariantTink].
//
// Replaces aead.AES128CTRHMACSHA256KeyTemplate().
func AES128SHA256Tag128Params() *Parameters {
	return mustNewParameters(ParametersOpts{
		AESKeySizeInBytes:  16,
		HMACKeySizeInBytes: 32,
		IVSizeInBytes:      16,
		TagSizeInBytes:     16,
		HashType:           SHA256,
		Variant:            VariantTink,
	})
}

// AES256SHA256Tag256Params returns AES-CTR-HMAC parameters with a 32-byte
// AES key, a 16-byte IV, a 32-byte HMAC key, a 32-byte tag, [SHA256] as the
// HMAC hash function and [VariantTink].
//
// Replaces aead.AES256CTRHMACSHA256KeyTemplate().
func AES256SHA256Tag256Params() *Parameters {
	return mustNewParameters(ParametersOpts{
		AESKeySizeInBytes:  32,
		HMACKeySizeInBytes: 32,
		IVSizeInBytes:      16,
		TagSizeInBytes:     32,
		HashType:           SHA256,
		Variant:            VariantTink,
	})
}

// mustNewParameters is like [NewParameters] but panics if opts are invalid.
func mustNewParameters(opts ParametersOpts) *Parameters {
	params, err := NewParameters(opts)
	if err != nil {
		panic(fmt.Sprintf("aesctrhmac: invalid predefined parameters: %v", err))
	}
	return params
}
