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

// Key128Segment4KBParams returns AES-CTR-HMAC parameters with a 16-byte key, a
// 16-byte derived key, HKDF with [SHA256], HMAC with [SHA256], a 32-byte tag
// and a 4096-byte (4 KB) ciphertext segment size.
//
// Replaces streamingaead.AES128CTRHMACSHA256Segment4KBKeyTemplate().
func Key128Segment4KBParams() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes:        16,
		DerivedKeySizeInBytes: 16,
		HkdfHashType:          SHA256,
		HmacHashType:          SHA256,
		HmacTagSizeInBytes:    32,
		SegmentSizeInBytes:    4096,
	})
}

// Key128Segment1MBParams returns AES-CTR-HMAC parameters with a 16-byte key, a
// 16-byte derived key, HKDF with [SHA256], HMAC with [SHA256], a 32-byte tag
// and a 1048576-byte (1 MB) ciphertext segment size.
//
// Replaces streamingaead.AES128CTRHMACSHA256Segment1MBKeyTemplate().
func Key128Segment1MBParams() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes:        16,
		DerivedKeySizeInBytes: 16,
		HkdfHashType:          SHA256,
		HmacHashType:          SHA256,
		HmacTagSizeInBytes:    32,
		SegmentSizeInBytes:    1048576,
	})
}

// Key256Segment4KBParams returns AES-CTR-HMAC parameters with a 32-byte key, a
// 32-byte derived key, HKDF with [SHA256], HMAC with [SHA256], a 32-byte tag
// and a 4096-byte (4 KB) ciphertext segment size.
//
// Replaces streamingaead.AES256CTRHMACSHA256Segment4KBKeyTemplate().
func Key256Segment4KBParams() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes:        32,
		DerivedKeySizeInBytes: 32,
		HkdfHashType:          SHA256,
		HmacHashType:          SHA256,
		HmacTagSizeInBytes:    32,
		SegmentSizeInBytes:    4096,
	})
}

// Key256Segment1MBParams returns AES-CTR-HMAC parameters with a 32-byte key, a
// 32-byte derived key, HKDF with [SHA256], HMAC with [SHA256], a 32-byte tag
// and a 1048576-byte (1 MB) ciphertext segment size.
//
// Replaces streamingaead.AES256CTRHMACSHA256Segment1MBKeyTemplate().
func Key256Segment1MBParams() *Parameters {
	return mustNewParameters(ParametersOpts{
		KeySizeInBytes:        32,
		DerivedKeySizeInBytes: 32,
		HkdfHashType:          SHA256,
		HmacHashType:          SHA256,
		HmacTagSizeInBytes:    32,
		SegmentSizeInBytes:    1048576,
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
