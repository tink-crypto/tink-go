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

package xaesgcm

import (
	"fmt"
)

// Nonce192Params returns X-AES-GCM parameters with a 12-byte salt (that is, a
// 24-byte nonce) and [VariantTink].
//
// Replaces aead.XAES256GCM192BitNonceKeyTemplate().
func Nonce192Params() *Parameters {
	return mustNewParameters(VariantTink, 12)
}

// Nonce192NoPrefixParams returns X-AES-GCM parameters with a 12-byte salt (that
// is, a 24-byte nonce) and [VariantNoPrefix].
//
// Replaces aead.XAES256GCM192BitNonceNoPrefixKeyTemplate().
func Nonce192NoPrefixParams() *Parameters {
	return mustNewParameters(VariantNoPrefix, 12)
}

// Nonce160Params returns X-AES-GCM parameters with an 8-byte salt (that is, a
// 20-byte nonce) and [VariantTink].
//
// Replaces aead.XAES256GCM160BitNonceKeyTemplate().
func Nonce160Params() *Parameters {
	return mustNewParameters(VariantTink, 8)
}

// Nonce160NoPrefixParams returns X-AES-GCM parameters with an 8-byte salt (that
// is, a 20-byte nonce) and [VariantNoPrefix].
//
// Replaces aead.XAES256GCM160BitNonceNoPrefixKeyTemplate().
func Nonce160NoPrefixParams() *Parameters {
	return mustNewParameters(VariantNoPrefix, 8)
}

// mustNewParameters is like [NewParameters] but panics if the arguments are
// invalid.
func mustNewParameters(variant Variant, saltSizeInBytes int) *Parameters {
	params, err := NewParameters(variant, saltSizeInBytes)
	if err != nil {
		panic(fmt.Sprintf("xaesgcm: invalid predefined parameters: %v", err))
	}
	return params
}
