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

package xchacha20poly1305

import (
	"fmt"
)

// TinkParams returns XChaCha20-Poly1305 parameters with [VariantTink].
//
// Replaces aead.XChaCha20Poly1305KeyTemplate().
func TinkParams() *Parameters {
	return mustNewParameters(VariantTink)
}

// mustNewParameters is like [NewParameters] but panics if variant is invalid.
func mustNewParameters(variant Variant) *Parameters {
	params, err := NewParameters(variant)
	if err != nil {
		panic(fmt.Sprintf("xchacha20poly1305: invalid predefined parameters: %v", err))
	}
	return params
}
