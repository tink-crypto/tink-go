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

package ed25519

import (
	"fmt"
)

// TinkParams returns parameters for Ed25519 with [VariantTink].
//
// Replaces signature.ED25519KeyTemplate().
func TinkParams() *Parameters { return mustNewParameters(VariantTink) }

// NoPrefixParams returns parameters for Ed25519 with [VariantNoPrefix].
//
// Replaces signature.ED25519KeyWithoutPrefixTemplate().
func NoPrefixParams() *Parameters { return mustNewParameters(VariantNoPrefix) }

// mustNewParameters is like [NewParameters] but panics if the parameters are
// invalid.
func mustNewParameters(variant Variant) *Parameters {
	p, err := NewParameters(variant)
	if err != nil {
		panic(fmt.Sprintf("ed25519: invalid predefined parameters: %v", err))
	}
	return &p
}
