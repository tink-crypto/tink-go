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

package keyset

import (
	"reflect"

	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/key"
)

// PrimitivesConfig provides methods to create primitives from [key.Key]s.
type PrimitivesConfig interface {
	// PrimitiveFromKey creates a primitive of type primitiveType from a [key.Key].
	PrimitiveFromKey(key key.Key, primitiveType reflect.Type, _ internalapi.Token) (any, error)
}

// KeyGenConfig provides methods to create a [key.Key] from [key.Parameters].
type KeyGenConfig interface {
	// KeyFromParameters creates a new [key.Key] from p with idRequirement.
	KeyFromParameters(p key.Parameters, idRequirement uint32, _ internalapi.Token) (key.Key, error)
}
