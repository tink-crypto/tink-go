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

package signprehash

import (
	"fmt"
	"sync"

	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/signprehash/mldsa"
)

var mldsaConfig = sync.OnceValue(func() *config.Config {
	b := config.NewBuilder()
	if err := mldsa.RegisterPrimitiveConstructor(b, internalapi.Token{}); err != nil {
		panic(fmt.Sprintf("signprehash: failed to register ML-DSA prehash primitive constructor: %v", err))
	}
	cfg := b.Build()
	return &cfg
})
