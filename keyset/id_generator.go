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
	"github.com/tink-crypto/tink-go/v2/subtle/random"
)

type idGenerator struct {
	unavailableKeyIDs map[uint32]bool
	randomFunc        func() uint32
}

func newIDGenerator() *idGenerator {
	return &idGenerator{
		unavailableKeyIDs: make(map[uint32]bool),
		randomFunc:        random.GetRandomUint32,
	}
}

func newIDGeneratorWithRandomFunc(randomFunc func() uint32) *idGenerator {
	return &idGenerator{
		unavailableKeyIDs: make(map[uint32]bool),
		randomFunc:        randomFunc,
	}
}

// next returns a random ID that is not used yet.
//
// Marks the ID as used.
func (g *idGenerator) next() uint32 {
	for {
		newRandomID := g.randomFunc()
		if g.canUse(newRandomID) {
			g.setUsed(newRandomID)
			return newRandomID
		}
	}
}

func (g *idGenerator) canUse(id uint32) bool {
	_, found := g.unavailableKeyIDs[id]
	return !found
}

func (g *idGenerator) setUsed(id uint32) {
	g.unavailableKeyIDs[id] = true
}
