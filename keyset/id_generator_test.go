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
	"testing"

	"github.com/tink-crypto/tink-go/v2/subtle/random"
)

func TestIDGenerator_Next_ReturnsUniqueIDs(t *testing.T) {
	g := newIDGenerator()
	ids := make(map[uint32]bool)
	for i := 0; i < 100; i++ {
		id := g.next()
		if ids[id] {
			t.Errorf("g.next() = %d in %v, want unique ID", id, ids)
		}
		ids[id] = true
	}
}

func TestIDGenerator_CannotUseIDsCreatedByNext(t *testing.T) {
	g := newIDGenerator()
	ids := make(map[uint32]bool)
	for i := 0; i < 100; i++ {
		id := g.next()
		if ids[id] {
			t.Errorf("g.next() = %d in %v, want unique ID", id, ids)
		}
		ids[id] = true
	}

	for id := range ids {
		if g.canUse(id) {
			t.Errorf("g.canUse(%d) = true, want false", id)
		}
	}
}

func TestIDGenerator_CannotUseIDsManuallySetAsUsed(t *testing.T) {
	g := newIDGenerator()
	ids := []uint32{42, 43, 44, 12, 33, 2}
	for _, id := range ids {
		g.setUsed(id)
	}
	for _, id := range ids {
		if g.canUse(id) {
			t.Errorf("g.canUse(%d) = true, want false", id)
		}
	}
	// Can use new IDs instead.
	if !g.canUse(1) {
		t.Errorf("g.canUse(1) = false, want true")
	}
}

func TestIDGenerator_NextReturnsUniqueIDsAfterSomeIDsAreManuallySetAsUsed(t *testing.T) {
	ids := []uint32{42, 43, 44, 12, 33, 2}
	timesCalled := 0
	lastRandomID := uint32(45)
	f := func() uint32 {
		if timesCalled == 0 {
			timesCalled++
			return ids[random.GetRandomUint32()%uint32(len(ids))]
		}
		nextID := lastRandomID
		lastRandomID++
		return nextID
	}
	g := newIDGeneratorWithRandomFunc(f)

	for _, id := range ids {
		g.setUsed(id)
	}
	// Can keep generating new IDs.
	gotIDs := make(map[uint32]bool)
	for _, id := range ids {
		gotIDs[id] = true
	}
	for i := 0; i < 100; i++ {
		timesCalled = 0
		id := g.next()
		if gotIDs[id] {
			t.Errorf("g.next() = %d in %v, want unique ID", id, gotIDs)
		}
		gotIDs[id] = true
	}
}
