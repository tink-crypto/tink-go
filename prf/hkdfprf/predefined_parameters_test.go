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

package hkdfprf_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/prf/hkdfprf"
	"github.com/tink-crypto/tink-go/v2/prf"
)

func TestPredefinedParameters(t *testing.T) {
	want, err := protoserialization.ParseParameters(prf.HKDFSHA256PRFKeyTemplate())
	if err != nil {
		t.Fatalf("protoserialization.ParseParameters(prf.HKDFSHA256PRFKeyTemplate()) err = %v, want nil", err)
	}
	if got := hkdfprf.Key256SHA256Params(); !got.Equal(want) {
		t.Errorf("hkdfprf.Key256SHA256Params() = %v, want %v", got, want)
	}
}
