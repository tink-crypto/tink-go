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

package aescmac_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/mac/aescmac"
	"github.com/tink-crypto/tink-go/v2/mac"
)

func TestPredefinedParameters(t *testing.T) {
	want, err := protoserialization.ParseParameters(mac.AESCMACTag128KeyTemplate())
	if err != nil {
		t.Fatalf("protoserialization.ParseParameters(mac.AESCMACTag128KeyTemplate()) err = %v, want nil", err)
	}
	if got := aescmac.Key256Tag128Params(); !got.Equal(want) {
		t.Errorf("aescmac.Key256Tag128Params() = %v, want %v", got, want)
	}
}
