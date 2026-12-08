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

package aesgcm_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestPredefinedParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		params   *aesgcm.Parameters
		template *tinkpb.KeyTemplate
	}{
		{
			name:     "Key128Params",
			params:   aesgcm.Key128Params(),
			template: aead.AES128GCMKeyTemplate(),
		},
		{
			name:     "Key128NoPrefixParams",
			params:   aesgcm.Key128NoPrefixParams(),
			template: aead.AES128GCMNoPrefixKeyTemplate(),
		},
		{
			name:     "Key256Params",
			params:   aesgcm.Key256Params(),
			template: aead.AES256GCMKeyTemplate(),
		},
		{
			name:     "Key256NoPrefixParams",
			params:   aesgcm.Key256NoPrefixParams(),
			template: aead.AES256GCMNoPrefixKeyTemplate(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := protoserialization.ParseParameters(tc.template)
			if err != nil {
				t.Fatalf("protoserialization.ParseParameters(%v) err = %v, want nil", tc.template, err)
			}
			if !tc.params.Equal(want) {
				t.Errorf("aesgcm.%s() = %v, want %v", tc.name, tc.params, want)
			}
		})
	}
}
