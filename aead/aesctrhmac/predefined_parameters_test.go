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

package aesctrhmac_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/aead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestPredefinedParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		params   *aesctrhmac.Parameters
		template *tinkpb.KeyTemplate
	}{
		{
			name:     "AES128SHA256Tag128Params",
			params:   aesctrhmac.AES128SHA256Tag128Params(),
			template: aead.AES128CTRHMACSHA256KeyTemplate(),
		},
		{
			name:     "AES256SHA256Tag256Params",
			params:   aesctrhmac.AES256SHA256Tag256Params(),
			template: aead.AES256CTRHMACSHA256KeyTemplate(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := protoserialization.ParseParameters(tc.template)
			if err != nil {
				t.Fatalf("protoserialization.ParseParameters(%v) err = %v, want nil", tc.template, err)
			}
			if !tc.params.Equal(want) {
				t.Errorf("aesctrhmac.%s() = %v, want %v", tc.name, tc.params, want)
			}
		})
	}
}
