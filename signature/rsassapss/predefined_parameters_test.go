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

package rsassapss_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapss"
	"github.com/tink-crypto/tink-go/v2/signature"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestPredefinedParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		params   *rsassapss.Parameters
		template *tinkpb.KeyTemplate
	}{
		{
			name:     "Mod3072SHA256Params",
			params:   rsassapss.Mod3072SHA256Params(),
			template: signature.RSA_SSA_PSS_3072_SHA256_32_F4_Key_Template(),
		},
		{
			name:     "Mod3072SHA256NoPrefixParams",
			params:   rsassapss.Mod3072SHA256NoPrefixParams(),
			template: signature.RSA_SSA_PSS_3072_SHA256_32_F4_Raw_Key_Template(),
		},
		{
			name:     "Mod4096SHA512Params",
			params:   rsassapss.Mod4096SHA512Params(),
			template: signature.RSA_SSA_PSS_4096_SHA512_64_F4_Key_Template(),
		},
		{
			name:     "Mod4096SHA512NoPrefixParams",
			params:   rsassapss.Mod4096SHA512NoPrefixParams(),
			template: signature.RSA_SSA_PSS_4096_SHA512_64_F4_Raw_Key_Template(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := protoserialization.ParseParameters(tc.template)
			if err != nil {
				t.Fatalf("protoserialization.ParseParameters(%v) err = %v, want nil", tc.template, err)
			}
			if !tc.params.Equal(want) {
				t.Errorf("rsassapss.%s() = %v, want %v", tc.name, tc.params, want)
			}
		})
	}
}
