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

package jwtrsassapss_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/jwt"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapss"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestPredefinedParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		params   *jwtrsassapss.Parameters
		template *tinkpb.KeyTemplate
	}{
		{
			name:     "PS256Mod3072Params",
			params:   jwtrsassapss.PS256Mod3072Params(),
			template: jwt.PS256_3072_F4_Key_Template(),
		},
		{
			name:     "PS256Mod3072IgnoredKIDParams",
			params:   jwtrsassapss.PS256Mod3072IgnoredKIDParams(),
			template: jwt.RawPS256_3072_F4_Key_Template(),
		},
		{
			name:     "PS384Mod3072Params",
			params:   jwtrsassapss.PS384Mod3072Params(),
			template: jwt.PS384_3072_F4_Key_Template(),
		},
		{
			name:     "PS384Mod3072IgnoredKIDParams",
			params:   jwtrsassapss.PS384Mod3072IgnoredKIDParams(),
			template: jwt.RawPS384_3072_F4_Key_Template(),
		},
		{
			name:     "PS512Mod4096Params",
			params:   jwtrsassapss.PS512Mod4096Params(),
			template: jwt.PS512_4096_F4_Key_Template(),
		},
		{
			name:     "PS512Mod4096IgnoredKIDParams",
			params:   jwtrsassapss.PS512Mod4096IgnoredKIDParams(),
			template: jwt.RawPS512_4096_F4_Key_Template(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := protoserialization.ParseParameters(tc.template)
			if err != nil {
				t.Fatalf("protoserialization.ParseParameters(%v) err = %v, want nil", tc.template, err)
			}
			if !tc.params.Equal(want) {
				t.Errorf("jwtrsassapss.%s() = %v, want %v", tc.name, tc.params, want)
			}
		})
	}
}
