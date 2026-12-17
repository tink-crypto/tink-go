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

package jwtrsassapkcs1_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/jwt"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapkcs1"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestPredefinedParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		params   *jwtrsassapkcs1.Parameters
		template *tinkpb.KeyTemplate
	}{
		{
			name:     "RS256Mod3072Params",
			params:   jwtrsassapkcs1.RS256Mod3072Params(),
			template: jwt.RS256_3072_F4_Key_Template(),
		},
		{
			name:     "RS256Mod3072IgnoredKIDParams",
			params:   jwtrsassapkcs1.RS256Mod3072IgnoredKIDParams(),
			template: jwt.RawRS256_3072_F4_Key_Template(),
		},
		{
			name:     "RS384Mod3072Params",
			params:   jwtrsassapkcs1.RS384Mod3072Params(),
			template: jwt.RS384_3072_F4_Key_Template(),
		},
		{
			name:     "RS384Mod3072IgnoredKIDParams",
			params:   jwtrsassapkcs1.RS384Mod3072IgnoredKIDParams(),
			template: jwt.RawRS384_3072_F4_Key_Template(),
		},
		{
			name:     "RS512Mod4096Params",
			params:   jwtrsassapkcs1.RS512Mod4096Params(),
			template: jwt.RS512_4096_F4_Key_Template(),
		},
		{
			name:     "RS512Mod4096IgnoredKIDParams",
			params:   jwtrsassapkcs1.RS512Mod4096IgnoredKIDParams(),
			template: jwt.RawRS512_4096_F4_Key_Template(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := protoserialization.ParseParameters(tc.template)
			if err != nil {
				t.Fatalf("protoserialization.ParseParameters(%v) err = %v, want nil", tc.template, err)
			}
			if !tc.params.Equal(want) {
				t.Errorf("jwtrsassapkcs1.%s() = %v, want %v", tc.name, tc.params, want)
			}
		})
	}
}
