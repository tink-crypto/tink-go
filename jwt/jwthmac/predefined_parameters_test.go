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

package jwthmac_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/jwt"
	"github.com/tink-crypto/tink-go/v2/jwt/jwthmac"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestPredefinedParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		params   *jwthmac.Parameters
		template *tinkpb.KeyTemplate
	}{
		{
			name:     "HS256Params",
			params:   jwthmac.HS256Params(),
			template: jwt.HS256Template(),
		},
		{
			name:     "HS256IgnoredKIDParams",
			params:   jwthmac.HS256IgnoredKIDParams(),
			template: jwt.RawHS256Template(),
		},
		{
			name:     "HS384Params",
			params:   jwthmac.HS384Params(),
			template: jwt.HS384Template(),
		},
		{
			name:     "HS384IgnoredKIDParams",
			params:   jwthmac.HS384IgnoredKIDParams(),
			template: jwt.RawHS384Template(),
		},
		{
			name:     "HS512Params",
			params:   jwthmac.HS512Params(),
			template: jwt.HS512Template(),
		},
		{
			name:     "HS512IgnoredKIDParams",
			params:   jwthmac.HS512IgnoredKIDParams(),
			template: jwt.RawHS512Template(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := protoserialization.ParseParameters(tc.template)
			if err != nil {
				t.Fatalf("protoserialization.ParseParameters(%v) err = %v, want nil", tc.template, err)
			}
			if !tc.params.Equal(want) {
				t.Errorf("jwthmac.%s() = %v, want %v", tc.name, tc.params, want)
			}
		})
	}
}
