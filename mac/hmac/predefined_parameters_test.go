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

package hmac_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/mac/hmac"
	"github.com/tink-crypto/tink-go/v2/mac"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestPredefinedParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		params   *hmac.Parameters
		template *tinkpb.KeyTemplate
	}{
		{
			name:     "SHA256Tag128Params",
			params:   hmac.SHA256Tag128Params(),
			template: mac.HMACSHA256Tag128KeyTemplate(),
		},
		{
			name:     "SHA256Tag256Params",
			params:   hmac.SHA256Tag256Params(),
			template: mac.HMACSHA256Tag256KeyTemplate(),
		},
		{
			name:     "SHA512Tag256Params",
			params:   hmac.SHA512Tag256Params(),
			template: mac.HMACSHA512Tag256KeyTemplate(),
		},
		{
			name:     "SHA512Tag512Params",
			params:   hmac.SHA512Tag512Params(),
			template: mac.HMACSHA512Tag512KeyTemplate(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := protoserialization.ParseParameters(tc.template)
			if err != nil {
				t.Fatalf("protoserialization.ParseParameters(%v) err = %v, want nil", tc.template, err)
			}
			if !tc.params.Equal(want) {
				t.Errorf("hmac.%s() = %v, want %v", tc.name, tc.params, want)
			}
		})
	}
}
