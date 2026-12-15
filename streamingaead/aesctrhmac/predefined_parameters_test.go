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

	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/streamingaead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/streamingaead"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestPredefinedParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		params   *aesctrhmac.Parameters
		template *tinkpb.KeyTemplate
	}{
		{
			name:     "Key128Segment4KBParams",
			params:   aesctrhmac.Key128Segment4KBParams(),
			template: streamingaead.AES128CTRHMACSHA256Segment4KBKeyTemplate(),
		},
		{
			name:     "Key128Segment1MBParams",
			params:   aesctrhmac.Key128Segment1MBParams(),
			template: streamingaead.AES128CTRHMACSHA256Segment1MBKeyTemplate(),
		},
		{
			name:     "Key256Segment4KBParams",
			params:   aesctrhmac.Key256Segment4KBParams(),
			template: streamingaead.AES256CTRHMACSHA256Segment4KBKeyTemplate(),
		},
		{
			name:     "Key256Segment1MBParams",
			params:   aesctrhmac.Key256Segment1MBParams(),
			template: streamingaead.AES256CTRHMACSHA256Segment1MBKeyTemplate(),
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
