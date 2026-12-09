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

package ecdsa_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/signature/ecdsa"
	"github.com/tink-crypto/tink-go/v2/signature"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestPredefinedParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		params   *ecdsa.Parameters
		template *tinkpb.KeyTemplate
	}{
		{
			name:     "P256SHA256DERParams",
			params:   ecdsa.P256SHA256DERParams(),
			template: signature.ECDSAP256KeyTemplate(),
		},
		{
			name:     "P256SHA256DERNoPrefixParams",
			params:   ecdsa.P256SHA256DERNoPrefixParams(),
			template: signature.ECDSAP256KeyWithoutPrefixTemplate(),
		},
		{
			name:     "P256SHA256IEEEP1363NoPrefixParams",
			params:   ecdsa.P256SHA256IEEEP1363NoPrefixParams(),
			template: signature.ECDSAP256RawKeyTemplate(),
		},
		{
			name:     "P384SHA384DERParams",
			params:   ecdsa.P384SHA384DERParams(),
			template: signature.ECDSAP384SHA384KeyTemplate(),
		},
		{
			name:     "P384SHA384DERNoPrefixParams",
			params:   ecdsa.P384SHA384DERNoPrefixParams(),
			template: signature.ECDSAP384SHA384KeyWithoutPrefixTemplate(),
		},
		{
			name:     "P384SHA512DERParams",
			params:   ecdsa.P384SHA512DERParams(),
			template: signature.ECDSAP384SHA512KeyTemplate(),
		},
		{
			name:     "P384SHA512DERNoPrefixParams",
			params:   ecdsa.P384SHA512DERNoPrefixParams(),
			template: signature.ECDSAP384KeyWithoutPrefixTemplate(),
		},
		{
			name:     "P521SHA512DERParams",
			params:   ecdsa.P521SHA512DERParams(),
			template: signature.ECDSAP521KeyTemplate(),
		},
		{
			name:     "P521SHA512DERNoPrefixParams",
			params:   ecdsa.P521SHA512DERNoPrefixParams(),
			template: signature.ECDSAP521KeyWithoutPrefixTemplate(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := protoserialization.ParseParameters(tc.template)
			if err != nil {
				t.Fatalf("protoserialization.ParseParameters(%v) err = %v, want nil", tc.template, err)
			}
			if !tc.params.Equal(want) {
				t.Errorf("ecdsa.%s() = %v, want %v", tc.name, tc.params, want)
			}
		})
	}
}
