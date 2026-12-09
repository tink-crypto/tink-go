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

package hybrid_test

import (
	"reflect"
	"testing"

	"github.com/tink-crypto/tink-go/v2/hybrid"
	"github.com/tink-crypto/tink-go/v2/internal/primitiveregistry"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/tink"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestHybridInitRegistersPrimitiveConstructors(t *testing.T) {
	encryptType := reflect.TypeFor[tink.HybridEncrypt]()
	decryptType := reflect.TypeFor[tink.HybridDecrypt]()
	for _, tc := range []struct {
		name     string
		template *tinkpb.KeyTemplate
	}{
		{name: "ecies", template: hybrid.ECIESHKDFAES128GCMKeyTemplate()},
		{name: "hpke", template: hybrid.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_128_GCM_Key_Template()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			privateHandle, err := keyset.NewHandle(tc.template)
			if err != nil {
				t.Fatalf("keyset.NewHandle(%v) err = %v, want nil", tc.template, err)
			}
			privateEntry, err := privateHandle.Primary()
			if err != nil {
				t.Fatalf("privateHandle.Primary() err = %v, want nil", err)
			}
			publicHandle, err := privateHandle.Public()
			if err != nil {
				t.Fatalf("privateHandle.Public() err = %v, want nil", err)
			}
			publicEntry, err := publicHandle.Primary()
			if err != nil {
				t.Fatalf("publicHandle.Primary() err = %v, want nil", err)
			}

			d, err := primitiveregistry.PrimitiveFromKey(privateEntry.Key(), decryptType)
			if err != nil {
				t.Fatalf("primitiveregistry.PrimitiveFromKey(%T, %v) err = %v, want nil", privateEntry.Key(), decryptType, err)
			}
			if _, ok := d.(tink.HybridDecrypt); !ok {
				t.Errorf("primitiveregistry.PrimitiveFromKey(%T, %v) = %T, want tink.HybridDecrypt", privateEntry.Key(), decryptType, d)
			}

			e, err := primitiveregistry.PrimitiveFromKey(publicEntry.Key(), encryptType)
			if err != nil {
				t.Fatalf("primitiveregistry.PrimitiveFromKey(%T, %v) err = %v, want nil", publicEntry.Key(), encryptType, err)
			}
			if _, ok := e.(tink.HybridEncrypt); !ok {
				t.Errorf("primitiveregistry.PrimitiveFromKey(%T, %v) = %T, want tink.HybridEncrypt", publicEntry.Key(), encryptType, e)
			}
		})
	}
}
