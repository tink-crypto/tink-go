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

package compositemldsa_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/keygenregistry"
	"github.com/tink-crypto/tink-go/v2/internal/primitiveregistry"
	"github.com/tink-crypto/tink-go/v2/signature/compositemldsa"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func TestInitRegistersPrimitiveConstructors(t *testing.T) {
	params, err := compositemldsa.NewParameters(compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantNoPrefix)
	if err != nil {
		t.Fatalf("compositemldsa.NewParameters(%v, %v, %v) err = %v, want nil", compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantNoPrefix, err)
	}
	createdKey, err := keygenregistry.CreateKey(params, 0)
	if err != nil {
		t.Fatalf("keygenregistry.CreateKey(%v, 0) err = %v, want nil", params, err)
	}
	privateKey, ok := createdKey.(*compositemldsa.PrivateKey)
	if !ok {
		t.Fatalf("keygenregistry.CreateKey(%v, 0) = %T, want *compositemldsa.PrivateKey", params, createdKey)
	}
	publicKey, err := privateKey.PublicKey()
	if err != nil {
		t.Fatalf("privateKey.PublicKey() err = %v, want nil", err)
	}

	signerType := reflect.TypeFor[tink.Signer]()
	verifierType := reflect.TypeFor[tink.Verifier]()

	signerPrimitive, err := primitiveregistry.PrimitiveFromKey(privateKey, signerType)
	if err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%T, %v) err = %v, want nil", privateKey, signerType, err)
	}
	signer, ok := signerPrimitive.(tink.Signer)
	if !ok {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%T, %v) = %T, want tink.Signer", privateKey, signerType, signerPrimitive)
	}

	verifierPrimitive, err := primitiveregistry.PrimitiveFromKey(publicKey, verifierType)
	if err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%T, %v) err = %v, want nil", publicKey, verifierType, err)
	}
	verifier, ok := verifierPrimitive.(tink.Verifier)
	if !ok {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%T, %v) = %T, want tink.Verifier", publicKey, verifierType, verifierPrimitive)
	}

	data := []byte("data")
	sig, err := signer.Sign(data)
	if err != nil {
		t.Fatalf("signer.Sign(%q) err = %v, want nil", data, err)
	}
	if err := verifier.Verify(sig, data); err != nil {
		t.Errorf("verifier.Verify(%x, %q) err = %v, want nil", sig, data, err)
	}

	if _, err := primitiveregistry.PrimitiveFromKey(privateKey, verifierType); !errors.Is(err, primitiveregistry.ErrNoPrimitiveConstructor) {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%T, %v) err = %v, want %v", privateKey, verifierType, err, primitiveregistry.ErrNoPrimitiveConstructor)
	}
	if _, err := primitiveregistry.PrimitiveFromKey(publicKey, signerType); !errors.Is(err, primitiveregistry.ErrNoPrimitiveConstructor) {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%T, %v) err = %v, want %v", publicKey, signerType, err, primitiveregistry.ErrNoPrimitiveConstructor)
	}
}
