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

package mldsa_test

import (
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	tinkmldsa "github.com/tink-crypto/tink-go/v2/signature/mldsa"
	"github.com/tink-crypto/tink-go/v2/signprehash/mldsa"
	"github.com/tink-crypto/tink-go/v2/tink"
)

const (
	mldsaTestSeed65Hex = "7C9935A0B07694AA0C6D10E4DB6B1ADD2FD81A25CCB148032DCD739936737F2D"
)

func TestRegisterPrimitiveConstructor(t *testing.T) {
	cb := config.NewBuilder()
	if err := mldsa.RegisterPrimitiveConstructor(cb, internalapi.Token{}); err != nil {
		t.Fatalf("mldsa.RegisterPrimitiveConstructor() err = %v, want nil", err)
	}
	c := cb.Build()

	params, err := tinkmldsa.NewParameters(tinkmldsa.MLDSA65, tinkmldsa.VariantNoPrefixWithPrehashID)
	if err != nil {
		t.Fatalf("tinkmldsa.NewParameters() err = %v, want nil", err)
	}
	seedBytes, _ := hex.DecodeString(mldsaTestSeed65Hex)
	privKey, err := tinkmldsa.NewPrivateKey(
		secretdata.NewBytesFromData(seedBytes, insecuresecretdataaccess.Token{}),
		12345,
		params,
	)
	if err != nil {
		t.Fatalf("tinkmldsa.NewPrivateKey() err = %v, want nil", err)
	}
	pubKey, err := privKey.PublicKey()
	if err != nil {
		t.Fatalf("privKey.PublicKey() err = %v, want nil", err)
	}

	signerPrimitive, err := c.PrimitiveFromKey(privKey, reflect.TypeFor[tink.PrehashSigner](), internalapi.Token{})
	if err != nil {
		t.Fatalf("c.PrimitiveFromKey(privKey) err = %v, want nil", err)
	}
	if _, ok := signerPrimitive.(tink.PrehashSigner); !ok {
		t.Errorf("signerPrimitive is %T, want tink.PrehashSigner", signerPrimitive)
	}

	prehashPrimitive, err := c.PrimitiveFromKey(pubKey, reflect.TypeFor[tink.Prehash](), internalapi.Token{})
	if err != nil {
		t.Fatalf("c.PrimitiveFromKey(pubKey) err = %v, want nil", err)
	}
	if _, ok := prehashPrimitive.(tink.Prehash); !ok {
		t.Errorf("prehashPrimitive is %T, want tink.Prehash", prehashPrimitive)
	}
}
