// Copyright 2023 Google LLC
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

package signature_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/keymanagerregistry"
	"github.com/tink-crypto/tink-go/v2/internal/primitiveregistry"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/signature/ecdsa"
	"github.com/tink-crypto/tink-go/v2/signature/ed25519"
	"github.com/tink-crypto/tink-go/v2/signature/mldsa"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapss"
	"github.com/tink-crypto/tink-go/v2/signature/slhdsa"
	"github.com/tink-crypto/tink-go/v2/testutil"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func TestSignatureInit(t *testing.T) {
	// Check that the ECDSA signer key manager is in the global registry.
	if _, err := keymanagerregistry.Lookup(testutil.ECDSASignerTypeURL); err != nil {
		t.Errorf("unexpected error: %s", err)
	}

	// Check that the ECDSA verifier key manager is in the global registry.
	if _, err := keymanagerregistry.Lookup(testutil.ECDSAVerifierTypeURL); err != nil {
		t.Errorf("unexpected error: %s", err)
	}
}

func TestSignatureInitRegistersPrimitiveConstructors(t *testing.T) {
	ecdsaParams, err := ecdsa.NewParameters(ecdsa.NistP256, ecdsa.SHA256, ecdsa.DER, ecdsa.VariantNoPrefix)
	if err != nil {
		t.Fatalf("ecdsa.NewParameters(%v, %v, %v, %v) err = %v, want nil", ecdsa.NistP256, ecdsa.SHA256, ecdsa.DER, ecdsa.VariantNoPrefix, err)
	}
	ed25519Params, err := ed25519.NewParameters(ed25519.VariantNoPrefix)
	if err != nil {
		t.Fatalf("ed25519.NewParameters(%v) err = %v, want nil", ed25519.VariantNoPrefix, err)
	}
	mldsaParams, err := mldsa.NewParameters(mldsa.MLDSA65, mldsa.VariantNoPrefix)
	if err != nil {
		t.Fatalf("mldsa.NewParameters(%v, %v) err = %v, want nil", mldsa.MLDSA65, mldsa.VariantNoPrefix, err)
	}
	rsaPKCS1Params, err := rsassapkcs1.NewParameters(2048, rsassapkcs1.SHA256, 65537, rsassapkcs1.VariantNoPrefix)
	if err != nil {
		t.Fatalf("rsassapkcs1.NewParameters(2048, %v, 65537, %v) err = %v, want nil", rsassapkcs1.SHA256, rsassapkcs1.VariantNoPrefix, err)
	}
	rsaPSSValues := rsassapss.ParametersValues{
		ModulusSizeBits: 2048,
		SigHashType:     rsassapss.SHA256,
		MGF1HashType:    rsassapss.SHA256,
		PublicExponent:  65537,
		SaltLengthBytes: 32,
	}
	rsaPSSParams, err := rsassapss.NewParameters(rsaPSSValues, rsassapss.VariantNoPrefix)
	if err != nil {
		t.Fatalf("rsassapss.NewParameters(%v, %v) err = %v, want nil", rsaPSSValues, rsassapss.VariantNoPrefix, err)
	}
	slhdsaParams, err := slhdsa.NewParameters(slhdsa.SHA2, 64, slhdsa.SmallSignature, slhdsa.VariantNoPrefix)
	if err != nil {
		t.Fatalf("slhdsa.NewParameters(%v, 64, %v, %v) err = %v, want nil", slhdsa.SHA2, slhdsa.SmallSignature, slhdsa.VariantNoPrefix, err)
	}

	signerType := reflect.TypeFor[tink.Signer]()
	verifierType := reflect.TypeFor[tink.Verifier]()
	data := []byte("data")

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "ecdsa", params: ecdsaParams},
		{name: "ed25519", params: &ed25519Params},
		{name: "mldsa", params: mldsaParams},
		{name: "rsassapkcs1", params: rsaPKCS1Params},
		{name: "rsassapss", params: rsaPSSParams},
		{name: "slhdsa", params: slhdsaParams},
	} {
		t.Run(tc.name, func(t *testing.T) {
			km := keyset.NewManager()
			keyID, err := km.AddNewKeyFromParameters(tc.params)
			if err != nil {
				t.Fatalf("km.AddNewKeyFromParameters(%v) err = %v, want nil", tc.params, err)
			}
			if err := km.SetPrimary(keyID); err != nil {
				t.Fatalf("km.SetPrimary(%d) err = %v, want nil", keyID, err)
			}
			privateHandle, err := km.Handle()
			if err != nil {
				t.Fatalf("km.Handle() err = %v, want nil", err)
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

			privateKey := privateEntry.Key()
			publicKey := publicEntry.Key()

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
		})
	}
}
