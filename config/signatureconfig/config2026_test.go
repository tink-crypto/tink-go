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

package signatureconfig_test

import (
	"reflect"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/config/signatureconfig"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/signature/compositemldsa"
	"github.com/tink-crypto/tink-go/v2/signature/ecdsa"
	"github.com/tink-crypto/tink-go/v2/signature/ed25519"
	"github.com/tink-crypto/tink-go/v2/signature/mldsa"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapss"
	"github.com/tink-crypto/tink-go/v2/signature"
	"github.com/tink-crypto/tink-go/v2/signature/slhdsa"
	"github.com/tink-crypto/tink-go/v2/signprehash"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func mustNewECDSAParameters(t *testing.T, curveType ecdsa.CurveType, hashType ecdsa.HashType, encoding ecdsa.SignatureEncoding, variant ecdsa.Variant) *ecdsa.Parameters {
	t.Helper()
	p, err := ecdsa.NewParameters(curveType, hashType, encoding, variant)
	if err != nil {
		t.Fatalf("ecdsa.NewParameters(%v, %v, %v, %v) err = %v, want nil", curveType, hashType, encoding, variant, err)
	}
	return p
}

func mustNewEd25519Parameters(t *testing.T, variant ed25519.Variant) *ed25519.Parameters {
	t.Helper()
	p, err := ed25519.NewParameters(variant)
	if err != nil {
		t.Fatalf("ed25519.NewParameters(%v) err = %v, want nil", variant, err)
	}
	return &p
}

func mustNewMLDSAParameters(t *testing.T, instance mldsa.Instance, variant mldsa.Variant) *mldsa.Parameters {
	t.Helper()
	p, err := mldsa.NewParameters(instance, variant)
	if err != nil {
		t.Fatalf("mldsa.NewParameters(%v, %v) err = %v, want nil", instance, variant, err)
	}
	return p
}

func mustNewSLHDSAParameters(t *testing.T, hashType slhdsa.HashType, keySize int, sigType slhdsa.SignatureType, variant slhdsa.Variant) *slhdsa.Parameters {
	t.Helper()
	p, err := slhdsa.NewParameters(hashType, keySize, sigType, variant)
	if err != nil {
		t.Fatalf("slhdsa.NewParameters(%v, %d, %v, %v) err = %v, want nil", hashType, keySize, sigType, variant, err)
	}
	return p
}

func mustNewCompositeMLDSAParameters(t *testing.T, classical compositemldsa.ClassicalAlgorithm, instance compositemldsa.MLDSAInstance, variant compositemldsa.Variant) *compositemldsa.Parameters {
	t.Helper()
	p, err := compositemldsa.NewParameters(classical, instance, variant)
	if err != nil {
		t.Fatalf("compositemldsa.NewParameters(%v, %v, %v) err = %v, want nil", classical, instance, variant, err)
	}
	return p
}

func TestConfig2026SignAndVerify(t *testing.T) {
	cfg := signatureconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "ecdsa_p256_der_tink", params: mustNewECDSAParameters(t, ecdsa.NistP256, ecdsa.SHA256, ecdsa.DER, ecdsa.VariantTink)},
		{name: "ecdsa_p256_ieee_p1363_no_prefix", params: mustNewECDSAParameters(t, ecdsa.NistP256, ecdsa.SHA256, ecdsa.IEEEP1363, ecdsa.VariantNoPrefix)},
		{name: "ed25519_tink", params: mustNewEd25519Parameters(t, ed25519.VariantTink)},
		{name: "ed25519_no_prefix", params: mustNewEd25519Parameters(t, ed25519.VariantNoPrefix)},
		{name: "rsassapkcs1_mod3072_sha256_tink", params: rsassapkcs1.Mod3072SHA256Params()},
		{name: "rsassapss_mod3072_sha256_tink", params: rsassapss.Mod3072SHA256Params()},
		{name: "mldsa65_tink", params: mustNewMLDSAParameters(t, mldsa.MLDSA65, mldsa.VariantTink)},
		{name: "slhdsa_sha2_128f_tink", params: mustNewSLHDSAParameters(t, slhdsa.SHA2, 64, slhdsa.FastSigning, slhdsa.VariantTink)},
		{name: "compositemldsa_ed25519_mldsa44_tink", params: mustNewCompositeMLDSAParameters(t, compositemldsa.Ed25519, compositemldsa.MLDSA44, compositemldsa.VariantTink)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handle, err := keyset.NewHandleFromParameters(tc.params, cfg)
			if err != nil {
				t.Fatalf("keyset.NewHandleFromParameters(%v, cfg) err = %v, want nil", tc.params, err)
			}

			serialized, err := protokeysetformat.Serialize(handle, cfg, insecuresecretdataaccess.Token{})
			if err != nil {
				t.Fatalf("protokeysetformat.Serialize(handle, cfg, token) err = %v, want nil", err)
			}
			parsedPriv, err := protokeysetformat.Parse(serialized, cfg, insecuresecretdataaccess.Token{})
			if err != nil {
				t.Fatalf("protokeysetformat.Parse(serialized, cfg, token) err = %v, want nil", err)
			}
			if !parsedPriv.Equal(handle) {
				t.Errorf("protokeysetformat.Parse(protokeysetformat.Serialize(handle)).Equal(handle) = false, want true")
			}

			pubHandle, err := handle.Public()
			if err != nil {
				t.Fatalf("handle.Public() err = %v, want nil", err)
			}
			serializedPub, err := protokeysetformat.SerializeWithoutSecret(pubHandle, cfg)
			if err != nil {
				t.Fatalf("protokeysetformat.SerializeWithoutSecret(pubHandle, cfg) err = %v, want nil", err)
			}
			parsedPub, err := protokeysetformat.ParseWithoutSecret(serializedPub, cfg)
			if err != nil {
				t.Fatalf("protokeysetformat.ParseWithoutSecret(serializedPub, cfg) err = %v, want nil", err)
			}
			if !parsedPub.Equal(pubHandle) {
				t.Errorf("protokeysetformat.ParseWithoutSecret(protokeysetformat.SerializeWithoutSecret(pubHandle)).Equal(pubHandle) = false, want true")
			}

			paramsSer, err := cfg.SerializeParameters(tc.params, token)
			if err != nil {
				t.Fatalf("cfg.SerializeParameters(%v, token) err = %v, want nil", tc.params, err)
			}
			parsedParams, err := cfg.ParseParameters(paramsSer, token)
			if err != nil {
				t.Fatalf("cfg.ParseParameters(%v, token) err = %v, want nil", paramsSer, err)
			}
			if !parsedParams.Equal(tc.params) {
				t.Errorf("cfg.ParseParameters(cfg.SerializeParameters(%v)) = %v, want %v", tc.params, parsedParams, tc.params)
			}

			signer, err := signature.NewSignerWithConfig(parsedPriv, cfg)
			if err != nil {
				t.Fatalf("signature.NewSignerWithConfig(parsedPriv, cfg) err = %v, want nil", err)
			}
			verifier, err := signature.NewVerifierWithConfig(parsedPub, cfg)
			if err != nil {
				t.Fatalf("signature.NewVerifierWithConfig(parsedPub, cfg) err = %v, want nil", err)
			}

			msg := []byte("message to sign")
			sig, err := signer.Sign(msg)
			if err != nil {
				t.Fatalf("signer.Sign(%q) err = %v, want nil", msg, err)
			}
			if err := verifier.Verify(sig, msg); err != nil {
				t.Errorf("verifier.Verify(sig, %q) err = %v, want nil", msg, err)
			}
			wrongMsg := []byte("wrong message")
			if err := verifier.Verify(sig, wrongMsg); err == nil {
				t.Errorf("verifier.Verify(sig, %q) err = nil, want error", wrongMsg)
			}
		})
	}
}

func TestConfig2026MLDSAPrehash(t *testing.T) {
	cfg := signatureconfig.Config2026()
	params := mustNewMLDSAParameters(t, mldsa.MLDSA65, mldsa.VariantNoPrefixWithPrehashID)

	privHandle, err := keyset.NewHandleFromParameters(params, cfg)
	if err != nil {
		t.Fatalf("keyset.NewHandleFromParameters(%v, cfg) err = %v, want nil", params, err)
	}
	pubHandle, err := privHandle.Public()
	if err != nil {
		t.Fatalf("privHandle.Public() err = %v, want nil", err)
	}

	prehasher, err := signprehash.NewPrehashWithConfig(pubHandle, cfg)
	if err != nil {
		t.Fatalf("signprehash.NewPrehashWithConfig(pubHandle, cfg) err = %v, want nil", err)
	}
	prehashSigner, err := signprehash.NewPrehashSignerWithConfig(privHandle, cfg)
	if err != nil {
		t.Fatalf("signprehash.NewPrehashSignerWithConfig(privHandle, cfg) err = %v, want nil", err)
	}
	verifier, err := signature.NewVerifierWithConfig(pubHandle, cfg)
	if err != nil {
		t.Fatalf("signature.NewVerifierWithConfig(pubHandle, cfg) err = %v, want nil", err)
	}

	msg := []byte("message to prehash and sign")
	prehash, err := prehasher.ComputePrehash(msg)
	if err != nil {
		t.Fatalf("prehasher.ComputePrehash(%q) err = %v, want nil", msg, err)
	}
	sig, err := prehashSigner.SignPrehash(prehash)
	if err != nil {
		t.Fatalf("prehashSigner.SignPrehash(prehash) err = %v, want nil", err)
	}
	if err := verifier.Verify(sig, msg); err != nil {
		t.Errorf("verifier.Verify(sig, %q) err = %v, want nil", msg, err)
	}
	wrongMsg := []byte("wrong message")
	if err := verifier.Verify(sig, wrongMsg); err == nil {
		t.Errorf("verifier.Verify(sig, %q) err = nil, want error", wrongMsg)
	}
}

func mustNewAESGCMConfig(t *testing.T) *config.Config {
	t.Helper()
	b := internalconfig.NewBuilder()
	token := internalapi.Token{}
	if err := aesgcm.RegisterPrimitiveConstructor(b, token); err != nil {
		t.Fatalf("aesgcm.RegisterPrimitiveConstructor(b, token) err = %v, want nil", err)
	}
	if err := aesgcm.RegisterKeyCreator(b, token); err != nil {
		t.Fatalf("aesgcm.RegisterKeyCreator(b, token) err = %v, want nil", err)
	}
	if err := aesgcm.RegisterProtoSerialization(b, token); err != nil {
		t.Fatalf("aesgcm.RegisterProtoSerialization(b, token) err = %v, want nil", err)
	}
	internalCfg := b.Build()
	return config.New(&internalCfg, token)
}

func TestConfig2026RejectsUnregisteredAlgorithms(t *testing.T) {
	cfg := signatureconfig.Config2026()
	aesCfg := mustNewAESGCMConfig(t)
	token := internalapi.Token{}
	aesParams := aesgcm.Key256Params()

	aesHandle, err := keyset.NewHandleFromParameters(aesParams, aesCfg)
	if err != nil {
		t.Fatalf("keyset.NewHandleFromParameters(%v, aesCfg) err = %v, want nil", aesParams, err)
	}
	aesSerialized, err := protokeysetformat.Serialize(aesHandle, aesCfg, insecuresecretdataaccess.Token{})
	if err != nil {
		t.Fatalf("protokeysetformat.Serialize(aesHandle, aesCfg, token) err = %v, want nil", err)
	}
	aesParamsSer, err := aesCfg.SerializeParameters(aesParams, token)
	if err != nil {
		t.Fatalf("aesCfg.SerializeParameters(%v, token) err = %v, want nil", aesParams, err)
	}
	primaryEntry, err := aesHandle.Primary()
	if err != nil {
		t.Fatalf("aesHandle.Primary() err = %v, want nil", err)
	}
	aesKey := primaryEntry.ToUnmonitoredEntry(token).Key()

	if _, err := keyset.NewHandleFromParameters(aesParams, cfg); err == nil {
		t.Errorf("keyset.NewHandleFromParameters(%v, signatureconfig.Config2026()) err = nil, want error", aesParams)
	}
	if _, err := protokeysetformat.Serialize(aesHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(aesHandle, signatureconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(aesSerialized, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(aesSerialized, signatureconfig.Config2026(), token) err = nil, want error")
	}
	if got, err := cfg.SerializeParameters(aesParams, token); err == nil {
		t.Errorf("cfg.SerializeParameters(%v, token) = (%v, nil), want error", aesParams, got)
	}
	if got, err := cfg.ParseParameters(aesParamsSer, token); err == nil {
		t.Errorf("cfg.ParseParameters(%v, token) = (%v, nil), want error", aesParamsSer, got)
	}
	if got, err := cfg.PrimitiveFromKey(aesKey, reflect.TypeFor[tink.AEAD](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, tink.AEAD, token) = (%v, nil), want error", aesKey, got)
	}
	if got, err := cfg.PrimitiveFromKey(aesKey, reflect.TypeFor[tink.Signer](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, tink.Signer, token) = (%v, nil), want error", aesKey, got)
	}
}

func TestConfig2026SingletonAndConcurrent(t *testing.T) {
	const workers = 16
	results := make([]*config.Config, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results[i] = signatureconfig.Config2026()
		}()
	}
	close(start)
	wg.Wait()

	want := results[0]
	if want == nil {
		t.Fatal("signatureconfig.Config2026() = nil, want non-nil")
	}
	for i, got := range results[1:] {
		if got != want {
			t.Errorf("worker %d: signatureconfig.Config2026() = %p, want %p", i+1, got, want)
		}
	}
}
