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

package hybridconfig_test

import (
	"bytes"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/config/hybridconfig"
	"github.com/tink-crypto/tink-go/v2/hybrid/ecies"
	"github.com/tink-crypto/tink-go/v2/hybrid/hpke"
	"github.com/tink-crypto/tink-go/v2/hybrid"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func mustNewECIESParameters(t *testing.T, opts ecies.ParametersOpts) *ecies.Parameters {
	t.Helper()
	p, err := ecies.NewParameters(opts)
	if err != nil {
		t.Fatalf("ecies.NewParameters(%+v) err = %v, want nil", opts, err)
	}
	return p
}

func mustNewHPKEParameters(t *testing.T, opts hpke.ParametersOpts) *hpke.Parameters {
	t.Helper()
	p, err := hpke.NewParameters(opts)
	if err != nil {
		t.Fatalf("hpke.NewParameters(%+v) err = %v, want nil", opts, err)
	}
	return p
}

func TestConfig2026EncryptAndDecrypt(t *testing.T) {
	cfg := hybridconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{
			name: "ecies_p256_hkdf_sha256_aes128_gcm_tink",
			params: mustNewECIESParameters(t, ecies.ParametersOpts{
				CurveType:            ecies.NISTP256,
				HashType:             ecies.SHA256,
				NISTCurvePointFormat: ecies.UncompressedPointFormat,
				DEMParameters:        aesgcm.Key128NoPrefixParams(),
				Variant:              ecies.VariantTink,
			}),
		},
		{
			name: "ecies_p384_hkdf_sha384_aes256_gcm_no_prefix",
			params: mustNewECIESParameters(t, ecies.ParametersOpts{
				CurveType:            ecies.NISTP384,
				HashType:             ecies.SHA384,
				NISTCurvePointFormat: ecies.CompressedPointFormat,
				DEMParameters:        aesgcm.Key256NoPrefixParams(),
				Variant:              ecies.VariantNoPrefix,
			}),
		},
		{
			name: "hpke_p256_hkdf_sha256_aes128_gcm_tink",
			params: mustNewHPKEParameters(t, hpke.ParametersOpts{
				KEMID:   hpke.DHKEM_P256_HKDF_SHA256,
				KDFID:   hpke.HKDFSHA256,
				AEADID:  hpke.AES128GCM,
				Variant: hpke.VariantTink,
			}),
		},
		{
			name: "hpke_x25519_hkdf_sha256_chacha20_poly1305_no_prefix",
			params: mustNewHPKEParameters(t, hpke.ParametersOpts{
				KEMID:   hpke.DHKEM_X25519_HKDF_SHA256,
				KDFID:   hpke.HKDFSHA256,
				AEADID:  hpke.ChaCha20Poly1305,
				Variant: hpke.VariantNoPrefix,
			}),
		},
		{
			name: "hpke_xwing_hkdf_sha256_aes256_gcm_tink",
			params: mustNewHPKEParameters(t, hpke.ParametersOpts{
				KEMID:   hpke.X_WING,
				KDFID:   hpke.HKDFSHA256,
				AEADID:  hpke.AES256GCM,
				Variant: hpke.VariantTink,
			}),
		},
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

			enc, err := hybrid.NewHybridEncryptWithConfig(parsedPub, cfg)
			if err != nil {
				t.Fatalf("hybrid.NewHybridEncryptWithConfig(parsedPub, cfg) err = %v, want nil", err)
			}
			dec, err := hybrid.NewHybridDecryptWithConfig(parsedPriv, cfg)
			if err != nil {
				t.Fatalf("hybrid.NewHybridDecryptWithConfig(parsedPriv, cfg) err = %v, want nil", err)
			}

			plaintext := []byte("plaintext to encrypt")
			contextInfo := []byte("context info")
			ct, err := enc.Encrypt(plaintext, contextInfo)
			if err != nil {
				t.Fatalf("enc.Encrypt(%q, %q) err = %v, want nil", plaintext, contextInfo, err)
			}
			got, err := dec.Decrypt(ct, contextInfo)
			if err != nil {
				t.Fatalf("dec.Decrypt(ct, %q) err = %v, want nil", contextInfo, err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Errorf("dec.Decrypt(ct, %q) = %q, want %q", contextInfo, got, plaintext)
			}

			wrongContext := []byte("wrong context info")
			if got, err := dec.Decrypt(ct, wrongContext); err == nil {
				t.Errorf("dec.Decrypt(ct, %q) = (%q, nil), want error", wrongContext, got)
			}
			tampered := slices.Clone(ct)
			tampered[len(tampered)-1] ^= 1
			if got, err := dec.Decrypt(tampered, contextInfo); err == nil {
				t.Errorf("dec.Decrypt(tampered, %q) = (%q, nil), want error", contextInfo, got)
			}
		})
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
	cfg := hybridconfig.Config2026()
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
		t.Errorf("keyset.NewHandleFromParameters(%v, hybridconfig.Config2026()) err = nil, want error", aesParams)
	}
	if _, err := protokeysetformat.Serialize(aesHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(aesHandle, hybridconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(aesSerialized, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(aesSerialized, hybridconfig.Config2026(), token) err = nil, want error")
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
	if got, err := cfg.PrimitiveFromKey(aesKey, reflect.TypeFor[tink.HybridEncrypt](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, tink.HybridEncrypt, token) = (%v, nil), want error", aesKey, got)
	}
	if got, err := cfg.PrimitiveFromKey(aesKey, reflect.TypeFor[tink.HybridDecrypt](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, tink.HybridDecrypt, token) = (%v, nil), want error", aesKey, got)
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
			results[i] = hybridconfig.Config2026()
		}()
	}
	close(start)
	wg.Wait()

	want := results[0]
	if want == nil {
		t.Fatal("hybridconfig.Config2026() = nil, want non-nil")
	}
	for i, got := range results[1:] {
		if got != want {
			t.Errorf("worker %d: hybridconfig.Config2026() = %p, want %p", i+1, got, want)
		}
	}
}
