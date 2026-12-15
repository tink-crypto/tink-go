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

package aeadconfig_test

import (
	"bytes"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/aead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcmsiv"
	"github.com/tink-crypto/tink-go/v2/aead/chacha20poly1305"
	"github.com/tink-crypto/tink-go/v2/aead/xaesgcm"
	"github.com/tink-crypto/tink-go/v2/aead/xchacha20poly1305"
	"github.com/tink-crypto/tink-go/v2/config/aeadconfig"
	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/signature/ed25519"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func TestConfig2026EncryptAndDecrypt(t *testing.T) {
	cfg := aeadconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "aes_ctr_hmac_aes128_sha256_tag128_tink", params: aesctrhmac.AES128SHA256Tag128Params()},
		{name: "aes_ctr_hmac_aes256_sha256_tag256_tink", params: aesctrhmac.AES256SHA256Tag256Params()},
		{name: "aes_gcm_128_tink", params: aesgcm.Key128Params()},
		{name: "aes_gcm_256_no_prefix", params: aesgcm.Key256NoPrefixParams()},
		{name: "aes_gcm_siv_256_tink", params: aesgcmsiv.Key256Params()},
		{name: "aes_gcm_siv_256_no_prefix", params: aesgcmsiv.Key256NoPrefixParams()},
		{name: "chacha20_poly1305_tink", params: chacha20poly1305.TinkParams()},
		{name: "x_aes_gcm_nonce192_tink", params: xaesgcm.Nonce192Params()},
		{name: "x_aes_gcm_nonce192_no_prefix", params: xaesgcm.Nonce192NoPrefixParams()},
		{name: "xchacha20_poly1305_tink", params: xchacha20poly1305.TinkParams()},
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
			parsed, err := protokeysetformat.Parse(serialized, cfg, insecuresecretdataaccess.Token{})
			if err != nil {
				t.Fatalf("protokeysetformat.Parse(serialized, cfg, token) err = %v, want nil", err)
			}
			if !parsed.Equal(handle) {
				t.Errorf("protokeysetformat.Parse(protokeysetformat.Serialize(handle)).Equal(handle) = false, want true")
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

			a, err := aead.NewWithConfig(parsed, cfg)
			if err != nil {
				t.Fatalf("aead.NewWithConfig(parsed, cfg) err = %v, want nil", err)
			}

			plaintext := []byte("plaintext to encrypt")
			aad := []byte("associated data")
			ct, err := a.Encrypt(plaintext, aad)
			if err != nil {
				t.Fatalf("a.Encrypt(%q, %q) err = %v, want nil", plaintext, aad, err)
			}
			got, err := a.Decrypt(ct, aad)
			if err != nil {
				t.Fatalf("a.Decrypt(ct, %q) err = %v, want nil", aad, err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Errorf("a.Decrypt(ct, %q) = %q, want %q", aad, got, plaintext)
			}

			wrongAAD := []byte("wrong associated data")
			if got, err := a.Decrypt(ct, wrongAAD); err == nil {
				t.Errorf("a.Decrypt(ct, %q) = (%q, nil), want error", wrongAAD, got)
			}
			tampered := slices.Clone(ct)
			tampered[len(tampered)-1] ^= 1
			if got, err := a.Decrypt(tampered, aad); err == nil {
				t.Errorf("a.Decrypt(tampered, %q) = (%q, nil), want error", aad, got)
			}
		})
	}
}

func mustNewEd25519Config(t *testing.T) *config.Config {
	t.Helper()
	b := internalconfig.NewBuilder()
	token := internalapi.Token{}
	if err := ed25519.RegisterPrimitiveConstructor(b, token); err != nil {
		t.Fatalf("ed25519.RegisterPrimitiveConstructor(b, token) err = %v, want nil", err)
	}
	if err := ed25519.RegisterKeyCreator(b, token); err != nil {
		t.Fatalf("ed25519.RegisterKeyCreator(b, token) err = %v, want nil", err)
	}
	if err := ed25519.RegisterProtoSerialization(b, token); err != nil {
		t.Fatalf("ed25519.RegisterProtoSerialization(b, token) err = %v, want nil", err)
	}
	internalCfg := b.Build()
	return config.New(&internalCfg, token)
}

func TestConfig2026RejectsUnregisteredAlgorithms(t *testing.T) {
	cfg := aeadconfig.Config2026()
	edCfg := mustNewEd25519Config(t)
	token := internalapi.Token{}
	edParamsValue, err := ed25519.NewParameters(ed25519.VariantTink)
	if err != nil {
		t.Fatalf("ed25519.NewParameters(%v) err = %v, want nil", ed25519.VariantTink, err)
	}
	edParams := &edParamsValue

	edHandle, err := keyset.NewHandleFromParameters(edParams, edCfg)
	if err != nil {
		t.Fatalf("keyset.NewHandleFromParameters(%v, edCfg) err = %v, want nil", edParams, err)
	}
	edSerialized, err := protokeysetformat.Serialize(edHandle, edCfg, insecuresecretdataaccess.Token{})
	if err != nil {
		t.Fatalf("protokeysetformat.Serialize(edHandle, edCfg, token) err = %v, want nil", err)
	}
	edParamsSer, err := edCfg.SerializeParameters(edParams, token)
	if err != nil {
		t.Fatalf("edCfg.SerializeParameters(%v, token) err = %v, want nil", edParams, err)
	}
	primaryEntry, err := edHandle.Primary()
	if err != nil {
		t.Fatalf("edHandle.Primary() err = %v, want nil", err)
	}
	edKey := primaryEntry.ToUnmonitoredEntry(token).Key()

	if _, err := keyset.NewHandleFromParameters(edParams, cfg); err == nil {
		t.Errorf("keyset.NewHandleFromParameters(%v, aeadconfig.Config2026()) err = nil, want error", edParams)
	}
	if _, err := protokeysetformat.Serialize(edHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(edHandle, aeadconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(edSerialized, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(edSerialized, aeadconfig.Config2026(), token) err = nil, want error")
	}
	if got, err := cfg.SerializeParameters(edParams, token); err == nil {
		t.Errorf("cfg.SerializeParameters(%v, token) = (%v, nil), want error", edParams, got)
	}
	if got, err := cfg.ParseParameters(edParamsSer, token); err == nil {
		t.Errorf("cfg.ParseParameters(%v, token) = (%v, nil), want error", edParamsSer, got)
	}
	if got, err := cfg.PrimitiveFromKey(edKey, reflect.TypeFor[tink.Signer](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, tink.Signer, token) = (%v, nil), want error", edKey, got)
	}
	if got, err := cfg.PrimitiveFromKey(edKey, reflect.TypeFor[tink.AEAD](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, tink.AEAD, token) = (%v, nil), want error", edKey, got)
	}
}

func TestConfig2026RejectsKMSEnvelopeAEAD(t *testing.T) {
	cfg := aeadconfig.Config2026()
	token := internalapi.Token{}

	kmsTemplate, err := aead.CreateKMSEnvelopeAEADKeyTemplate("fake-kek-uri", aead.AES256GCMKeyTemplate())
	if err != nil {
		t.Fatalf("aead.CreateKMSEnvelopeAEADKeyTemplate(%q, aead.AES256GCMKeyTemplate()) err = %v, want nil", "fake-kek-uri", err)
	}
	kmsHandle, err := keyset.NewHandle(kmsTemplate)
	if err != nil {
		t.Fatalf("keyset.NewHandle(kmsTemplate) err = %v, want nil", err)
	}
	var kmsSerialized bytes.Buffer
	if err := insecurecleartextkeyset.Write(kmsHandle, keyset.NewBinaryWriter(&kmsSerialized)); err != nil {
		t.Fatalf("insecurecleartextkeyset.Write(kmsHandle, writer) err = %v, want nil", err)
	}
	kmsParamsSer, err := protoserialization.NewParametersSerialization(kmsTemplate)
	if err != nil {
		t.Fatalf("protoserialization.NewParametersSerialization(kmsTemplate) err = %v, want nil", err)
	}

	if _, err := aead.NewWithConfig(kmsHandle, cfg); err == nil {
		t.Errorf("aead.NewWithConfig(kmsHandle, aeadconfig.Config2026()) err = nil, want error")
	}
	if _, err := protokeysetformat.Serialize(kmsHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(kmsHandle, aeadconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(kmsSerialized.Bytes(), cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(kmsSerialized, aeadconfig.Config2026(), token) err = nil, want error")
	}
	if got, err := cfg.ParseParameters(kmsParamsSer, token); err == nil {
		t.Errorf("cfg.ParseParameters(%v, token) = (%v, nil), want error", kmsParamsSer, got)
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
			results[i] = aeadconfig.Config2026()
		}()
	}
	close(start)
	wg.Wait()

	want := results[0]
	if want == nil {
		t.Fatal("aeadconfig.Config2026() = nil, want non-nil")
	}
	for i, got := range results[1:] {
		if got != want {
			t.Errorf("worker %d: aeadconfig.Config2026() = %p, want %p", i+1, got, want)
		}
	}
}
