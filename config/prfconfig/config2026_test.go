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

package prfconfig_test

import (
	"bytes"
	"reflect"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/config/prfconfig"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/prf/aescmacprf"
	"github.com/tink-crypto/tink-go/v2/prf/hkdfprf"
	"github.com/tink-crypto/tink-go/v2/prf/hmacprf"
	"github.com/tink-crypto/tink-go/v2/prf"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func mustNewHKDFPRFParameters(t *testing.T, keySize int, hashType hkdfprf.HashType, salt []byte) *hkdfprf.Parameters {
	t.Helper()
	p, err := hkdfprf.NewParameters(keySize, hashType, salt)
	if err != nil {
		t.Fatalf("hkdfprf.NewParameters(%d, %v, %x) err = %v, want nil", keySize, hashType, salt, err)
	}
	return p
}

func TestConfig2026ComputePRF(t *testing.T) {
	cfg := prfconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "aes_cmac_prf_256", params: aescmacprf.Key256Params()},
		{name: "hkdf_prf_sha256_with_salt", params: mustNewHKDFPRFParameters(t, 32, hkdfprf.SHA256, []byte("salt"))},
		{name: "hkdf_prf_sha256_no_salt", params: hkdfprf.Key256SHA256Params()},
		{name: "hmac_prf_sha256", params: hmacprf.Key256SHA256Params()},
		{name: "hmac_prf_sha512", params: hmacprf.Key512SHA512Params()},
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

			prfSet, err := prf.NewPRFSetWithConfig(parsed, cfg)
			if err != nil {
				t.Fatalf("prf.NewPRFSetWithConfig(parsed, cfg) err = %v, want nil", err)
			}

			input := []byte("input data")
			out1, err := prfSet.ComputePrimaryPRF(input, 16)
			if err != nil {
				t.Fatalf("first prfSet.ComputePrimaryPRF(%q, 16) err = %v, want nil", input, err)
			}
			if len(out1) != 16 {
				t.Fatalf("len(prfSet.ComputePrimaryPRF(%q, 16)) = %d, want 16", input, len(out1))
			}
			out2, err := prfSet.ComputePrimaryPRF(input, 16)
			if err != nil {
				t.Fatalf("second prfSet.ComputePrimaryPRF(%q, 16) err = %v, want nil", input, err)
			}
			if !bytes.Equal(out1, out2) {
				t.Errorf("prfSet.ComputePrimaryPRF(%q, 16) not deterministic: %x != %x", input, out1, out2)
			}

			shortOut, err := prfSet.ComputePrimaryPRF(input, 8)
			if err != nil {
				t.Fatalf("prfSet.ComputePrimaryPRF(%q, 8) err = %v, want nil", input, err)
			}
			if !bytes.Equal(shortOut, out1[:8]) {
				t.Errorf("prfSet.ComputePrimaryPRF(%q, 8) = %x, want prefix %x", input, shortOut, out1[:8])
			}

			otherInput := []byte("other input data")
			otherOut, err := prfSet.ComputePrimaryPRF(otherInput, 16)
			if err != nil {
				t.Fatalf("prfSet.ComputePrimaryPRF(%q, 16) err = %v, want nil", otherInput, err)
			}
			if bytes.Equal(out1, otherOut) {
				t.Errorf("prfSet.ComputePrimaryPRF(%q, 16) == prfSet.ComputePrimaryPRF(%q, 16) (%x), want distinct outputs", input, otherInput, out1)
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
	cfg := prfconfig.Config2026()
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
		t.Errorf("keyset.NewHandleFromParameters(%v, prfconfig.Config2026()) err = nil, want error", aesParams)
	}
	if _, err := protokeysetformat.Serialize(aesHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(aesHandle, prfconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(aesSerialized, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(aesSerialized, prfconfig.Config2026(), token) err = nil, want error")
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
	if got, err := cfg.PrimitiveFromKey(aesKey, reflect.TypeFor[prf.PRF](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, prf.PRF, token) = (%v, nil), want error", aesKey, got)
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
			results[i] = prfconfig.Config2026()
		}()
	}
	close(start)
	wg.Wait()

	want := results[0]
	if want == nil {
		t.Fatal("prfconfig.Config2026() = nil, want non-nil")
	}
	for i, got := range results[1:] {
		if got != want {
			t.Errorf("worker %d: prfconfig.Config2026() = %p, want %p", i+1, got, want)
		}
	}
}
