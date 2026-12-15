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

package daeadconfig_test

import (
	"bytes"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/config/daeadconfig"
	"github.com/tink-crypto/tink-go/v2/daead/aessiv"
	"github.com/tink-crypto/tink-go/v2/daead"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func mustNewAESSIVParameters(t *testing.T, keySize int, variant aessiv.Variant) *aessiv.Parameters {
	t.Helper()
	p, err := aessiv.NewParameters(keySize, variant)
	if err != nil {
		t.Fatalf("aessiv.NewParameters(%d, %v) err = %v, want nil", keySize, variant, err)
	}
	return p
}

func TestConfig2026EncryptAndDecrypt(t *testing.T) {
	cfg := daeadconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "aes_siv_512_tink", params: aessiv.Key512Params()},
		{name: "aes_siv_512_no_prefix", params: mustNewAESSIVParameters(t, 64, aessiv.VariantNoPrefix)},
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

			d, err := daead.NewWithConfig(parsed, cfg)
			if err != nil {
				t.Fatalf("daead.NewWithConfig(parsed, cfg) err = %v, want nil", err)
			}

			plaintext := []byte("plaintext to encrypt")
			aad := []byte("associated data")
			ct1, err := d.EncryptDeterministically(plaintext, aad)
			if err != nil {
				t.Fatalf("d.EncryptDeterministically(%q, %q) err = %v, want nil", plaintext, aad, err)
			}
			ct2, err := d.EncryptDeterministically(plaintext, aad)
			if err != nil {
				t.Fatalf("d.EncryptDeterministically(%q, %q) err = %v, want nil", plaintext, aad, err)
			}
			if !bytes.Equal(ct1, ct2) {
				t.Errorf("d.EncryptDeterministically() not deterministic: %x != %x", ct1, ct2)
			}
			got, err := d.DecryptDeterministically(ct1, aad)
			if err != nil {
				t.Fatalf("d.DecryptDeterministically(ct1, %q) err = %v, want nil", aad, err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Errorf("d.DecryptDeterministically(ct1, %q) = %q, want %q", aad, got, plaintext)
			}

			wrongAAD := []byte("wrong associated data")
			if got, err := d.DecryptDeterministically(ct1, wrongAAD); err == nil {
				t.Errorf("d.DecryptDeterministically(ct1, %q) = (%q, nil), want error", wrongAAD, got)
			}
			tampered := slices.Clone(ct1)
			tampered[len(tampered)-1] ^= 1
			if got, err := d.DecryptDeterministically(tampered, aad); err == nil {
				t.Errorf("d.DecryptDeterministically(tampered, %q) = (%q, nil), want error", aad, got)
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
	cfg := daeadconfig.Config2026()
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
		t.Errorf("keyset.NewHandleFromParameters(%v, daeadconfig.Config2026()) err = nil, want error", aesParams)
	}
	if _, err := protokeysetformat.Serialize(aesHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(aesHandle, daeadconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(aesSerialized, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(aesSerialized, daeadconfig.Config2026(), token) err = nil, want error")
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
	if got, err := cfg.PrimitiveFromKey(aesKey, reflect.TypeFor[tink.DeterministicAEAD](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, tink.DeterministicAEAD, token) = (%v, nil), want error", aesKey, got)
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
			results[i] = daeadconfig.Config2026()
		}()
	}
	close(start)
	wg.Wait()

	want := results[0]
	if want == nil {
		t.Fatal("daeadconfig.Config2026() = nil, want non-nil")
	}
	for i, got := range results[1:] {
		if got != want {
			t.Errorf("worker %d: daeadconfig.Config2026() = %p, want %p", i+1, got, want)
		}
	}
}
