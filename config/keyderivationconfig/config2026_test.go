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

package keyderivationconfig_test

import (
	"bytes"
	"reflect"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/config/aeadconfig"
	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/config/keyderivationconfig"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyderivation"
	"github.com/tink-crypto/tink-go/v2/keyderivation/prfbasedkeyderivation"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/prf/hkdfprf"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func mustNewPRFBasedKeyDerivationParameters(t *testing.T, prfParams *hkdfprf.Parameters, derivedParams key.Parameters) *prfbasedkeyderivation.Parameters {
	t.Helper()
	p, err := prfbasedkeyderivation.NewParameters(prfParams, derivedParams)
	if err != nil {
		t.Fatalf("prfbasedkeyderivation.NewParameters(%v, %v) err = %v, want nil", prfParams, derivedParams, err)
	}
	return p
}

func TestConfig2026DeriveKeyset(t *testing.T) {
	cfg := keyderivationconfig.Config2026()
	token := internalapi.Token{}
	hkdfParams := hkdfprf.Key256SHA256Params()

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{
			name:   "hkdf_sha256_aes128_gcm_tink",
			params: mustNewPRFBasedKeyDerivationParameters(t, hkdfParams, aesgcm.Key128Params()),
		},
		{
			name:   "hkdf_sha256_aes256_gcm_no_prefix",
			params: mustNewPRFBasedKeyDerivationParameters(t, hkdfParams, aesgcm.Key256NoPrefixParams()),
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

			kd, err := keyderivation.NewWithConfig(parsed, cfg)
			if err != nil {
				t.Fatalf("keyderivation.NewWithConfig(parsed, cfg) err = %v, want nil", err)
			}

			salt := []byte("salt-1")
			derived1, err := kd.DeriveKeyset(salt)
			if err != nil {
				t.Fatalf("first kd.DeriveKeyset(%q) err = %v, want nil", salt, err)
			}
			derived2, err := kd.DeriveKeyset(salt)
			if err != nil {
				t.Fatalf("second kd.DeriveKeyset(%q) err = %v, want nil", salt, err)
			}
			if !derived1.Equal(derived2) {
				t.Errorf("kd.DeriveKeyset(%q): derived1.Equal(derived2) = false, want true", salt)
			}
			otherSalt := []byte("salt-2")
			derivedOther, err := kd.DeriveKeyset(otherSalt)
			if err != nil {
				t.Fatalf("kd.DeriveKeyset(%q) err = %v, want nil", otherSalt, err)
			}
			if derived1.Equal(derivedOther) {
				t.Errorf("kd.DeriveKeyset(%q).Equal(kd.DeriveKeyset(%q)) = true, want false", salt, otherSalt)
			}

			a, err := aead.NewWithConfig(derived1, aeadconfig.Config2026())
			if err != nil {
				t.Fatalf("aead.NewWithConfig(derived1, aeadconfig.Config2026()) err = %v, want nil", err)
			}
			plaintext := []byte("plaintext")
			aad := []byte("aad")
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
		})
	}
}

func TestConfig2026RejectsUnregisteredAlgorithms(t *testing.T) {
	cfg := keyderivationconfig.Config2026()
	aesCfg := aeadconfig.Config2026()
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
		t.Errorf("keyset.NewHandleFromParameters(%v, keyderivationconfig.Config2026()) err = nil, want error", aesParams)
	}
	if _, err := protokeysetformat.Serialize(aesHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(aesHandle, keyderivationconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(aesSerialized, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(aesSerialized, keyderivationconfig.Config2026(), token) err = nil, want error")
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
	if got, err := keyderivation.NewWithConfig(aesHandle, cfg); err == nil {
		t.Errorf("keyderivation.NewWithConfig(aesHandle, keyderivationconfig.Config2026()) = (%v, nil), want error", got)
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
			results[i] = keyderivationconfig.Config2026()
		}()
	}
	close(start)
	wg.Wait()

	want := results[0]
	if want == nil {
		t.Fatal("keyderivationconfig.Config2026() = nil, want non-nil")
	}
	for i, got := range results[1:] {
		if got != want {
			t.Errorf("worker %d: keyderivationconfig.Config2026() = %p, want %p", i+1, got, want)
		}
	}
}
