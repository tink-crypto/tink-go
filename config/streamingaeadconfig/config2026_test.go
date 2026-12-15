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

package streamingaeadconfig_test

import (
	"bytes"
	"io"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/config/streamingaeadconfig"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/streamingaead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/streamingaead/aesgcmhkdf"
	"github.com/tink-crypto/tink-go/v2/streamingaead"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func mustNewAESCTRHMACParameters(t *testing.T, opts aesctrhmac.ParametersOpts) *aesctrhmac.Parameters {
	t.Helper()
	p, err := aesctrhmac.NewParameters(opts)
	if err != nil {
		t.Fatalf("aesctrhmac.NewParameters(%+v) err = %v, want nil", opts, err)
	}
	return p
}

func mustNewAESGCMHKDFParameters(t *testing.T, opts aesgcmhkdf.ParametersOpts) *aesgcmhkdf.Parameters {
	t.Helper()
	p, err := aesgcmhkdf.NewParameters(opts)
	if err != nil {
		t.Fatalf("aesgcmhkdf.NewParameters(%+v) err = %v, want nil", opts, err)
	}
	return p
}

func TestConfig2026EncryptAndDecrypt(t *testing.T) {
	cfg := streamingaeadconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{
			name: "aes_ctr_hmac_aes128_sha256_seg4096",
			params: mustNewAESCTRHMACParameters(t, aesctrhmac.ParametersOpts{
				KeySizeInBytes:        16,
				DerivedKeySizeInBytes: 16,
				HkdfHashType:          aesctrhmac.SHA256,
				HmacHashType:          aesctrhmac.SHA256,
				HmacTagSizeInBytes:    32,
				SegmentSizeInBytes:    4096,
			}),
		},
		{
			name: "aes_ctr_hmac_aes256_sha256_seg4096",
			params: mustNewAESCTRHMACParameters(t, aesctrhmac.ParametersOpts{
				KeySizeInBytes:        32,
				DerivedKeySizeInBytes: 32,
				HkdfHashType:          aesctrhmac.SHA256,
				HmacHashType:          aesctrhmac.SHA256,
				HmacTagSizeInBytes:    32,
				SegmentSizeInBytes:    4096,
			}),
		},
		{
			name: "aes_gcm_hkdf_aes128_sha256_seg4096",
			params: mustNewAESGCMHKDFParameters(t, aesgcmhkdf.ParametersOpts{
				KeySizeInBytes:        16,
				DerivedKeySizeInBytes: 16,
				HKDFHashType:          aesgcmhkdf.SHA256,
				SegmentSizeInBytes:    4096,
			}),
		},
		{
			name: "aes_gcm_hkdf_aes256_sha256_seg4096",
			params: mustNewAESGCMHKDFParameters(t, aesgcmhkdf.ParametersOpts{
				KeySizeInBytes:        32,
				DerivedKeySizeInBytes: 32,
				HKDFHashType:          aesgcmhkdf.SHA256,
				SegmentSizeInBytes:    4096,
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

			sa, err := streamingaead.NewWithConfig(parsed, cfg)
			if err != nil {
				t.Fatalf("streamingaead.NewWithConfig(parsed, cfg) err = %v, want nil", err)
			}

			plaintext := []byte("streaming plaintext to encrypt")
			aad := []byte("associated data")
			var ctBuf bytes.Buffer
			w, err := sa.NewEncryptingWriter(&ctBuf, aad)
			if err != nil {
				t.Fatalf("sa.NewEncryptingWriter(buf, %q) err = %v, want nil", aad, err)
			}
			if _, err := w.Write(plaintext); err != nil {
				t.Fatalf("w.Write(%q) err = %v, want nil", plaintext, err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("w.Close() err = %v, want nil", err)
			}
			ct := ctBuf.Bytes()

			r, err := sa.NewDecryptingReader(bytes.NewReader(ct), aad)
			if err != nil {
				t.Fatalf("sa.NewDecryptingReader(ct, %q) err = %v, want nil", aad, err)
			}
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatalf("io.ReadAll(r) err = %v, want nil", err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Errorf("io.ReadAll(r) = %q, want %q", got, plaintext)
			}

			wrongAAD := []byte("wrong associated data")
			badAADReader, err := sa.NewDecryptingReader(bytes.NewReader(ct), wrongAAD)
			if err == nil {
				if got, err := io.ReadAll(badAADReader); err == nil {
					t.Errorf("io.ReadAll(sa.NewDecryptingReader(ct, %q)) = (%q, nil), want error", wrongAAD, got)
				}
			}

			tampered := slices.Clone(ct)
			tampered[len(tampered)-1] ^= 1
			badCTReader, err := sa.NewDecryptingReader(bytes.NewReader(tampered), aad)
			if err == nil {
				if got, err := io.ReadAll(badCTReader); err == nil {
					t.Errorf("io.ReadAll(sa.NewDecryptingReader(tampered, %q)) = (%q, nil), want error", aad, got)
				}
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
	cfg := streamingaeadconfig.Config2026()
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
		t.Errorf("keyset.NewHandleFromParameters(%v, streamingaeadconfig.Config2026()) err = nil, want error", aesParams)
	}
	if _, err := protokeysetformat.Serialize(aesHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(aesHandle, streamingaeadconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(aesSerialized, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(aesSerialized, streamingaeadconfig.Config2026(), token) err = nil, want error")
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
	if got, err := cfg.PrimitiveFromKey(aesKey, reflect.TypeFor[tink.StreamingAEAD](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, tink.StreamingAEAD, token) = (%v, nil), want error", aesKey, got)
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
			results[i] = streamingaeadconfig.Config2026()
		}()
	}
	close(start)
	wg.Wait()

	want := results[0]
	if want == nil {
		t.Fatal("streamingaeadconfig.Config2026() = nil, want non-nil")
	}
	for i, got := range results[1:] {
		if got != want {
			t.Errorf("worker %d: streamingaeadconfig.Config2026() = %p, want %p", i+1, got, want)
		}
	}
}
