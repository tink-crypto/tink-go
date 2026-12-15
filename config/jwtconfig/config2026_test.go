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

package jwtconfig_test

import (
	"encoding/base64"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/config/jwtconfig"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/jwt"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtecdsa"
	"github.com/tink-crypto/tink-go/v2/jwt/jwthmac"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtmldsa"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapss"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/protokeysetformat"
	"github.com/tink-crypto/tink-go/v2/tink"
)

func mustTamperCompactJWT(t *testing.T, compact string) string {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatalf("strings.Split(%q, \".\") returned %d parts, want 3", compact, len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("base64.RawURLEncoding.DecodeString(%q) err = %v, want nil", parts[2], err)
	}
	if len(sig) == 0 {
		t.Fatalf("decoded JWT signature is empty")
	}
	sig[0] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(sig)
	return strings.Join(parts, ".")
}

func mustNewJWTECDSAParameters(t *testing.T, kidStrategy jwtecdsa.KIDStrategy, alg jwtecdsa.Algorithm) *jwtecdsa.Parameters {
	t.Helper()
	p, err := jwtecdsa.NewParameters(kidStrategy, alg)
	if err != nil {
		t.Fatalf("jwtecdsa.NewParameters(%v, %v) err = %v, want nil", kidStrategy, alg, err)
	}
	return p
}

func mustNewJWTRSASSAPKCS1Parameters(t *testing.T, opts jwtrsassapkcs1.ParametersOpts) *jwtrsassapkcs1.Parameters {
	t.Helper()
	p, err := jwtrsassapkcs1.NewParameters(opts)
	if err != nil {
		t.Fatalf("jwtrsassapkcs1.NewParameters(%+v) err = %v, want nil", opts, err)
	}
	return p
}

func mustNewJWTRSASSAPSSParameters(t *testing.T, opts jwtrsassapss.ParametersOpts) *jwtrsassapss.Parameters {
	t.Helper()
	p, err := jwtrsassapss.NewParameters(opts)
	if err != nil {
		t.Fatalf("jwtrsassapss.NewParameters(%+v) err = %v, want nil", opts, err)
	}
	return p
}

func mustNewJWTMLDSAParameters(t *testing.T, kidStrategy jwtmldsa.KIDStrategy, alg jwtmldsa.Algorithm) *jwtmldsa.Parameters {
	t.Helper()
	p, err := jwtmldsa.NewParameters(kidStrategy, alg)
	if err != nil {
		t.Fatalf("jwtmldsa.NewParameters(%v, %v) err = %v, want nil", kidStrategy, alg, err)
	}
	return p
}

func TestConfig2026MAC(t *testing.T) {
	cfg := jwtconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "jwt_hmac_hs256_base64_kid", params: jwthmac.HS256Params()},
		{name: "jwt_hmac_hs256_ignored_kid", params: jwthmac.HS256IgnoredKIDParams()},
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

			m, err := jwt.NewMACWithConfig(parsed, cfg)
			if err != nil {
				t.Fatalf("jwt.NewMACWithConfig(parsed, cfg) err = %v, want nil", err)
			}

			iss := "issuer"
			rawJWT, err := jwt.NewRawJWT(&jwt.RawJWTOptions{
				Issuer:            &iss,
				WithoutExpiration: true,
			})
			if err != nil {
				t.Fatalf("jwt.NewRawJWT() err = %v, want nil", err)
			}
			compact, err := m.ComputeMACAndEncode(rawJWT)
			if err != nil {
				t.Fatalf("m.ComputeMACAndEncode(rawJWT) err = %v, want nil", err)
			}
			validator, err := jwt.NewValidator(&jwt.ValidatorOpts{
				ExpectedIssuer:         &iss,
				AllowMissingExpiration: true,
			})
			if err != nil {
				t.Fatalf("jwt.NewValidator() err = %v, want nil", err)
			}
			if _, err := m.VerifyMACAndDecode(compact, validator); err != nil {
				t.Errorf("m.VerifyMACAndDecode(compact, validator) err = %v, want nil", err)
			}

			wrongIss := "wrong-issuer"
			wrongValidator, err := jwt.NewValidator(&jwt.ValidatorOpts{
				ExpectedIssuer:         &wrongIss,
				AllowMissingExpiration: true,
			})
			if err != nil {
				t.Fatalf("jwt.NewValidator() err = %v, want nil", err)
			}
			if got, err := m.VerifyMACAndDecode(compact, wrongValidator); err == nil {
				t.Errorf("m.VerifyMACAndDecode(compact, wrongValidator) = (%v, nil), want error", got)
			}
			tampered := mustTamperCompactJWT(t, compact)
			if got, err := m.VerifyMACAndDecode(tampered, validator); err == nil {
				t.Errorf("m.VerifyMACAndDecode(tampered, validator) = (%v, nil), want error", got)
			}
		})
	}
}

func TestConfig2026SignAndVerify(t *testing.T) {
	cfg := jwtconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "jwt_ecdsa_es256_base64_kid", params: mustNewJWTECDSAParameters(t, jwtecdsa.Base64EncodedKeyIDAsKID, jwtecdsa.ES256)},
		{name: "jwt_ecdsa_es256_ignored_kid", params: mustNewJWTECDSAParameters(t, jwtecdsa.IgnoredKID, jwtecdsa.ES256)},
		{
			name: "jwt_rsassapkcs1_rs256_2048_base64_kid",
			params: mustNewJWTRSASSAPKCS1Parameters(t, jwtrsassapkcs1.ParametersOpts{
				ModulusSizeInBits: 2048,
				PublicExponent:    0x10001,
				Algorithm:         jwtrsassapkcs1.RS256,
				KidStrategy:       jwtrsassapkcs1.Base64EncodedKeyIDAsKID,
			}),
		},
		{
			name: "jwt_rsassapss_ps256_2048_base64_kid",
			params: mustNewJWTRSASSAPSSParameters(t, jwtrsassapss.ParametersOpts{
				ModulusSizeInBits: 2048,
				PublicExponent:    0x10001,
				Algorithm:         jwtrsassapss.PS256,
				KidStrategy:       jwtrsassapss.Base64EncodedKeyIDAsKID,
			}),
		},
		{name: "jwt_mldsa44_base64_kid", params: mustNewJWTMLDSAParameters(t, jwtmldsa.Base64EncodedKeyIDAsKID, jwtmldsa.MLDSA44)},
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

			signer, err := jwt.NewSignerWithConfig(parsedPriv, cfg)
			if err != nil {
				t.Fatalf("jwt.NewSignerWithConfig(parsedPriv, cfg) err = %v, want nil", err)
			}
			verifier, err := jwt.NewVerifierWithConfig(parsedPub, cfg)
			if err != nil {
				t.Fatalf("jwt.NewVerifierWithConfig(parsedPub, cfg) err = %v, want nil", err)
			}

			iss := "issuer"
			rawJWT, err := jwt.NewRawJWT(&jwt.RawJWTOptions{
				Issuer:            &iss,
				WithoutExpiration: true,
			})
			if err != nil {
				t.Fatalf("jwt.NewRawJWT() err = %v, want nil", err)
			}
			compact, err := signer.SignAndEncode(rawJWT)
			if err != nil {
				t.Fatalf("signer.SignAndEncode(rawJWT) err = %v, want nil", err)
			}
			validator, err := jwt.NewValidator(&jwt.ValidatorOpts{
				ExpectedIssuer:         &iss,
				AllowMissingExpiration: true,
			})
			if err != nil {
				t.Fatalf("jwt.NewValidator() err = %v, want nil", err)
			}
			if _, err := verifier.VerifyAndDecode(compact, validator); err != nil {
				t.Errorf("verifier.VerifyAndDecode(compact, validator) err = %v, want nil", err)
			}

			wrongIss := "wrong-issuer"
			wrongValidator, err := jwt.NewValidator(&jwt.ValidatorOpts{
				ExpectedIssuer:         &wrongIss,
				AllowMissingExpiration: true,
			})
			if err != nil {
				t.Fatalf("jwt.NewValidator() err = %v, want nil", err)
			}
			if got, err := verifier.VerifyAndDecode(compact, wrongValidator); err == nil {
				t.Errorf("verifier.VerifyAndDecode(compact, wrongValidator) = (%v, nil), want error", got)
			}
			tampered := mustTamperCompactJWT(t, compact)
			if got, err := verifier.VerifyAndDecode(tampered, validator); err == nil {
				t.Errorf("verifier.VerifyAndDecode(tampered, validator) = (%v, nil), want error", got)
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
	cfg := jwtconfig.Config2026()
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
		t.Errorf("keyset.NewHandleFromParameters(%v, jwtconfig.Config2026()) err = nil, want error", aesParams)
	}
	if _, err := protokeysetformat.Serialize(aesHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(aesHandle, jwtconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(aesSerialized, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(aesSerialized, jwtconfig.Config2026(), token) err = nil, want error")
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
	if got, err := cfg.PrimitiveFromKey(aesKey, reflect.TypeFor[jwt.MAC](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, jwt.MAC, token) = (%v, nil), want error", aesKey, got)
	}
	if got, err := cfg.PrimitiveFromKey(aesKey, reflect.TypeFor[jwt.Signer](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, jwt.Signer, token) = (%v, nil), want error", aesKey, got)
	}
	if got, err := cfg.PrimitiveFromKey(aesKey, reflect.TypeFor[jwt.Verifier](), token); err == nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, jwt.Verifier, token) = (%v, nil), want error", aesKey, got)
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
			results[i] = jwtconfig.Config2026()
		}()
	}
	close(start)
	wg.Wait()

	want := results[0]
	if want == nil {
		t.Fatal("jwtconfig.Config2026() = nil, want non-nil")
	}
	for i, got := range results[1:] {
		if got != want {
			t.Errorf("worker %d: jwtconfig.Config2026() = %p, want %p", i+1, got, want)
		}
	}
}
