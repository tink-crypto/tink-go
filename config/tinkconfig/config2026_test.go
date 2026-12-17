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

package tinkconfig_test

import (
	"bytes"
	"io"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead"
	aeadaesctrhmac "github.com/tink-crypto/tink-go/v2/aead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcmsiv"
	"github.com/tink-crypto/tink-go/v2/aead/chacha20poly1305"
	"github.com/tink-crypto/tink-go/v2/aead/xaesgcm"
	"github.com/tink-crypto/tink-go/v2/aead/xchacha20poly1305"
	"github.com/tink-crypto/tink-go/v2/config"
	"github.com/tink-crypto/tink-go/v2/config/tinkconfig"
	"github.com/tink-crypto/tink-go/v2/daead/aessiv"
	"github.com/tink-crypto/tink-go/v2/daead"
	"github.com/tink-crypto/tink-go/v2/hybrid/ecies"
	"github.com/tink-crypto/tink-go/v2/hybrid/hpke"
	"github.com/tink-crypto/tink-go/v2/hybrid"
	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	internalconfig "github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/keytest"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/jwt"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtecdsa"
	"github.com/tink-crypto/tink-go/v2/jwt/jwthmac"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtmldsa"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/jwt/jwtrsassapss"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyderivation"
	"github.com/tink-crypto/tink-go/v2/keyderivation/prfbasedkeyderivation"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/mac/aescmac"
	"github.com/tink-crypto/tink-go/v2/mac/hmac"
	"github.com/tink-crypto/tink-go/v2/mac"
	"github.com/tink-crypto/tink-go/v2/prf/aescmacprf"
	"github.com/tink-crypto/tink-go/v2/prf/hkdfprf"
	"github.com/tink-crypto/tink-go/v2/prf/hmacprf"
	"github.com/tink-crypto/tink-go/v2/prf"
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
	streamingaesctrhmac "github.com/tink-crypto/tink-go/v2/streamingaead/aesctrhmac"
	"github.com/tink-crypto/tink-go/v2/streamingaead/aesgcmhkdf"
	"github.com/tink-crypto/tink-go/v2/streamingaead"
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

func mustNewJWTHMACParameters(t *testing.T, keySize int, kidStrategy jwthmac.KIDStrategy, alg jwthmac.Algorithm) *jwthmac.Parameters {
	t.Helper()
	p, err := jwthmac.NewParameters(keySize, kidStrategy, alg)
	if err != nil {
		t.Fatalf("jwthmac.NewParameters(%d, %v, %v) err = %v, want nil", keySize, kidStrategy, alg, err)
	}
	return p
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

func mustNewAESCMACPRFParameters(t *testing.T, keySize int) *aescmacprf.Parameters {
	t.Helper()
	p, err := aescmacprf.NewParameters(keySize)
	if err != nil {
		t.Fatalf("aescmacprf.NewParameters(%d) err = %v, want nil", keySize, err)
	}
	return &p
}

func mustNewHKDFPRFParameters(t *testing.T, keySize int, hashType hkdfprf.HashType, salt []byte) *hkdfprf.Parameters {
	t.Helper()
	p, err := hkdfprf.NewParameters(keySize, hashType, salt)
	if err != nil {
		t.Fatalf("hkdfprf.NewParameters(%d, %v, %x) err = %v, want nil", keySize, hashType, salt, err)
	}
	return p
}

func mustNewHMACPRFParameters(t *testing.T, keySize int, hashType hmacprf.HashType) *hmacprf.Parameters {
	t.Helper()
	p, err := hmacprf.NewParameters(keySize, hashType)
	if err != nil {
		t.Fatalf("hmacprf.NewParameters(%d, %v) err = %v, want nil", keySize, hashType, err)
	}
	return p
}

func mustNewPRFBasedKeyDerivationParameters(t *testing.T, prfParams *hkdfprf.Parameters, derivedParams key.Parameters) *prfbasedkeyderivation.Parameters {
	t.Helper()
	p, err := prfbasedkeyderivation.NewParameters(prfParams, derivedParams)
	if err != nil {
		t.Fatalf("prfbasedkeyderivation.NewParameters(%v, %v) err = %v, want nil", prfParams, derivedParams, err)
	}
	return p
}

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

func mustNewStreamingAESCTRHMACParameters(t *testing.T, opts streamingaesctrhmac.ParametersOpts) *streamingaesctrhmac.Parameters {
	t.Helper()
	p, err := streamingaesctrhmac.NewParameters(opts)
	if err != nil {
		t.Fatalf("streamingaead/aesctrhmac.NewParameters(%+v) err = %v, want nil", opts, err)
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

func TestConfig2026AEAD(t *testing.T) {
	cfg := tinkconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "aes_ctr_hmac_aes128_sha256_tag128_tink", params: aeadaesctrhmac.AES128SHA256Tag128Params()},
		{name: "aes_gcm_256_tink", params: aesgcm.Key256Params()},
		{name: "aes_gcm_siv_256_tink", params: aesgcmsiv.Key256Params()},
		{name: "chacha20_poly1305_tink", params: chacha20poly1305.TinkParams()},
		{name: "x_aes_gcm_nonce192_tink", params: xaesgcm.Nonce192Params()},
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

func TestConfig2026DeterministicAEAD(t *testing.T) {
	cfg := tinkconfig.Config2026()
	token := internalapi.Token{}
	params := aessiv.Key512Params()

	handle, err := keyset.NewHandleFromParameters(params, cfg)
	if err != nil {
		t.Fatalf("keyset.NewHandleFromParameters(%v, cfg) err = %v, want nil", params, err)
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

	paramsSer, err := cfg.SerializeParameters(params, token)
	if err != nil {
		t.Fatalf("cfg.SerializeParameters(%v, token) err = %v, want nil", params, err)
	}
	parsedParams, err := cfg.ParseParameters(paramsSer, token)
	if err != nil {
		t.Fatalf("cfg.ParseParameters(%v, token) err = %v, want nil", paramsSer, err)
	}
	if !parsedParams.Equal(params) {
		t.Errorf("cfg.ParseParameters(cfg.SerializeParameters(%v)) = %v, want %v", params, parsedParams, params)
	}

	d, err := daead.NewWithConfig(parsed, cfg)
	if err != nil {
		t.Fatalf("daead.NewWithConfig(parsed, cfg) err = %v, want nil", err)
	}
	plaintext := []byte("plaintext")
	aad := []byte("aad")
	ct, err := d.EncryptDeterministically(plaintext, aad)
	if err != nil {
		t.Fatalf("d.EncryptDeterministically(%q, %q) err = %v, want nil", plaintext, aad, err)
	}
	got, err := d.DecryptDeterministically(ct, aad)
	if err != nil {
		t.Fatalf("d.DecryptDeterministically(ct, %q) err = %v, want nil", aad, err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("d.DecryptDeterministically(ct, %q) = %q, want %q", aad, got, plaintext)
	}
}

func TestConfig2026Hybrid(t *testing.T) {
	cfg := tinkconfig.Config2026()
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
			name: "hpke_x25519_hkdf_sha256_aes256_gcm_tink",
			params: mustNewHPKEParameters(t, hpke.ParametersOpts{
				KEMID:   hpke.DHKEM_X25519_HKDF_SHA256,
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
			plaintext := []byte("plaintext")
			contextInfo := []byte("context")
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
		})
	}
}

func TestConfig2026JWTMAC(t *testing.T) {
	cfg := tinkconfig.Config2026()
	token := internalapi.Token{}
	params := mustNewJWTHMACParameters(t, 32, jwthmac.Base64EncodedKeyIDAsKID, jwthmac.HS256)

	handle, err := keyset.NewHandleFromParameters(params, cfg)
	if err != nil {
		t.Fatalf("keyset.NewHandleFromParameters(%v, cfg) err = %v, want nil", params, err)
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

	paramsSer, err := cfg.SerializeParameters(params, token)
	if err != nil {
		t.Fatalf("cfg.SerializeParameters(%v, token) err = %v, want nil", params, err)
	}
	parsedParams, err := cfg.ParseParameters(paramsSer, token)
	if err != nil {
		t.Fatalf("cfg.ParseParameters(%v, token) err = %v, want nil", paramsSer, err)
	}
	if !parsedParams.Equal(params) {
		t.Errorf("cfg.ParseParameters(cfg.SerializeParameters(%v)) = %v, want %v", params, parsedParams, params)
	}

	m, err := jwt.NewMACWithConfig(parsed, cfg)
	if err != nil {
		t.Fatalf("jwt.NewMACWithConfig(parsed, cfg) err = %v, want nil", err)
	}
	iss := "issuer"
	rawJWT, err := jwt.NewRawJWT(&jwt.RawJWTOptions{Issuer: &iss, WithoutExpiration: true})
	if err != nil {
		t.Fatalf("jwt.NewRawJWT() err = %v, want nil", err)
	}
	compact, err := m.ComputeMACAndEncode(rawJWT)
	if err != nil {
		t.Fatalf("m.ComputeMACAndEncode(rawJWT) err = %v, want nil", err)
	}
	validator, err := jwt.NewValidator(&jwt.ValidatorOpts{ExpectedIssuer: &iss, AllowMissingExpiration: true})
	if err != nil {
		t.Fatalf("jwt.NewValidator() err = %v, want nil", err)
	}
	if _, err := m.VerifyMACAndDecode(compact, validator); err != nil {
		t.Errorf("m.VerifyMACAndDecode(compact, validator) err = %v, want nil", err)
	}
}

func TestConfig2026JWTSignature(t *testing.T) {
	cfg := tinkconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "jwt_ecdsa_es256", params: mustNewJWTECDSAParameters(t, jwtecdsa.Base64EncodedKeyIDAsKID, jwtecdsa.ES256)},
		{
			name: "jwt_rsassapkcs1_rs256_2048",
			params: mustNewJWTRSASSAPKCS1Parameters(t, jwtrsassapkcs1.ParametersOpts{
				ModulusSizeInBits: 2048,
				PublicExponent:    0x10001,
				Algorithm:         jwtrsassapkcs1.RS256,
				KidStrategy:       jwtrsassapkcs1.Base64EncodedKeyIDAsKID,
			}),
		},
		{
			name: "jwt_rsassapss_ps256_2048",
			params: mustNewJWTRSASSAPSSParameters(t, jwtrsassapss.ParametersOpts{
				ModulusSizeInBits: 2048,
				PublicExponent:    0x10001,
				Algorithm:         jwtrsassapss.PS256,
				KidStrategy:       jwtrsassapss.Base64EncodedKeyIDAsKID,
			}),
		},
		{name: "jwt_mldsa44", params: mustNewJWTMLDSAParameters(t, jwtmldsa.Base64EncodedKeyIDAsKID, jwtmldsa.MLDSA44)},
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
			rawJWT, err := jwt.NewRawJWT(&jwt.RawJWTOptions{Issuer: &iss, WithoutExpiration: true})
			if err != nil {
				t.Fatalf("jwt.NewRawJWT() err = %v, want nil", err)
			}
			compact, err := signer.SignAndEncode(rawJWT)
			if err != nil {
				t.Fatalf("signer.SignAndEncode(rawJWT) err = %v, want nil", err)
			}
			validator, err := jwt.NewValidator(&jwt.ValidatorOpts{ExpectedIssuer: &iss, AllowMissingExpiration: true})
			if err != nil {
				t.Fatalf("jwt.NewValidator() err = %v, want nil", err)
			}
			if _, err := verifier.VerifyAndDecode(compact, validator); err != nil {
				t.Errorf("verifier.VerifyAndDecode(compact, validator) err = %v, want nil", err)
			}
		})
	}
}

func TestConfig2026KeyDerivation(t *testing.T) {
	cfg := tinkconfig.Config2026()
	token := internalapi.Token{}
	hkdfParams := mustNewHKDFPRFParameters(t, 32, hkdfprf.SHA256, nil)
	params := mustNewPRFBasedKeyDerivationParameters(t, hkdfParams, aesgcm.Key128Params())

	handle, err := keyset.NewHandleFromParameters(params, cfg)
	if err != nil {
		t.Fatalf("keyset.NewHandleFromParameters(%v, cfg) err = %v, want nil", params, err)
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

	paramsSer, err := cfg.SerializeParameters(params, token)
	if err != nil {
		t.Fatalf("cfg.SerializeParameters(%v, token) err = %v, want nil", params, err)
	}
	parsedParams, err := cfg.ParseParameters(paramsSer, token)
	if err != nil {
		t.Fatalf("cfg.ParseParameters(%v, token) err = %v, want nil", paramsSer, err)
	}
	if !parsedParams.Equal(params) {
		t.Errorf("cfg.ParseParameters(cfg.SerializeParameters(%v)) = %v, want %v", params, parsedParams, params)
	}

	kd, err := keyderivation.NewWithConfig(parsed, cfg)
	if err != nil {
		t.Fatalf("keyderivation.NewWithConfig(parsed, cfg) err = %v, want nil", err)
	}
	salt := []byte("salt")
	derived, err := kd.DeriveKeyset(salt)
	if err != nil {
		t.Fatalf("kd.DeriveKeyset(%q) err = %v, want nil", salt, err)
	}
	a, err := aead.NewWithConfig(derived, cfg)
	if err != nil {
		t.Fatalf("aead.NewWithConfig(derived, cfg) err = %v, want nil", err)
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
}

func TestConfig2026MAC(t *testing.T) {
	cfg := tinkconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "aes_cmac_256_tag128_tink", params: aescmac.Key256Tag128Params()},
		{name: "hmac_sha256_tag256_tink", params: hmac.SHA256Tag256Params()},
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

			m, err := mac.NewWithConfig(parsed, cfg)
			if err != nil {
				t.Fatalf("mac.NewWithConfig(parsed, cfg) err = %v, want nil", err)
			}
			data := []byte("message")
			tag, err := m.ComputeMAC(data)
			if err != nil {
				t.Fatalf("m.ComputeMAC(%q) err = %v, want nil", data, err)
			}
			if err := m.VerifyMAC(tag, data); err != nil {
				t.Errorf("m.VerifyMAC(tag, %q) err = %v, want nil", data, err)
			}
		})
	}
}

func TestConfig2026PRF(t *testing.T) {
	cfg := tinkconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "aes_cmac_prf_256", params: mustNewAESCMACPRFParameters(t, 32)},
		{name: "hkdf_prf_sha256", params: mustNewHKDFPRFParameters(t, 32, hkdfprf.SHA256, []byte("salt"))},
		{name: "hmac_prf_sha256", params: mustNewHMACPRFParameters(t, 32, hmacprf.SHA256)},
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
			input := []byte("input")
			out, err := prfSet.ComputePrimaryPRF(input, 16)
			if err != nil {
				t.Fatalf("prfSet.ComputePrimaryPRF(%q, 16) err = %v, want nil", input, err)
			}
			if len(out) != 16 {
				t.Errorf("len(prfSet.ComputePrimaryPRF(%q, 16)) = %d, want 16", input, len(out))
			}
		})
	}
}

func TestConfig2026Signature(t *testing.T) {
	cfg := tinkconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{name: "ecdsa_p256_der_tink", params: mustNewECDSAParameters(t, ecdsa.NistP256, ecdsa.SHA256, ecdsa.DER, ecdsa.VariantTink)},
		{name: "ed25519_tink", params: mustNewEd25519Parameters(t, ed25519.VariantTink)},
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
			msg := []byte("message")
			sig, err := signer.Sign(msg)
			if err != nil {
				t.Fatalf("signer.Sign(%q) err = %v, want nil", msg, err)
			}
			if err := verifier.Verify(sig, msg); err != nil {
				t.Errorf("verifier.Verify(sig, %q) err = %v, want nil", msg, err)
			}
		})
	}
}

func TestConfig2026MLDSAPrehash(t *testing.T) {
	cfg := tinkconfig.Config2026()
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
}

func TestConfig2026StreamingAEAD(t *testing.T) {
	cfg := tinkconfig.Config2026()
	token := internalapi.Token{}

	for _, tc := range []struct {
		name   string
		params key.Parameters
	}{
		{
			name: "aes_ctr_hmac_aes256_sha256_seg4096",
			params: mustNewStreamingAESCTRHMACParameters(t, streamingaesctrhmac.ParametersOpts{
				KeySizeInBytes:        32,
				DerivedKeySizeInBytes: 32,
				HkdfHashType:          streamingaesctrhmac.SHA256,
				HmacHashType:          streamingaesctrhmac.SHA256,
				HmacTagSizeInBytes:    32,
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
			plaintext := []byte("streaming plaintext")
			aad := []byte("aad")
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
			r, err := sa.NewDecryptingReader(bytes.NewReader(ctBuf.Bytes()), aad)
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

			tampered := slices.Clone(ctBuf.Bytes())
			tampered[len(tampered)-1] ^= 1
			badReader, err := sa.NewDecryptingReader(bytes.NewReader(tampered), aad)
			if err == nil {
				if got, err := io.ReadAll(badReader); err == nil {
					t.Errorf("io.ReadAll(sa.NewDecryptingReader(tampered, %q)) = (%q, nil), want error", aad, got)
				}
			}
		})
	}
}

func TestConfig2026RejectsKMSEnvelopeAEAD(t *testing.T) {
	cfg := tinkconfig.Config2026()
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
		t.Errorf("aead.NewWithConfig(kmsHandle, tinkconfig.Config2026()) err = nil, want error")
	}
	if _, err := protokeysetformat.Serialize(kmsHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(kmsHandle, tinkconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(kmsSerialized.Bytes(), cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(kmsSerialized, tinkconfig.Config2026(), token) err = nil, want error")
	}
	if got, err := cfg.ParseParameters(kmsParamsSer, token); err == nil {
		t.Errorf("cfg.ParseParameters(%v, token) = (%v, nil), want error", kmsParamsSer, got)
	}
}

func mustNewKeytestConfig(t *testing.T) *config.Config {
	t.Helper()
	b := internalconfig.NewBuilder()
	token := internalapi.Token{}
	if err := keytest.RegisterPrimitiveConstructor(b, token); err != nil {
		t.Fatalf("keytest.RegisterPrimitiveConstructor(b, token) err = %v, want nil", err)
	}
	if err := keytest.AddKeyCreator(b, token); err != nil {
		t.Fatalf("keytest.AddKeyCreator(b, token) err = %v, want nil", err)
	}
	if err := keytest.AddKeySerializer(b, token); err != nil {
		t.Fatalf("keytest.AddKeySerializer(b, token) err = %v, want nil", err)
	}
	if err := keytest.AddKeyParser(b, token); err != nil {
		t.Fatalf("keytest.AddKeyParser(b, token) err = %v, want nil", err)
	}
	if err := keytest.AddParametersSerializer(b, token); err != nil {
		t.Fatalf("keytest.AddParametersSerializer(b, token) err = %v, want nil", err)
	}
	if err := keytest.AddParametersParser(b, token); err != nil {
		t.Fatalf("keytest.AddParametersParser(b, token) err = %v, want nil", err)
	}
	internalCfg := b.Build()
	return config.New(&internalCfg, token)
}

func TestConfig2026RejectsUnregisteredAlgorithms(t *testing.T) {
	cfg := tinkconfig.Config2026()
	testCfg := mustNewKeytestConfig(t)
	token := internalapi.Token{}

	testParams, err := keytest.NewParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewParameters(keytest.VariantTink) err = %v, want nil", err)
	}
	testHandle, err := keyset.NewHandleFromParameters(testParams, testCfg)
	if err != nil {
		t.Fatalf("keyset.NewHandleFromParameters(%v, testCfg) err = %v, want nil", testParams, err)
	}
	testSerialized, err := protokeysetformat.Serialize(testHandle, testCfg, insecuresecretdataaccess.Token{})
	if err != nil {
		t.Fatalf("protokeysetformat.Serialize(testHandle, testCfg, token) err = %v, want nil", err)
	}
	testParamsSer, err := testCfg.SerializeParameters(testParams, token)
	if err != nil {
		t.Fatalf("testCfg.SerializeParameters(%v, token) err = %v, want nil", testParams, err)
	}
	primaryEntry, err := testHandle.Primary()
	if err != nil {
		t.Fatalf("testHandle.Primary() err = %v, want nil", err)
	}
	testKey := primaryEntry.ToUnmonitoredEntry(token).Key()

	if _, err := keyset.NewHandleFromParameters(testParams, cfg); err == nil {
		t.Errorf("keyset.NewHandleFromParameters(%v, tinkconfig.Config2026()) err = nil, want error", testParams)
	}
	if _, err := protokeysetformat.Serialize(testHandle, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Serialize(testHandle, tinkconfig.Config2026(), token) err = nil, want error")
	}
	if _, err := protokeysetformat.Parse(testSerialized, cfg, insecuresecretdataaccess.Token{}); err == nil {
		t.Errorf("protokeysetformat.Parse(testSerialized, tinkconfig.Config2026(), token) err = nil, want error")
	}
	if got, err := cfg.SerializeParameters(testParams, token); err == nil {
		t.Errorf("cfg.SerializeParameters(%v, token) = (%v, nil), want error", testParams, got)
	}
	if got, err := cfg.ParseParameters(testParamsSer, token); err == nil {
		t.Errorf("cfg.ParseParameters(%v, token) = (%v, nil), want error", testParamsSer, got)
	}
	for _, primType := range []reflect.Type{
		reflect.TypeFor[tink.AEAD](),
		reflect.TypeFor[tink.DeterministicAEAD](),
		reflect.TypeFor[tink.HybridEncrypt](),
		reflect.TypeFor[tink.HybridDecrypt](),
		reflect.TypeFor[jwt.MAC](),
		reflect.TypeFor[jwt.Signer](),
		reflect.TypeFor[jwt.Verifier](),
		reflect.TypeFor[tink.MAC](),
		reflect.TypeFor[prf.PRF](),
		reflect.TypeFor[tink.Signer](),
		reflect.TypeFor[tink.Verifier](),
		reflect.TypeFor[tink.StreamingAEAD](),
	} {
		if got, err := cfg.PrimitiveFromKey(testKey, primType, token); err == nil {
			t.Errorf("cfg.PrimitiveFromKey(%v, %v, token) = (%v, nil), want error", testKey, primType, got)
		}
	}
	if got, err := keyderivation.NewWithConfig(testHandle, cfg); err == nil {
		t.Errorf("keyderivation.NewWithConfig(testHandle, tinkconfig.Config2026()) = (%v, nil), want error", got)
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
			results[i] = tinkconfig.Config2026()
		}()
	}
	close(start)
	wg.Wait()

	want := results[0]
	if want == nil {
		t.Fatal("tinkconfig.Config2026() = nil, want non-nil")
	}
	for i, got := range results[1:] {
		if got != want {
			t.Errorf("worker %d: tinkconfig.Config2026() = %p, want %p", i+1, got, want)
		}
	}
}
