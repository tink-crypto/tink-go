// Copyright 2019 Google LLC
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

package aead_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"google.golang.org/protobuf/proto"
	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/testing/fakekms"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func TestKMSEnvelopeWorksWithTinkKeyTemplatesAsDekTemplate(t *testing.T) {
	keyURI := "fake-kms://CM2b3_MDElQKSAowdHlwZS5nb29nbGVhcGlzLmNvbS9nb29nbGUuY3J5cHRvLnRpbmsuQWVzR2NtS2V5EhIaEIK75t5L-adlUwVhWvRuWUwYARABGM2b3_MDIAE"
	kekAEAD, err := fakekms.NewAEAD(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEAD(keyURI) err = %q, want nil", err)
	}
	kekAEADWithContext, err := fakekms.NewAEADWithContext(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(keyURI) err = %q, want nil", err)
	}
	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")
	invalidAssociatedData := []byte("invalidAssociatedData")

	var kmsEnvelopeAeadDekTestCases = []struct {
		name        string
		dekTemplate *tinkpb.KeyTemplate
	}{
		{
			name:        "AES128_GCM",
			dekTemplate: aead.AES128GCMKeyTemplate(),
		}, {
			name:        "AES256_GCM",
			dekTemplate: aead.AES256GCMKeyTemplate(),
		}, {
			name:        "AES256_GCM_NO_PREFIX",
			dekTemplate: aead.AES256GCMNoPrefixKeyTemplate(),
		}, {
			name:        "AES128_GCM_SIV",
			dekTemplate: aead.AES128GCMSIVKeyTemplate(),
		}, {
			name:        "AES256_GCM_SIV",
			dekTemplate: aead.AES256GCMSIVKeyTemplate(),
		}, {
			name:        "AES256_GCM_SIV_NO_PREFIX",
			dekTemplate: aead.AES256GCMSIVNoPrefixKeyTemplate(),
		}, {
			name:        "AES128_CTR_HMAC_SHA256",
			dekTemplate: aead.AES128CTRHMACSHA256KeyTemplate(),
		}, {
			name:        "AES256_CTR_HMAC_SHA256",
			dekTemplate: aead.AES256CTRHMACSHA256KeyTemplate(),
		}, {
			name:        "CHACHA20_POLY1305",
			dekTemplate: aead.ChaCha20Poly1305KeyTemplate(),
		}, {
			name:        "XCHACHA20_POLY1305",
			dekTemplate: aead.XChaCha20Poly1305KeyTemplate(),
		},
	}
	for _, tc := range kmsEnvelopeAeadDekTestCases {
		t.Run(tc.name, func(t *testing.T) {
			a := aead.NewKMSEnvelopeAEAD2(tc.dekTemplate, kekAEAD)
			ciphertext, err := a.Encrypt(plaintext, associatedData)
			if err != nil {
				t.Fatalf("a.Encrypt(plaintext, associatedData) err = %q, want nil", err)
			}
			gotPlaintext, err := a.Decrypt(ciphertext, associatedData)
			if err != nil {
				t.Fatalf("a.Decrypt(ciphertext, associatedData) err = %q, want nil", err)
			}
			if !bytes.Equal(gotPlaintext, plaintext) {
				t.Fatalf("got plaintext %q, want %q", gotPlaintext, plaintext)
			}
			if _, err = a.Decrypt(ciphertext, invalidAssociatedData); err == nil {
				t.Error("a.Decrypt(ciphertext, invalidAssociatedData) err = nil, want error")
			}

			ctx := context.Background()
			r, err := aead.NewKMSEnvelopeAEADWithContext(tc.dekTemplate, kekAEADWithContext)
			if err != nil {
				t.Error("a.DecryptWithContext(ctx, ciphertext, invalidAssociatedData) err = nil, want error")
			}
			ciphertext2, err := r.EncryptWithContext(ctx, plaintext, associatedData)
			if err != nil {
				t.Fatalf("a.EncryptWithContext(ctx, plaintext, associatedData) err = %q, want nil", err)
			}
			gotPlaintext2, err := r.DecryptWithContext(ctx, ciphertext2, associatedData)
			if err != nil {
				t.Fatalf("a.DecryptWithContext(ctx, ciphertext2, associatedData) err = %q, want nil", err)
			}
			if !bytes.Equal(gotPlaintext2, plaintext) {
				t.Fatalf("got plaintext %q, want %q", gotPlaintext, plaintext)
			}
			if _, err = r.DecryptWithContext(ctx, ciphertext2, invalidAssociatedData); err == nil {
				t.Error("a.DecryptWithContext(ctx, ciphertext2, invalidAssociatedData) err = nil, want error")
			}

			// check that DecryptWithContext is compatible with Decrypt
			gotPlaintext3, err := r.DecryptWithContext(ctx, ciphertext, associatedData)
			if err != nil {
				t.Fatalf("r.DecryptWithContext(ctx, ciphertext, associatedData) err = %q, want nil", err)
			}
			if !bytes.Equal(gotPlaintext3, plaintext) {
				t.Fatalf("got plaintext %q, want %q", gotPlaintext3, plaintext)
			}
			gotPlaintext4, err := a.Decrypt(ciphertext2, associatedData)
			if err != nil {
				t.Fatalf("a.Decrypt(ciphertext2, associatedData) err = %q, want nil", err)
			}
			if !bytes.Equal(gotPlaintext4, plaintext) {
				t.Fatalf("got plaintext %q, want %q", gotPlaintext4, plaintext)
			}
		})
	}
}

func TestKMSEnvelopeDecryptTestVector(t *testing.T) {
	keyURI := "fake-kms://CM2b3_MDElQKSAowdHlwZS5nb29nbGVhcGlzLmNvbS9nb29nbGUuY3J5cHRvLnRpbmsuQWVzR2NtS2V5EhIaEIK75t5L-adlUwVhWvRuWUwYARABGM2b3_MDIAE"
	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")

	kekAEAD, err := fakekms.NewAEAD(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEAD(%q) err = %v, want nil", keyURI, err)
	}
	kekAEADWithContext, err := fakekms.NewAEADWithContext(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(%q) err = %v, want nil", keyURI, err)
	}

	// Generated by encrypting []byte("plaintext") with []byte("associatedData")
	// using KMSEnvelopeAEAD with each supported DEK key type.
	testCases := []struct {
		name          string
		dekTemplate   *tinkpb.KeyTemplate
		ciphertextHex string
	}{
		{
			name:          "AES256_GCM",
			dekTemplate:   aead.AES256GCMKeyTemplate(),
			ciphertextHex: "00000043013e77cdcd3ac4f38c7312f97a9b8c6e2b7b481ce3540006d24abb658938b52d6474c5fa569212c023e06229c0335f414244a32748778baed5e24a55b12b82920d1f06f17ef8a86eee808d2c9d2026fb45371cf60696eb77790524642c5f067a529793c251b068f8",
		},
		{
			name:          "AES256_GCM_SIV",
			dekTemplate:   aead.AES256GCMSIVKeyTemplate(),
			ciphertextHex: "00000043013e77cdcd6dbc73d96d1a718a5cebfe11af0dd432f63e897559fdc8315a5b4ab47967af44ed0e4ddcd4af53fc25b2ce8dcbfe1462ab35b1abe0ef5b9a57b3aaf347311f618b4a0623f4ae1302b297f68fcdc3b96de24c44550e924f414e05bbcd8fe99c1a4eb6b1",
		},
		{
			name:          "AES256_CTR_HMAC_SHA256",
			dekTemplate:   aead.AES256CTRHMACSHA256KeyTemplate(),
			ciphertextHex: "00000073013e77cdcd7758393cbcde238f9f87c9a2ceed271caa0c10c134c1165018f03ea143f3f39a852a6857d74e03f22f1c7e907ece917767d8be479a5653edb085744d83c7f7c95fa473ab74d5e1efcd99c7acff6cecaa23d627c9dbd1f1a082e9bf7d3c339bba2c354bc60a101331aa941a53d0f196c9c9e550c01fe6c478ba0c3a3df9c26cfcd493f57217f15782b3edf96a071312df4d63dc9b4ab580d31434c6b223a7bfc21e9eeb4edef44a",
		},
		{
			name:          "CHACHA20_POLY1305",
			dekTemplate:   aead.ChaCha20Poly1305KeyTemplate(),
			ciphertextHex: "00000043013e77cdcdd5739fa5714704266675172bdd651b3610d3cefca5324e0eaa95051f4fc9a56ff3199ce52cbe11b2e6bf1b2fbb364bb7eeac61441ff82e383d2da9b200be01412d20538dcfbc7443c4faa44f250efb3b17e31604da50a57835b2ff9cad1e4716cb0b23",
		},
		{
			name:          "XCHACHA20_POLY1305",
			dekTemplate:   aead.XChaCha20Poly1305KeyTemplate(),
			ciphertextHex: "00000043013e77cdcd05e6714a3f2c21acd85a79b6e099679f2770c15d4099f40ae03b5d21099e61d16e7f230f4e8e63bc963dfa862eefe506d6ed88550c4fb9723e7fbb77360571a1af2d9909d926c8cc644c31d729c49a4e611b195ddd8c914a987f6b9973c08dfebbd2e1c73e707ce022c1b1fb298c2d",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ciphertext, err := hex.DecodeString(tc.ciphertextHex)
			if err != nil {
				t.Fatalf("hex.DecodeString(%q) for %s err = %v, want nil", tc.ciphertextHex, tc.name, err)
			}

			// With NewKMSEnvelopeAEAD2.
			a := aead.NewKMSEnvelopeAEAD2(tc.dekTemplate, kekAEAD)
			gotPlaintext, err := a.Decrypt(ciphertext, associatedData)
			if err != nil {
				t.Fatalf("a.Decrypt(%x, %q) for %s err = %v, want nil", ciphertext, associatedData, tc.name, err)
			}
			if !bytes.Equal(gotPlaintext, plaintext) {
				t.Errorf("a.Decrypt(%x, %q) for %s = %q, want %q", ciphertext, associatedData, tc.name, gotPlaintext, plaintext)
			}

			// With NewKMSEnvelopeAEADWithContext.
			r, err := aead.NewKMSEnvelopeAEADWithContext(tc.dekTemplate, kekAEADWithContext)
			if err != nil {
				t.Fatalf("aead.NewKMSEnvelopeAEADWithContext(%s) err = %v, want nil", tc.name, err)
			}
			gotPlaintext2, err := r.DecryptWithContext(t.Context(), ciphertext, associatedData)
			if err != nil {
				t.Fatalf("r.DecryptWithContext(ctx, %x, %q) for %s err = %v, want nil", ciphertext, associatedData, tc.name, err)
			}
			if !bytes.Equal(gotPlaintext2, plaintext) {
				t.Errorf("r.DecryptWithContext(ctx, %x, %q) for %s = %q, want %q", ciphertext, associatedData, tc.name, gotPlaintext2, plaintext)
			}
		})
	}
}

func TestKMSEnvelopeWithKmsEnvelopeKeyTemplatesAsDekTemplate_fails(t *testing.T) {
	keyURI := "fake-kms://CM2b3_MDElQKSAowdHlwZS5nb29nbGVhcGlzLmNvbS9nb29nbGUuY3J5cHRvLnRpbmsuQWVzR2NtS2V5EhIaEIK75t5L-adlUwVhWvRuWUwYARABGM2b3_MDIAE"
	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")
	// Use a KmsEnvelopeAeadKeyTemplate as DEK template.
	envelopeDEKTemplate, err := aead.CreateKMSEnvelopeAEADKeyTemplate(keyURI, aead.AES128GCMKeyTemplate())
	if err != nil {
		t.Fatalf("aead.CreateKMSEnvelopAEADKeyTemplate() err = %q, want nil", err)
	}

	// NewKMSEnvelopeAEAD2 can't return an error. But it always fails when calling Encrypt.
	kekAEAD, err := fakekms.NewAEAD(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEAD(keyURI) err = %q, want nil", err)
	}
	a := aead.NewKMSEnvelopeAEAD2(envelopeDEKTemplate, kekAEAD)
	_, err = a.Encrypt(plaintext, associatedData)
	if err == nil {
		t.Error("a.Encrypt(plaintext, associatedData) err = nil, want error")
	}

	// NewKMSEnvelopeAEADWithContext returns an error.
	kekAEADWithContext, err := fakekms.NewAEADWithContext(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(keyURI) err = %q, want nil", err)
	}
	_, err = aead.NewKMSEnvelopeAEADWithContext(envelopeDEKTemplate, kekAEADWithContext)
	if err == nil {
		t.Error("NewKMSEnvelopeAEADWithContext() err = nil, want error")
	}
}

func TestKMSEnvelopeShortCiphertext(t *testing.T) {
	keyURI := "fake-kms://CM2b3_MDElQKSAowdHlwZS5nb29nbGVhcGlzLmNvbS9nb29nbGUuY3J5cHRvLnRpbmsuQWVzR2NtS2V5EhIaEIK75t5L-adlUwVhWvRuWUwYARABGM2b3_MDIAE"

	// with NewKMSEnvelopeAEAD2.
	kekAEAD, err := fakekms.NewAEAD(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEAD(keyURI) err = %q, want nil", err)
	}
	a := aead.NewKMSEnvelopeAEAD2(aead.AES256GCMKeyTemplate(), kekAEAD)
	if _, err = a.Decrypt([]byte{1}, nil); err == nil {
		t.Error("a.Decrypt([]byte{1}, nil) err = nil, want error")
	}

	// with NewKMSEnvelopeAEADWithContext.
	kekAEADWithContext, err := fakekms.NewAEADWithContext(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(keyURI) err = %q, want nil", err)
	}
	r, err := aead.NewKMSEnvelopeAEADWithContext(aead.AES256GCMKeyTemplate(), kekAEADWithContext)
	if err != nil {
		t.Fatalf("fakekms.NewKMSEnvelopeAEADWithContext() err = %q, want nil", err)
	}
	if _, err = r.DecryptWithContext(context.Background(), []byte{1}, nil); err == nil {
		t.Error("a.DecryptWithContext([]byte{1}, nil) err = nil, want error")
	}
}

func TestKMSEnvelopeDecryptHugeEncryptedDek(t *testing.T) {
	keyURI := "fake-kms://CM2b3_MDElQKSAowdHlwZS5nb29nbGVhcGlzLmNvbS9nb29nbGUuY3J5cHRvLnRpbmsuQWVzR2NtS2V5EhIaEIK75t5L-adlUwVhWvRuWUwYARABGM2b3_MDIAE"
	// A ciphertext with a huge encrypted DEK length
	ciphertext := []byte{0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88}

	// with NewKMSEnvelopeAEAD2.
	kekAEAD, err := fakekms.NewAEAD(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEAD(keyURI) err = %q, want nil", err)
	}
	a := aead.NewKMSEnvelopeAEAD2(aead.AES256GCMKeyTemplate(), kekAEAD)

	if _, err = a.Decrypt(ciphertext, nil); err == nil {
		t.Error("a.Decrypt([]byte{1}, nil) err = nil, want error")
	}

	// with NewKMSEnvelopeAEADWithContext.
	ctx := context.Background()
	kekAEADWithContext, err := fakekms.NewAEADWithContext(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(keyURI) err = %q, want nil", err)
	}
	r, err := aead.NewKMSEnvelopeAEADWithContext(aead.AES256GCMKeyTemplate(), kekAEADWithContext)
	if err != nil {
		t.Fatalf("fakekms.NewKMSEnvelopeAEADWithContext() err = %q, want nil", err)
	}
	if _, err = r.DecryptWithContext(ctx, ciphertext, nil); err == nil {
		t.Error("a.Decrypt([]byte{1}, nil) err = nil, want error")
	}
}

type invalidAEAD struct {
}

func (a *invalidAEAD) Encrypt(plaintext, associatedData []byte) ([]byte, error) {
	return []byte{}, nil
}

func (a *invalidAEAD) Decrypt(ciphertext, associatedData []byte) ([]byte, error) {
	return []byte{}, nil
}

func TestKMSEnvelopeEncryptWithInvalidAEADFails(t *testing.T) {
	invalidKEKAEAD := &invalidAEAD{}
	envAEADWithInvalidKEK := aead.NewKMSEnvelopeAEAD2(aead.AES256GCMKeyTemplate(), invalidKEKAEAD)

	if _, err := envAEADWithInvalidKEK.Encrypt([]byte("plaintext"), []byte("associatedData")); err == nil {
		t.Error("envAEADWithInvalidKEK.Encrypt(plaintext, associatedData) err = nil, want error")
	}
}

type fixedDEKAEAD struct {
	dek []byte
}

func (a *fixedDEKAEAD) Encrypt(plaintext, associatedData []byte) ([]byte, error) {
	return []byte("encrypted-dek"), nil
}

func (a *fixedDEKAEAD) Decrypt(ciphertext, associatedData []byte) ([]byte, error) {
	return a.dek, nil
}

func TestKMSEnvelopeDecryptWithInvalidDEKFails(t *testing.T) {
	// Valid envelope framing: 4-byte length (4), 4-byte encrypted DEK, 4-byte payload.
	ciphertext := []byte{0, 0, 0, 4, 1, 2, 3, 4, 5, 6, 7, 8}
	associatedData := []byte("associatedData")

	testCases := []struct {
		name string
		dek  []byte
	}{
		{name: "nil_dek", dek: nil},
		{name: "empty_dek", dek: []byte{}},
		{name: "corrupted_dek", dek: []byte("corrupted-dek")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			a := aead.NewKMSEnvelopeAEAD2(aead.AES256GCMKeyTemplate(), &fixedDEKAEAD{dek: tc.dek})
			if _, err := a.Decrypt(ciphertext, associatedData); err == nil {
				t.Errorf("a.Decrypt(%x, %q) with DEK %s (%x) err = nil, want error", ciphertext, associatedData, tc.name, tc.dek)
			}
		})
	}
}

func TestKMSEnvelopeEncryptZeroValueFails(t *testing.T) {
	a := &aead.KMSEnvelopeAEAD{}
	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")
	if _, err := a.Encrypt(plaintext, associatedData); err == nil {
		t.Errorf("(&aead.KMSEnvelopeAEAD{}).Encrypt(%q, %q) err = nil, want error", plaintext, associatedData)
	}
}

func TestKMSEnvelopeWithUnknownPrefixDEKTemplate(t *testing.T) {
	keyURI := "fake-kms://CM2b3_MDElQKSAowdHlwZS5nb29nbGVhcGlzLmNvbS9nb29nbGUuY3J5cHRvLnRpbmsuQWVzR2NtS2V5EhIaEIK75t5L-adlUwVhWvRuWUwYARABGM2b3_MDIAE"
	kekAEAD, err := fakekms.NewAEAD(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEAD(%q) err = %v, want nil", keyURI, err)
	}
	kekAEADWithContext, err := fakekms.NewAEADWithContext(keyURI)
	if err != nil {
		t.Fatalf("fakekms.NewAEADWithContext(%q) err = %v, want nil", keyURI, err)
	}
	plaintext := []byte("plaintext")
	associatedData := []byte("associatedData")

	testCases := []struct {
		name        string
		dekTemplate *tinkpb.KeyTemplate
	}{
		{name: "AES256_GCM", dekTemplate: aead.AES256GCMKeyTemplate()},
		{name: "AES256_CTR_HMAC_SHA256", dekTemplate: aead.AES256CTRHMACSHA256KeyTemplate()},
		{name: "CHACHA20_POLY1305", dekTemplate: aead.ChaCha20Poly1305KeyTemplate()},
		{name: "XCHACHA20_POLY1305", dekTemplate: aead.XChaCha20Poly1305KeyTemplate()},
		{name: "AES256_GCM_SIV", dekTemplate: aead.AES256GCMSIVKeyTemplate()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			dekTemplate := proto.CloneOf(tc.dekTemplate)
			dekTemplate.OutputPrefixType = tinkpb.OutputPrefixType_UNKNOWN_PREFIX

			// With NewKMSEnvelopeAEAD2.
			a := aead.NewKMSEnvelopeAEAD2(dekTemplate, kekAEAD)
			ciphertext, err := a.Encrypt(plaintext, associatedData)
			if err != nil {
				t.Fatalf("a.Encrypt(%q, %q) with %s UNKNOWN_PREFIX DEK template err = %v, want nil", plaintext, associatedData, tc.name, err)
			}
			gotPlaintext, err := a.Decrypt(ciphertext, associatedData)
			if err != nil {
				t.Fatalf("a.Decrypt(%x, %q) with %s UNKNOWN_PREFIX DEK template err = %v, want nil", ciphertext, associatedData, tc.name, err)
			}
			if !bytes.Equal(gotPlaintext, plaintext) {
				t.Errorf("a.Decrypt(%x, %q) with %s UNKNOWN_PREFIX DEK template = %q, want %q", ciphertext, associatedData, tc.name, gotPlaintext, plaintext)
			}

			// With NewKMSEnvelopeAEADWithContext.
			r, err := aead.NewKMSEnvelopeAEADWithContext(dekTemplate, kekAEADWithContext)
			if err != nil {
				t.Fatalf("aead.NewKMSEnvelopeAEADWithContext(%s UNKNOWN_PREFIX) err = %v, want nil", tc.name, err)
			}
			ciphertext2, err := r.EncryptWithContext(t.Context(), plaintext, associatedData)
			if err != nil {
				t.Fatalf("r.EncryptWithContext(ctx, %q, %q) with %s UNKNOWN_PREFIX DEK template err = %v, want nil", plaintext, associatedData, tc.name, err)
			}
			gotPlaintext2, err := r.DecryptWithContext(t.Context(), ciphertext2, associatedData)
			if err != nil {
				t.Fatalf("r.DecryptWithContext(ctx, %x, %q) with %s UNKNOWN_PREFIX DEK template err = %v, want nil", ciphertext2, associatedData, tc.name, err)
			}
			if !bytes.Equal(gotPlaintext2, plaintext) {
				t.Errorf("r.DecryptWithContext(ctx, %x, %q) with %s UNKNOWN_PREFIX DEK template = %q, want %q", ciphertext2, associatedData, tc.name, gotPlaintext2, plaintext)
			}
		})
	}
}
