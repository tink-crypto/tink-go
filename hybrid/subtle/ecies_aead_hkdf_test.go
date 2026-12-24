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

package subtle_test

import (
	"bytes"
	"crypto/elliptic"
	"math/big"
	"runtime"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/hybrid"
	"github.com/tink-crypto/tink-go/v2/hybrid/ecies"
	internalecies "github.com/tink-crypto/tink-go/v2/hybrid/internal/ecies"
	"github.com/tink-crypto/tink-go/v2/hybrid/subtle"
	"github.com/tink-crypto/tink-go/v2/keyset"
)

func mustCreateAES128GCMTestDEM(t *testing.T) subtle.EciesAEADHKDFDEMHelper {
	t.Helper()
	params, err := aesgcm.NewParameters(aesgcm.ParametersOpts{
		KeySizeInBytes: 16,
		IVSizeInBytes:  12,
		TagSizeInBytes: 16,
		Variant:        aesgcm.VariantNoPrefix,
	})
	if err != nil {
		t.Fatalf("aesgcm.NewParameters() err = %v, want nil", err)
	}
	dem, err := internalecies.NewDEMHelper(params)
	if err != nil {
		t.Fatalf("internalecies.NewDEMHelper() err = %v, want nil", err)
	}
	return dem
}

func TestECIESEncryptDecryptRoundTrip(t *testing.T) {
	dem := mustCreateAES128GCMTestDEM(t)
	curves := []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()}
	pointFormats := []string{"UNCOMPRESSED", "COMPRESSED", "DO_NOT_USE_CRUNCHY_UNCOMPRESSED"}
	salts := [][]byte{nil, []byte("test-hkdf-salt")}

	for _, curve := range curves {
		priv, err := subtle.GenerateECDHKeyPair(curve)
		if err != nil {
			t.Fatalf("GenerateECDHKeyPair(%s) err = %v, want nil", curve.Params().Name, err)
		}
		for _, ptFormat := range pointFormats {
			for _, salt := range salts {
				enc, err := subtle.NewECIESAEADHKDFHybridEncrypt(&priv.PublicKey, salt, "SHA256", ptFormat, dem)
				if err != nil {
					t.Fatalf("NewECIESAEADHKDFHybridEncrypt(%s, %s) err = %v, want nil", curve.Params().Name, ptFormat, err)
				}
				dec, err := subtle.NewECIESAEADHKDFHybridDecrypt(priv, salt, "SHA256", ptFormat, dem)
				if err != nil {
					t.Fatalf("NewECIESAEADHKDFHybridDecrypt(%s, %s) err = %v, want nil", curve.Params().Name, ptFormat, err)
				}
				pt := []byte("plaintext message")
				ctx := []byte("context info")
				ct, err := enc.Encrypt(pt, ctx)
				if err != nil {
					t.Fatalf("Encrypt() err = %v, want nil", err)
				}
				got, err := dec.Decrypt(ct, ctx)
				if err != nil {
					t.Fatalf("Decrypt() err = %v, want nil", err)
				}
				if !bytes.Equal(got, pt) {
					t.Errorf("Decrypt() = %x, want %x", got, pt)
				}
			}
		}
	}
}

func TestECIESDecryptInvalidKEMHeaderNoLargeAllocation(t *testing.T) {
	dem := mustCreateAES128GCMTestDEM(t)
	priv, err := subtle.GenerateECDHKeyPair(elliptic.P256())
	if err != nil {
		t.Fatalf("GenerateECDHKeyPair() err = %v, want nil", err)
	}
	dec, err := subtle.NewECIESAEADHKDFHybridDecrypt(priv, []byte("salt"), "SHA256", "UNCOMPRESSED", dem)
	if err != nil {
		t.Fatalf("NewECIESAEADHKDFHybridDecrypt() err = %v, want nil", err)
	}

	const payloadSize = 16 << 20 // 16 MiB
	// Invalid uncompressed point prefix (0x00 instead of 0x04).
	badCT := make([]byte, 65+payloadSize)
	badCT[0] = 0x00

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := dec.Decrypt(badCT, nil); err == nil {
		t.Fatalf("Decrypt(badCT) err = nil, want error")
	}
	runtime.ReadMemStats(&after)

	allocated := after.TotalAlloc - before.TotalAlloc
	if allocated >= 1<<20 {
		t.Errorf("Decrypt(badCT) allocated %d bytes before rejecting invalid KEM header, want < 1 MiB", allocated)
	}
}

func TestECIESHighLevelDecryptInvalidKEMHeaderNoLargeAllocation(t *testing.T) {
	aes128GCMParams, err := aesgcm.NewParameters(aesgcm.ParametersOpts{
		KeySizeInBytes: 16,
		IVSizeInBytes:  12,
		TagSizeInBytes: 16,
		Variant:        aesgcm.VariantNoPrefix,
	})
	if err != nil {
		t.Fatalf("aesgcm.NewParameters() err = %v, want nil", err)
	}
	params, err := ecies.NewParameters(ecies.ParametersOpts{
		CurveType:            ecies.NISTP256,
		HashType:             ecies.SHA256,
		NISTCurvePointFormat: ecies.UncompressedPointFormat,
		DEMParameters:        aes128GCMParams,
		Variant:              ecies.VariantNoPrefix,
	})
	if err != nil {
		t.Fatalf("ecies.NewParameters() err = %v, want nil", err)
	}
	km := keyset.NewManager()
	keyID, err := km.AddNewKeyFromParameters(params)
	if err != nil {
		t.Fatalf("AddNewKeyFromParameters() err = %v, want nil", err)
	}
	if err := km.SetPrimary(keyID); err != nil {
		t.Fatalf("SetPrimary() err = %v, want nil", err)
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("Handle() err = %v, want nil", err)
	}
	dec, err := hybrid.NewHybridDecrypt(handle)
	if err != nil {
		t.Fatalf("hybrid.NewHybridDecrypt() err = %v, want nil", err)
	}

	const payloadSize = 16 << 20 // 16 MiB
	badCT := make([]byte, 65+payloadSize)
	badCT[0] = 0x00

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := dec.Decrypt(badCT, nil); err == nil {
		t.Fatalf("hybrid.HybridDecrypt.Decrypt(badCT) err = nil, want error")
	}
	runtime.ReadMemStats(&after)

	allocated := after.TotalAlloc - before.TotalAlloc
	if allocated >= 1<<20 {
		t.Errorf("hybrid.HybridDecrypt.Decrypt(badCT) allocated %d bytes before rejecting invalid KEM header, want < 1 MiB", allocated)
	}
}

func TestECIESKeyAndSaltImmutability(t *testing.T) {
	dem := mustCreateAES128GCMTestDEM(t)
	priv, err := subtle.GenerateECDHKeyPair(elliptic.P256())
	if err != nil {
		t.Fatalf("GenerateECDHKeyPair() err = %v, want nil", err)
	}
	pt := []byte("secret message")
	ctx := []byte("context")

	t.Run("encryptor salt mutation does not affect Encrypt", func(t *testing.T) {
		salt := []byte("original-hkdf-salt")
		enc, err := subtle.NewECIESAEADHKDFHybridEncrypt(&priv.PublicKey, salt, "SHA256", "UNCOMPRESSED", dem)
		if err != nil {
			t.Fatalf("NewECIESAEADHKDFHybridEncrypt() err = %v, want nil", err)
		}
		clear(salt)

		cleanDec, err := subtle.NewECIESAEADHKDFHybridDecrypt(priv, []byte("original-hkdf-salt"), "SHA256", "UNCOMPRESSED", dem)
		if err != nil {
			t.Fatalf("NewECIESAEADHKDFHybridDecrypt() err = %v, want nil", err)
		}
		ct, err := enc.Encrypt(pt, ctx)
		if err != nil {
			t.Fatalf("Encrypt() err = %v, want nil", err)
		}
		got, err := cleanDec.Decrypt(ct, ctx)
		if err != nil {
			t.Fatalf("cleanDec.Decrypt() err = %v, want nil", err)
		}
		if !bytes.Equal(got, pt) {
			t.Errorf("cleanDec.Decrypt() = %x, want %x", got, pt)
		}
	})

	t.Run("encryptor public key mutation does not affect Encrypt", func(t *testing.T) {
		pubCopy := &subtle.ECPublicKey{
			Curve: priv.PublicKey.Curve,
			Point: subtle.ECPoint{
				X: new(big.Int).Set(priv.PublicKey.Point.X),
				Y: new(big.Int).Set(priv.PublicKey.Point.Y),
			},
		}
		enc, err := subtle.NewECIESAEADHKDFHybridEncrypt(pubCopy, []byte("salt"), "SHA256", "UNCOMPRESSED", dem)
		if err != nil {
			t.Fatalf("NewECIESAEADHKDFHybridEncrypt() err = %v, want nil", err)
		}
		pubCopy.Point.X.SetInt64(0)
		pubCopy.Point.Y.SetInt64(0)
		pubCopy.Curve = nil

		cleanDec, err := subtle.NewECIESAEADHKDFHybridDecrypt(priv, []byte("salt"), "SHA256", "UNCOMPRESSED", dem)
		if err != nil {
			t.Fatalf("NewECIESAEADHKDFHybridDecrypt() err = %v, want nil", err)
		}
		ct, err := enc.Encrypt(pt, ctx)
		if err != nil {
			t.Fatalf("Encrypt() err = %v, want nil", err)
		}
		got, err := cleanDec.Decrypt(ct, ctx)
		if err != nil {
			t.Fatalf("cleanDec.Decrypt() err = %v, want nil", err)
		}
		if !bytes.Equal(got, pt) {
			t.Errorf("cleanDec.Decrypt() = %x, want %x", got, pt)
		}
	})

	t.Run("decryptor salt and private key mutation do not affect Decrypt", func(t *testing.T) {
		salt := []byte("original-hkdf-salt")
		privCopy := &subtle.ECPrivateKey{
			PublicKey: subtle.ECPublicKey{
				Curve: priv.PublicKey.Curve,
			},
			D: new(big.Int).Set(priv.D),
		}
		enc, err := subtle.NewECIESAEADHKDFHybridEncrypt(&priv.PublicKey, []byte("original-hkdf-salt"), "SHA256", "UNCOMPRESSED", dem)
		if err != nil {
			t.Fatalf("NewECIESAEADHKDFHybridEncrypt() err = %v, want nil", err)
		}
		dec, err := subtle.NewECIESAEADHKDFHybridDecrypt(privCopy, salt, "SHA256", "UNCOMPRESSED", dem)
		if err != nil {
			t.Fatalf("NewECIESAEADHKDFHybridDecrypt() err = %v, want nil", err)
		}

		clear(salt)
		privCopy.D.SetInt64(0)
		privCopy.PublicKey.Curve = nil

		ct, err := enc.Encrypt(pt, ctx)
		if err != nil {
			t.Fatalf("Encrypt() err = %v, want nil", err)
		}
		var got []byte
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Decrypt panicked after caller mutated inputs: %v", r)
				}
			}()
			got, err = dec.Decrypt(ct, ctx)
		}()
		if err != nil {
			t.Fatalf("dec.Decrypt() err = %v, want nil", err)
		}
		if !bytes.Equal(got, pt) {
			t.Errorf("dec.Decrypt() = %x, want %x", got, pt)
		}
	})
}

func TestECIESConcurrentCallerSaltMutationNoRace(t *testing.T) {
	dem := mustCreateAES128GCMTestDEM(t)
	priv, err := subtle.GenerateECDHKeyPair(elliptic.P256())
	if err != nil {
		t.Fatalf("GenerateECDHKeyPair() err = %v, want nil", err)
	}
	salt := []byte("concurrent-salt-value")
	enc, err := subtle.NewECIESAEADHKDFHybridEncrypt(&priv.PublicKey, salt, "SHA256", "UNCOMPRESSED", dem)
	if err != nil {
		t.Fatalf("NewECIESAEADHKDFHybridEncrypt() err = %v, want nil", err)
	}
	dec, err := subtle.NewECIESAEADHKDFHybridDecrypt(priv, salt, "SHA256", "UNCOMPRESSED", dem)
	if err != nil {
		t.Fatalf("NewECIESAEADHKDFHybridDecrypt() err = %v, want nil", err)
	}
	ct, err := enc.Encrypt([]byte("msg"), []byte("ctx"))
	if err != nil {
		t.Fatalf("Encrypt() err = %v, want nil", err)
	}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			salt[0] = byte(i)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			if _, err := enc.Encrypt([]byte("msg"), []byte("ctx")); err != nil {
				t.Errorf("Encrypt() err = %v, want nil", err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			if _, err := dec.Decrypt(ct, []byte("ctx")); err != nil {
				t.Errorf("Decrypt() err = %v, want nil", err)
			}
		}
	}()
	wg.Wait()
}

func TestECIESConstructorValidation(t *testing.T) {
	dem := mustCreateAES128GCMTestDEM(t)
	priv, err := subtle.GenerateECDHKeyPair(elliptic.P256())
	if err != nil {
		t.Fatalf("GenerateECDHKeyPair() err = %v, want nil", err)
	}
	n := elliptic.P256().Params().N

	encryptTests := []struct {
		name      string
		pub       *subtle.ECPublicKey
		hashAlg   string
		ptFormat  string
		demHelper subtle.EciesAEADHKDFDEMHelper
	}{
		{
			name:      "nil public key",
			pub:       nil,
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "nil curve",
			pub:       &subtle.ECPublicKey{Point: priv.PublicKey.Point},
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "nil point coordinates",
			pub:       &subtle.ECPublicKey{Curve: elliptic.P256()},
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name: "off-curve public point",
			pub: &subtle.ECPublicKey{
				Curve: elliptic.P256(),
				Point: subtle.ECPoint{X: big.NewInt(1), Y: big.NewInt(2)},
			},
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "invalid hash algorithm",
			pub:       &priv.PublicKey,
			hashAlg:   "INVALID_HASH",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "invalid point format",
			pub:       &priv.PublicKey,
			hashAlg:   "SHA256",
			ptFormat:  "INVALID_FORMAT",
			demHelper: dem,
		},
		{
			name:      "nil DEM helper",
			pub:       &priv.PublicKey,
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: nil,
		},
	}

	for _, tc := range encryptTests {
		t.Run("Encrypt/"+tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("NewECIESAEADHKDFHybridEncrypt panicked: %v", r)
				}
			}()
			if _, err := subtle.NewECIESAEADHKDFHybridEncrypt(tc.pub, nil, tc.hashAlg, tc.ptFormat, tc.demHelper); err == nil {
				t.Errorf("NewECIESAEADHKDFHybridEncrypt() err = nil, want error")
			}
		})
	}

	decryptTests := []struct {
		name      string
		priv      *subtle.ECPrivateKey
		hashAlg   string
		ptFormat  string
		demHelper subtle.EciesAEADHKDFDEMHelper
	}{
		{
			name:      "nil private key",
			priv:      nil,
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "nil curve",
			priv:      &subtle.ECPrivateKey{D: big.NewInt(1)},
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "nil scalar D",
			priv:      &subtle.ECPrivateKey{PublicKey: subtle.ECPublicKey{Curve: elliptic.P256()}},
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "zero scalar D",
			priv:      &subtle.ECPrivateKey{PublicKey: subtle.ECPublicKey{Curve: elliptic.P256()}, D: big.NewInt(0)},
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "negative scalar D",
			priv:      &subtle.ECPrivateKey{PublicKey: subtle.ECPublicKey{Curve: elliptic.P256()}, D: big.NewInt(-1)},
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "scalar D >= N",
			priv:      &subtle.ECPrivateKey{PublicKey: subtle.ECPublicKey{Curve: elliptic.P256()}, D: new(big.Int).Set(n)},
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "invalid hash algorithm",
			priv:      priv,
			hashAlg:   "INVALID_HASH",
			ptFormat:  "UNCOMPRESSED",
			demHelper: dem,
		},
		{
			name:      "invalid point format",
			priv:      priv,
			hashAlg:   "SHA256",
			ptFormat:  "INVALID_FORMAT",
			demHelper: dem,
		},
		{
			name:      "nil DEM helper",
			priv:      priv,
			hashAlg:   "SHA256",
			ptFormat:  "UNCOMPRESSED",
			demHelper: nil,
		},
	}

	for _, tc := range decryptTests {
		t.Run("Decrypt/"+tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("NewECIESAEADHKDFHybridDecrypt panicked: %v", r)
				}
			}()
			if _, err := subtle.NewECIESAEADHKDFHybridDecrypt(tc.priv, nil, tc.hashAlg, tc.ptFormat, tc.demHelper); err == nil {
				t.Errorf("NewECIESAEADHKDFHybridDecrypt() err = nil, want error")
			}
		})
	}
}

func TestECIESZeroValueAndNilReceivers(t *testing.T) {
	t.Run("nil encryptor", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Encrypt panicked: %v", r)
			}
		}()
		var enc *subtle.ECIESAEADHKDFHybridEncrypt
		if _, err := enc.Encrypt([]byte("msg"), nil); err == nil {
			t.Errorf("nil Encrypt() err = nil, want error")
		}
	})
	t.Run("zero-value encryptor", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Encrypt panicked: %v", r)
			}
		}()
		enc := &subtle.ECIESAEADHKDFHybridEncrypt{}
		if _, err := enc.Encrypt([]byte("msg"), nil); err == nil {
			t.Errorf("zero-value Encrypt() err = nil, want error")
		}
	})
	t.Run("nil decryptor", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Decrypt panicked: %v", r)
			}
		}()
		var dec *subtle.ECIESAEADHKDFHybridDecrypt
		if _, err := dec.Decrypt(make([]byte, 100), nil); err == nil {
			t.Errorf("nil Decrypt() err = nil, want error")
		}
	})
	t.Run("zero-value decryptor", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Decrypt panicked: %v", r)
			}
		}()
		dec := &subtle.ECIESAEADHKDFHybridDecrypt{}
		if _, err := dec.Decrypt(make([]byte, 100), nil); err == nil {
			t.Errorf("zero-value Decrypt() err = nil, want error")
		}
	})
}
