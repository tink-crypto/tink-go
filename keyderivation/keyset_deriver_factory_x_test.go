// Copyright 2022 Google LLC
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

package keyderivation_test

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"
	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/aead/aesgcm"
	"github.com/tink-crypto/tink-go/v2/aead/xchacha20poly1305"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyderivation"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/prf"
	"github.com/tink-crypto/tink-go/v2/subtle/random"
	prfderpb "github.com/tink-crypto/tink-go/v2/proto/prf_based_deriver_go_proto"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func mustCreateAESGCMParameters(t *testing.T, keySizeInBytes int, variant aesgcm.Variant) *aesgcm.Parameters {
	t.Helper()
	params, err := aesgcm.NewParameters(aesgcm.ParametersOpts{
		KeySizeInBytes: keySizeInBytes,
		IVSizeInBytes:  12,
		TagSizeInBytes: 16,
		Variant:        variant,
	})
	if err != nil {
		t.Fatalf("aesgcm.NewParameters() err = %v, want nil", err)
	}
	return params
}

func mustCreateXChaCha20Poly1305Parameters(t *testing.T, variant xchacha20poly1305.Variant) *xchacha20poly1305.Parameters {
	t.Helper()
	params, err := xchacha20poly1305.NewParameters(variant)
	if err != nil {
		t.Fatalf("xchacha20poly1305.NewParameters() err = %v, want nil", err)
	}
	return params
}

func TestWrappedKeysetDeriver(t *testing.T) {
	// Construct deriving keyset handle containing one key.
	aes128GCMKeyFormat, err := proto.Marshal(&prfderpb.PrfBasedDeriverKeyFormat{
		PrfKeyTemplate: prf.HKDFSHA256PRFKeyTemplate(),
		Params: &prfderpb.PrfBasedDeriverParams{
			DerivedKeyTemplate: aead.AES128GCMKeyTemplate(),
		},
	})
	if err != nil {
		t.Fatalf("proto.Marshal() err = %v, want nil", err)
	}
	singleKeyHandle, err := keyset.NewHandle(&tinkpb.KeyTemplate{
		TypeUrl:          "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey",
		OutputPrefixType: tinkpb.OutputPrefixType_TINK,
		Value:            aes128GCMKeyFormat,
	})
	if err != nil {
		t.Fatalf("keyset.NewHandle() err = %v, want nil", err)
	}

	// Construct deriving keyset handle containing three keys.
	aes256GCMKeyNoPrefixFormat, err := proto.Marshal(&prfderpb.PrfBasedDeriverKeyFormat{
		PrfKeyTemplate: prf.HKDFSHA256PRFKeyTemplate(),
		Params: &prfderpb.PrfBasedDeriverParams{
			DerivedKeyTemplate: aead.AES256GCMNoPrefixKeyTemplate(),
		},
	})
	if err != nil {
		t.Fatalf("proto.Marshal() err = %v, want nil", err)
	}
	xChaChaKeyFormat, err := proto.Marshal(&prfderpb.PrfBasedDeriverKeyFormat{
		PrfKeyTemplate: prf.HKDFSHA256PRFKeyTemplate(),
		Params: &prfderpb.PrfBasedDeriverParams{
			DerivedKeyTemplate: aead.XChaCha20Poly1305KeyTemplate(),
		},
	})
	if err != nil {
		t.Fatalf("proto.Marshal(xChaChaKeyFormat) err = %v, want nil", err)
	}
	xChaChaKeyCrunchyFormat, err := proto.Marshal(&prfderpb.PrfBasedDeriverKeyFormat{
		PrfKeyTemplate: prf.HKDFSHA256PRFKeyTemplate(),
		Params: &prfderpb.PrfBasedDeriverParams{
			DerivedKeyTemplate: &tinkpb.KeyTemplate{
				TypeUrl:          "type.googleapis.com/google.crypto.tink.XChaCha20Poly1305Key",
				OutputPrefixType: tinkpb.OutputPrefixType_CRUNCHY,
			},
		},
	})
	if err != nil {
		t.Fatalf("proto.Marshal(xChaChaKeyCrunchyFormat) err = %v, want nil", err)
	}
	aes256GCMKeyFormat, err := proto.Marshal(&prfderpb.PrfBasedDeriverKeyFormat{
		PrfKeyTemplate: prf.HKDFSHA256PRFKeyTemplate(),
		Params: &prfderpb.PrfBasedDeriverParams{
			DerivedKeyTemplate: aead.AES256GCMKeyTemplate(),
		},
	})
	if err != nil {
		t.Fatalf("proto.Marshal(aes256GCMKeyFormat) err = %v, want nil", err)
	}
	manager := keyset.NewManager()
	aes128GCMKeyID, err := manager.Add(&tinkpb.KeyTemplate{
		TypeUrl:          "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey",
		OutputPrefixType: tinkpb.OutputPrefixType_RAW,
		Value:            aes256GCMKeyNoPrefixFormat,
	})
	if err != nil {
		t.Fatalf("manager.Add(aes256GCMKeyNoPrefixFormat) err = %v, want nil", err)
	}
	if err := manager.SetPrimary(aes128GCMKeyID); err != nil {
		t.Fatalf("manager.SetPrimary() err = %v, want nil", err)
	}
	if _, err := manager.Add(&tinkpb.KeyTemplate{
		TypeUrl:          "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey",
		OutputPrefixType: tinkpb.OutputPrefixType_TINK,
		Value:            xChaChaKeyFormat,
	}); err != nil {
		t.Fatalf("manager.Add(xChaChaTemplate) err = %v, want nil", err)
	}
	if _, err := manager.Add(&tinkpb.KeyTemplate{
		TypeUrl:          "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey",
		OutputPrefixType: tinkpb.OutputPrefixType_TINK,
		Value:            aes256GCMKeyFormat,
	}); err != nil {
		t.Fatalf("manager.Add(aes256GCMKeyFormat) err = %v, want nil", err)
	}
	if _, err := manager.Add(&tinkpb.KeyTemplate{
		TypeUrl:          "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey",
		OutputPrefixType: tinkpb.OutputPrefixType_CRUNCHY,
		Value:            xChaChaKeyCrunchyFormat,
	}); err != nil {
		t.Fatalf("manager.Add(xChaChaKeyCrunchyFormat) err = %v, want nil", err)
	}
	multipleKeysHandle, err := manager.Handle()
	if err != nil {
		t.Fatalf("manager.Handle() err = %v, want nil", err)
	}
	if got, want := multipleKeysHandle.Len(), 4; got != want {
		t.Fatalf("len(multipleKeysHandle) = %d, want %d", got, want)
	}

	for _, test := range []struct {
		name           string
		handle         *keyset.Handle
		wantParameters []key.Parameters
	}{
		{
			name:   "single key",
			handle: singleKeyHandle,
			wantParameters: []key.Parameters{
				mustCreateAESGCMParameters(t, 16, aesgcm.VariantTink),
			},
		},
		{
			name:   "multiple keys",
			handle: multipleKeysHandle,
			wantParameters: []key.Parameters{
				mustCreateAESGCMParameters(t, 32, aesgcm.VariantNoPrefix),
				mustCreateXChaCha20Poly1305Parameters(t, xchacha20poly1305.VariantTink),
				mustCreateAESGCMParameters(t, 32, aesgcm.VariantTink),
				mustCreateXChaCha20Poly1305Parameters(t, xchacha20poly1305.VariantCrunchy),
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Derive keyset handle.
			kd, err := keyderivation.New(test.handle)
			if err != nil {
				t.Fatalf("keyderivation.New() err = %v, want nil", err)
			}
			derivedHandle, err := kd.DeriveKeyset([]byte("salt"))
			if err != nil {
				t.Fatalf("DeriveKeyset() err = %v, want nil", err)
			}

			// Verify number of derived keys = number of deriving keys.
			if derivedHandle.Len() != test.handle.Len() {
				t.Errorf("number of derived keys = %d, want %d", derivedHandle.Len(), test.handle.Len())
			}
			if derivedHandle.Len() != len(test.wantParameters) {
				t.Fatalf("number of derived keys = %d, want %d", derivedHandle.Len(), len(test.wantParameters))
			}

			// Verify derived keys.
			hasPrimaryKey := false
			for i := 0; i < derivedHandle.Len(); i++ {
				derivedEntry, err := derivedHandle.Entry(i)
				if err != nil {
					t.Fatalf("derivedHandle.Entry(%d) err = %v, want nil", i, err)
				}
				derivingEntry, err := test.handle.Entry(i)
				if err != nil {
					t.Fatalf("test.handle.Entry(%d) err = %v, want nil", i, err)
				}
				if got, want := derivedEntry.KeyID(), derivingEntry.KeyID(); got != want {
					t.Errorf("derivedHandle.Entry(%d).KeyID() = %d, want %d", i, got, want)
				}
				if got, want := derivedEntry.Key().Parameters(), test.wantParameters[i]; !got.Equal(want) {
					t.Errorf("derivedHandle.Entry(%d).Key().Parameters() = %v, want %v", i, got, want)
				}
				if got, want := derivedEntry.KeyStatus(), derivingEntry.KeyStatus(); got != want {
					t.Errorf("derivedHandle.Entry(%d).KeyStatus() = %s, want %s", i, got, want)
				}
				if derivedEntry.IsPrimary() {
					hasPrimaryKey = true
				}
			}
			if !hasPrimaryKey {
				t.Errorf("kd.DeriveKeyset() did not produce a primary key")
			}

			// Verify derived keyset handle works for AEAD.
			pt := random.GetRandomBytes(16)
			ad := random.GetRandomBytes(4)
			a, err := aead.New(derivedHandle)
			if err != nil {
				t.Fatalf("aead.New() err = %v, want nil", err)
			}
			ct, err := a.Encrypt(pt, ad)
			if err != nil {
				t.Fatalf("Encrypt() err = %v, want nil", err)
			}
			gotPT, err := a.Decrypt(ct, ad)
			if err != nil {
				t.Fatalf("Decrypt() err = %v, want nil", err)
			}
			if !bytes.Equal(gotPT, pt) {
				t.Errorf("Decrypt() = %v, want %v", gotPT, pt)
			}
		})
	}
}

func TestNewRejectsNilKeysetHandle(t *testing.T) {
	if _, err := keyderivation.New(nil); err == nil {
		t.Error("keyderivation.New() err = nil, want non-nil")
	}
}

func TestNewRejectsIncorrectKey(t *testing.T) {
	kh, err := keyset.NewHandle(aead.AES128GCMKeyTemplate())
	if err != nil {
		t.Fatalf("keyset.NewHandle() err = %v, want nil", err)
	}
	if _, err := keyderivation.New(kh); err == nil {
		t.Error("keyderivation.New() err = nil, want non-nil")
	}
}
