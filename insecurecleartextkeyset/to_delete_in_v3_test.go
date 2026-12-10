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

package insecurecleartextkeyset

import (
	"bytes"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"github.com/tink-crypto/tink-go/v2/internal/keytest"
	"github.com/tink-crypto/tink-go/v2/keyset"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

func mustCreateTestKeysetHandle(t *testing.T) *keyset.Handle {
	t.Helper()
	km := keyset.NewManager()
	p, err := keytest.NewParameters(keytest.VariantTink)
	if err != nil {
		t.Fatalf("keytest.NewParameters(keytest.VariantTink) err = %v, want nil", err)
	}
	keyID, err := km.AddNewKeyFromParameters(p)
	if err != nil {
		t.Fatalf("km.AddNewKeyFromParameters(%v) err = %v, want nil", p, err)
	}
	if err := km.SetPrimary(keyID); err != nil {
		t.Fatalf("km.SetPrimary(%d) err = %v, want nil", keyID, err)
	}
	handle, err := km.Handle()
	if err != nil {
		t.Fatalf("km.Handle() err = %v, want nil", err)
	}
	return handle
}

func TestLegacyKeysetHandle(t *testing.T) {
	handle := mustCreateTestKeysetHandle(t)
	ks := KeysetMaterial(handle)
	gotHandle1 := KeysetHandle(ks)
	if !cmp.Equal(gotHandle1, handle) {
		t.Errorf("KeysetHandle(ks) = %v, want %v", gotHandle1, handle)
	}
	serializedKeyset, err := proto.Marshal(ks)
	if err != nil {
		t.Fatalf("proto.Marshal() err = %v, want nil", err)
	}
	gotHandle2, err := Read(keyset.NewBinaryReader(bytes.NewBuffer(serializedKeyset)))
	if err != nil {
		t.Fatalf("Read() err = %v, want nil", err)
	}
	if !cmp.Equal(gotHandle2, handle) {
		t.Errorf("Read(keyset.NewBinaryReader(bytes.NewBuffer(serializedKeyset))) = %v, want %v", gotHandle2, handle)
	}
}

func TestLegacyKeysetHandleFailsWithInvalidKeyset(t *testing.T) {
	for _, tc := range []struct {
		name string
		ks   *tinkpb.Keyset
	}{
		{name: "nil_keyset", ks: nil},
		{name: "empty_keyset", ks: &tinkpb.Keyset{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := KeysetHandle(tc.ks); got != nil {
				t.Errorf("KeysetHandle(%v) = %v, want nil", tc.ks, got)
			}
		})
	}
}
