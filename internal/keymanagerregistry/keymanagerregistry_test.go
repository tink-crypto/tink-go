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

package keymanagerregistry_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"
	"github.com/tink-crypto/tink-go/v2/internal/keymanagerregistry"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

type stubKeyManager struct {
	typeURL string
}

var _ keymanagerregistry.KeyManager = (*stubKeyManager)(nil)

func (m *stubKeyManager) Primitive([]byte) (any, error) {
	return nil, errors.New("not implemented")
}

func (m *stubKeyManager) NewKey([]byte) (proto.Message, error) {
	return nil, errors.New("not implemented")
}

func (m *stubKeyManager) DoesSupport(typeURL string) bool {
	return typeURL == m.typeURL
}

func (m *stubKeyManager) TypeURL() string {
	return m.typeURL
}

func (m *stubKeyManager) NewKeyData([]byte) (*tinkpb.KeyData, error) {
	return nil, errors.New("not implemented")
}

type stubPrivateKeyManager struct {
	stubKeyManager
}

var _ keymanagerregistry.PrivateKeyManager = (*stubPrivateKeyManager)(nil)

func (m *stubPrivateKeyManager) PublicKeyData([]byte) (*tinkpb.KeyData, error) {
	return nil, errors.New("not implemented")
}

func TestRegisterAndLookup(t *testing.T) {
	const (
		kmURL      = "type.googleapis.com/google.crypto.tink.KeyManagerRegistryTestKey"
		privKMURL  = "type.googleapis.com/google.crypto.tink.KeyManagerRegistryTestPrivateKey"
		unknownURL = "type.googleapis.com/google.crypto.tink.KeyManagerRegistryTestUnknownKey"
	)
	km := &stubKeyManager{typeURL: kmURL}
	privKM := &stubPrivateKeyManager{stubKeyManager: stubKeyManager{typeURL: privKMURL}}

	if err := keymanagerregistry.Register(km); err != nil {
		t.Fatalf("keymanagerregistry.Register(%q) err = %v, want nil", kmURL, err)
	}
	t.Cleanup(func() { keymanagerregistry.Unregister(kmURL) })

	if err := keymanagerregistry.Register(privKM); err != nil {
		t.Fatalf("keymanagerregistry.Register(%q) err = %v, want nil", privKMURL, err)
	}
	t.Cleanup(func() { keymanagerregistry.Unregister(privKMURL) })

	tests := []struct {
		name        string
		typeURL     string
		wantKM      keymanagerregistry.KeyManager
		wantPrivate bool
		wantErr     bool
	}{
		{
			name:        "key_manager",
			typeURL:     kmURL,
			wantKM:      km,
			wantPrivate: false,
		},
		{
			name:        "private_key_manager",
			typeURL:     privKMURL,
			wantKM:      privKM,
			wantPrivate: true,
		},
		{
			name:    "unregistered_type_url",
			typeURL: unknownURL,
			wantErr: true,
		},
		{
			name:    "empty_type_url",
			typeURL: "",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := keymanagerregistry.Lookup(tc.typeURL)
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Fatalf("keymanagerregistry.Lookup(%q) err = %v, wantErr = %v", tc.typeURL, err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if got != tc.wantKM {
				t.Errorf("keymanagerregistry.Lookup(%q) = %v, want %v", tc.typeURL, got, tc.wantKM)
			}
			if _, isPrivate := got.(keymanagerregistry.PrivateKeyManager); isPrivate != tc.wantPrivate {
				t.Errorf("keymanagerregistry.Lookup(%q) implements PrivateKeyManager = %v, want %v", tc.typeURL, isPrivate, tc.wantPrivate)
			}
		})
	}
}

func TestRegisterErrors(t *testing.T) {
	const dupURL = "type.googleapis.com/google.crypto.tink.KeyManagerRegistryTestDuplicateKey"
	existing := &stubKeyManager{typeURL: dupURL}
	if err := keymanagerregistry.Register(existing); err != nil {
		t.Fatalf("keymanagerregistry.Register(%q) err = %v, want nil", dupURL, err)
	}
	t.Cleanup(func() { keymanagerregistry.Unregister(dupURL) })

	tests := []struct {
		name string
		km   keymanagerregistry.KeyManager
	}{
		{
			name: "nil_key_manager",
			km:   nil,
		},
		{
			name: "duplicate_same_manager",
			km:   existing,
		},
		{
			name: "duplicate_different_manager",
			km:   &stubKeyManager{typeURL: dupURL},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := keymanagerregistry.Register(tc.km); err == nil {
				t.Errorf("keymanagerregistry.Register(%v) err = nil, want error", tc.km)
			}
		})
	}

	got, err := keymanagerregistry.Lookup(dupURL)
	if err != nil {
		t.Fatalf("post-duplicate keymanagerregistry.Lookup(%q) err = %v, want nil", dupURL, err)
	}
	if got != existing {
		t.Errorf("post-duplicate keymanagerregistry.Lookup(%q) = %v, want %v", dupURL, got, existing)
	}
}

func TestUnregister(t *testing.T) {
	const (
		typeURL        = "type.googleapis.com/google.crypto.tink.KeyManagerRegistryTestUnregisterKey"
		nonexistentURL = "type.googleapis.com/google.crypto.tink.KeyManagerRegistryTestNonexistentKey"
	)
	km1 := &stubKeyManager{typeURL: typeURL}
	km2 := &stubKeyManager{typeURL: typeURL}

	if err := keymanagerregistry.Register(km1); err != nil {
		t.Fatalf("initial keymanagerregistry.Register(%q) err = %v, want nil", typeURL, err)
	}
	t.Cleanup(func() { keymanagerregistry.Unregister(typeURL) })

	got, err := keymanagerregistry.Lookup(typeURL)
	if err != nil {
		t.Fatalf("pre-unregister keymanagerregistry.Lookup(%q) err = %v, want nil", typeURL, err)
	}
	if got != km1 {
		t.Errorf("pre-unregister keymanagerregistry.Lookup(%q) = %v, want %v", typeURL, got, km1)
	}

	keymanagerregistry.Unregister(typeURL)
	if gotAfter, err := keymanagerregistry.Lookup(typeURL); err == nil {
		t.Errorf("post-unregister keymanagerregistry.Lookup(%q) = (%v, nil), want error", typeURL, gotAfter)
	}

	// Unregistering a nonexistent type URL is a no-op.
	keymanagerregistry.Unregister(nonexistentURL)

	// Re-registering after Unregister succeeds.
	if err := keymanagerregistry.Register(km2); err != nil {
		t.Fatalf("re-register keymanagerregistry.Register(%q) err = %v, want nil", typeURL, err)
	}
	gotReregistered, err := keymanagerregistry.Lookup(typeURL)
	if err != nil {
		t.Fatalf("post-reregister keymanagerregistry.Lookup(%q) err = %v, want nil", typeURL, err)
	}
	if gotReregistered != km2 {
		t.Errorf("post-reregister keymanagerregistry.Lookup(%q) = %v, want %v", typeURL, gotReregistered, km2)
	}
}

func TestConcurrentRegisterLookupAndUnregister(t *testing.T) {
	const (
		stableURL  = "type.googleapis.com/google.crypto.tink.KeyManagerRegistryTestConcurrentStable"
		sharedURL  = "type.googleapis.com/google.crypto.tink.KeyManagerRegistryTestConcurrentShared"
		workers    = 8
		iterations = 25
	)
	stableKM := &stubKeyManager{typeURL: stableURL}
	if err := keymanagerregistry.Register(stableKM); err != nil {
		t.Fatalf("keymanagerregistry.Register(%q) err = %v, want nil", stableURL, err)
	}
	t.Cleanup(func() { keymanagerregistry.Unregister(stableURL) })
	t.Cleanup(func() { keymanagerregistry.Unregister(sharedURL) })

	for workerID := range workers {
		url := fmt.Sprintf("type.googleapis.com/google.crypto.tink.KeyManagerRegistryTestConcurrentWorker%d", workerID)
		t.Cleanup(func() { keymanagerregistry.Unregister(url) })
	}

	var wg sync.WaitGroup
	for workerID := range workers {
		distinctURL := fmt.Sprintf("type.googleapis.com/google.crypto.tink.KeyManagerRegistryTestConcurrentWorker%d", workerID)
		wg.Add(3)
		go func() {
			defer wg.Done()
			for range iterations {
				_ = keymanagerregistry.Register(&stubKeyManager{typeURL: sharedURL})
				_ = keymanagerregistry.Register(&stubKeyManager{typeURL: distinctURL})
			}
		}()
		go func() {
			defer wg.Done()
			for range iterations {
				got, err := keymanagerregistry.Lookup(stableURL)
				if err != nil {
					t.Errorf("keymanagerregistry.Lookup(%q) err = %v, want nil", stableURL, err)
					return
				}
				if got != stableKM {
					t.Errorf("keymanagerregistry.Lookup(%q) = %v, want %v", stableURL, got, stableKM)
					return
				}
				_, _ = keymanagerregistry.Lookup(sharedURL)
				_, _ = keymanagerregistry.Lookup(distinctURL)
			}
		}()
		go func() {
			defer wg.Done()
			for range iterations {
				keymanagerregistry.Unregister(sharedURL)
				keymanagerregistry.Unregister(distinctURL)
			}
		}()
	}
	wg.Wait()
}
