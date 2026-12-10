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

package kmsregistry_test

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/kmsregistry"
	"github.com/tink-crypto/tink-go/v2/tink"
)

type stubClient struct {
	prefix string
}

func (c *stubClient) Supported(keyURI string) bool {
	return strings.HasPrefix(keyURI, c.prefix)
}

func (c *stubClient) GetAEAD(keyURI string) (tink.AEAD, error) {
	return nil, errors.New("not implemented")
}

func TestRegisterAndLookup(t *testing.T) {
	kmsregistry.Clear()
	t.Cleanup(kmsregistry.Clear)

	client1 := &stubClient{prefix: "stub-kms://prefix1"}
	client2 := &stubClient{prefix: "stub-kms://prefix2"}
	kmsregistry.Register(client1)
	kmsregistry.Register(client2)

	tests := []struct {
		name       string
		keyURI     string
		wantClient kmsregistry.Client
		wantErr    bool
	}{
		{
			name:       "matches_first_client",
			keyURI:     "stub-kms://prefix1-postfix",
			wantClient: client1,
		},
		{
			name:       "matches_second_client",
			keyURI:     "stub-kms://prefix2-postfix",
			wantClient: client2,
		},
		{
			name:    "unknown_prefix",
			keyURI:  "stub-kms://unknown-prefix",
			wantErr: true,
		},
		{
			name:    "unknown_scheme",
			keyURI:  "other-kms://prefix1-postfix",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := kmsregistry.Lookup(tc.keyURI)
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Fatalf("kmsregistry.Lookup(%q) err = %v, wantErr = %v", tc.keyURI, err, tc.wantErr)
			}
			if got != tc.wantClient {
				t.Errorf("kmsregistry.Lookup(%q) = %v, want %v", tc.keyURI, got, tc.wantClient)
			}
		})
	}
}

func TestLookup_FirstRegisteredReturned(t *testing.T) {
	kmsregistry.Clear()
	t.Cleanup(kmsregistry.Clear)

	first := &stubClient{prefix: "stub-kms://abc"}
	second := &stubClient{prefix: "stub-kms://abc123"}
	kmsregistry.Register(first)
	kmsregistry.Register(second)

	// Both clients support "stub-kms://abc123"; first was registered first.
	got, err := kmsregistry.Lookup("stub-kms://abc123")
	if err != nil {
		t.Fatalf("kmsregistry.Lookup(%q) err = %v, want nil", "stub-kms://abc123", err)
	}
	if got != first {
		t.Errorf("kmsregistry.Lookup(%q) = %v, want %v", "stub-kms://abc123", got, first)
	}
}

func TestClear(t *testing.T) {
	kmsregistry.Clear()
	t.Cleanup(kmsregistry.Clear)

	client := &stubClient{prefix: "stub-kms://xyz"}
	kmsregistry.Register(client)

	got, err := kmsregistry.Lookup("stub-kms://xyz-123")
	if err != nil {
		t.Fatalf("pre-clear kmsregistry.Lookup(%q) err = %v, want nil", "stub-kms://xyz-123", err)
	}
	if got != client {
		t.Errorf("pre-clear kmsregistry.Lookup(%q) = %v, want %v", "stub-kms://xyz-123", got, client)
	}

	kmsregistry.Clear()

	if gotAfter, err := kmsregistry.Lookup("stub-kms://xyz-123"); err == nil {
		t.Errorf("post-clear kmsregistry.Lookup(%q) = (%v, nil), want error", "stub-kms://xyz-123", gotAfter)
	}
}

func TestConcurrentRegisterAndLookup(t *testing.T) {
	kmsregistry.Clear()
	t.Cleanup(kmsregistry.Clear)

	initial := &stubClient{prefix: "stub-kms://initial"}
	kmsregistry.Register(initial)

	const workers = 16
	const iterations = 20

	var wg sync.WaitGroup
	for workerID := range workers {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := range iterations {
				prefix := fmt.Sprintf("stub-kms://worker-%d-%d-", workerID, j)
				kmsregistry.Register(&stubClient{prefix: prefix})
			}
		}()
		go func() {
			defer wg.Done()
			for range iterations {
				got, err := kmsregistry.Lookup("stub-kms://initial-key")
				if err != nil {
					t.Errorf("kmsregistry.Lookup(%q) err = %v, want nil", "stub-kms://initial-key", err)
					return
				}
				if got != initial {
					t.Errorf("kmsregistry.Lookup(%q) = %v, want %v", "stub-kms://initial-key", got, initial)
					return
				}
				if gotUnknown, err := kmsregistry.Lookup("stub-kms://unknown"); err == nil {
					t.Errorf("kmsregistry.Lookup(%q) = (%v, nil), want error", "stub-kms://unknown", gotUnknown)
					return
				}
			}
		}()
	}
	wg.Wait()

	if _, err := kmsregistry.Lookup("stub-kms://worker-0-0-key"); err != nil {
		t.Errorf("post-wait kmsregistry.Lookup(%q) err = %v, want nil", "stub-kms://worker-0-0-key", err)
	}
}

func TestConcurrentRegisterLookupAndClear(t *testing.T) {
	kmsregistry.Clear()
	t.Cleanup(kmsregistry.Clear)

	const workers = 8
	const iterations = 20

	var wg sync.WaitGroup
	for workerID := range workers {
		wg.Add(3)
		go func() {
			defer wg.Done()
			for j := range iterations {
				kmsregistry.Register(&stubClient{prefix: fmt.Sprintf("stub-kms://clear-%d-%d-", workerID, j)})
			}
		}()
		go func() {
			defer wg.Done()
			for range iterations {
				_, _ = kmsregistry.Lookup("stub-kms://clear-0-0-key")
			}
		}()
		go func() {
			defer wg.Done()
			for range iterations {
				kmsregistry.Clear()
			}
		}()
	}
	wg.Wait()
}
