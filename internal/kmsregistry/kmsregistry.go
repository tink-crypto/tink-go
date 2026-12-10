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

// Package kmsregistry provides an internal global registry of KMS clients.
package kmsregistry

import (
	"fmt"
	"sync"

	"github.com/tink-crypto/tink-go/v2/tink"
)

// Client knows how to produce primitives backed by keys stored in remote KMS
// services.
type Client interface {
	// Supported returns true if this client supports keyURI.
	Supported(keyURI string) bool

	// GetAEAD gets an AEAD backend by keyURI.
	GetAEAD(keyURI string) (tink.AEAD, error)
}

var (
	clientsMu sync.RWMutex
	clients   []Client
)

// Register registers a new KMS client.
//
// This function adds an object to a global list. It should only be called on
// startup.
func Register(c Client) {
	clientsMu.Lock()
	defer clientsMu.Unlock()
	clients = append(clients, c)
}

// Lookup returns the first registered [Client] supporting keyURI.
func Lookup(keyURI string) (Client, error) {
	clientsMu.RLock()
	defer clientsMu.RUnlock()
	for _, c := range clients {
		if c.Supported(keyURI) {
			return c, nil
		}
	}
	return nil, fmt.Errorf("KMS client supporting %s not found", keyURI)
}

// Clear removes all registered KMS clients.
//
// Should only be used in tests.
func Clear() {
	clientsMu.Lock()
	defer clientsMu.Unlock()
	clients = nil
}
