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

// Package protokeysetformat parses and serializes keyset handles in Tink's
// binary proto keyset format using an explicit [ProtoSerializationConfig].
package protokeysetformat

import (
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/key"
)

// ProtoSerializationConfig converts keys to and from Tink's proto format.
type ProtoSerializationConfig interface {
	// SerializeKey returns the proto serialization of k.
	SerializeKey(k key.Key, _ internalapi.Token) (*protoserialization.KeySerialization, error)
	// ParseKey parses a key from its proto serialization.
	ParseKey(s *protoserialization.KeySerialization, _ internalapi.Token) (key.Key, error)
}
