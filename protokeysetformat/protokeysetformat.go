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
	"fmt"
	"iter"

	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

// ProtoSerializationConfig converts keys to and from Tink's proto format.
type ProtoSerializationConfig interface {
	// SerializeKey returns the proto serialization of k.
	SerializeKey(k key.Key, _ internalapi.Token) (*protoserialization.KeySerialization, error)
	// ParseKey parses a key from its proto serialization.
	ParseKey(s *protoserialization.KeySerialization, _ internalapi.Token) (key.Key, error)
}

func keyStatusToProto(status keyset.KeyStatus) (tinkpb.KeyStatusType, error) {
	switch status {
	case keyset.Enabled:
		return tinkpb.KeyStatusType_ENABLED, nil
	case keyset.Disabled:
		return tinkpb.KeyStatusType_DISABLED, nil
	case keyset.Destroyed:
		return tinkpb.KeyStatusType_DESTROYED, nil
	default:
		return tinkpb.KeyStatusType_UNKNOWN_STATUS, fmt.Errorf("unknown key status: %v", status)
	}
}

func unmonitoredEntries(h *keyset.Handle) iter.Seq2[int, *keyset.Entry] {
	return func(yield func(int, *keyset.Entry) bool) {
		for i := 0; i < h.Len(); i++ {
			entry, err := h.Entry(i)
			if err != nil {
				return
			}
			if !yield(i, entry.ToUnmonitoredEntry(internalapi.Token{})) {
				return
			}
		}
	}
}

// KeysetInfo returns the KeysetInfo of a keyset handle.
func KeysetInfo(h *keyset.Handle, c ProtoSerializationConfig) (*tinkpb.KeysetInfo, error) {
	if c == nil {
		return nil, fmt.Errorf("protokeysetformat: nil ProtoSerializationConfig")
	}
	if h.Len() == 0 {
		return nil, fmt.Errorf("entries is empty")
	}
	keyInfos := make([]*tinkpb.KeysetInfo_KeyInfo, h.Len())
	var primaryKeyID uint32

	for i, entry := range unmonitoredEntries(h) {
		if entry.IsPrimary() {
			primaryKeyID = entry.KeyID()
		}
		protoKeyStatus, err := keyStatusToProto(entry.KeyStatus())
		if err != nil {
			return nil, err
		}
		protoKeySerialization, err := c.SerializeKey(entry.Key(), internalapi.Token{})
		if err != nil {
			return nil, err
		}
		if protoKeySerialization == nil {
			return nil, fmt.Errorf("protokeysetformat: SerializeKey returned nil serialization")
		}
		keyInfos[i] = &tinkpb.KeysetInfo_KeyInfo{
			TypeUrl:          protoKeySerialization.KeyData().GetTypeUrl(),
			Status:           protoKeyStatus,
			KeyId:            entry.KeyID(),
			OutputPrefixType: protoKeySerialization.OutputPrefixType(),
		}
	}
	return &tinkpb.KeysetInfo{
		PrimaryKeyId: primaryKeyID,
		KeyInfo:      keyInfos,
	}, nil
}
