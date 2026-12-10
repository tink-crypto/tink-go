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
	"context"
	"fmt"
	"iter"
	"slices"

	"google.golang.org/protobuf/proto"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/tink"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

// ProtoSerializationConfig converts keys and parameters to and from Tink's
// proto format.
type ProtoSerializationConfig interface {
	// SerializeKey returns the proto serialization of k.
	SerializeKey(k key.Key, _ internalapi.Token) (*protoserialization.KeySerialization, error)
	// ParseKey parses a key from its proto serialization.
	ParseKey(s *protoserialization.KeySerialization, _ internalapi.Token) (key.Key, error)
	// SerializeParameters returns the proto serialization of p.
	SerializeParameters(p key.Parameters, _ internalapi.Token) (*protoserialization.ParametersSerialization, error)
	// ParseParameters parses parameters from their proto serialization.
	ParseParameters(s *protoserialization.ParametersSerialization, _ internalapi.Token) (key.Parameters, error)
}

// Parse parses a binary-serialized proto keyset that may contain secret key
// material.
func Parse(b []byte, c ProtoSerializationConfig, _ insecuresecretdataaccess.Token, opts ...keyset.Option) (*keyset.Handle, error) {
	if c == nil {
		return nil, fmt.Errorf("protokeysetformat: nil ProtoSerializationConfig")
	}
	ks := &tinkpb.Keyset{}
	if err := proto.Unmarshal(b, ks); err != nil {
		return nil, fmt.Errorf("protokeysetformat: invalid keyset: %v", err)
	}
	return handleFromProto(ks, c, opts...)
}

// ParseWithoutSecret parses a binary-serialized proto keyset that does not
// contain secret key material. It returns an error if the keyset contains
// secret key material.
func ParseWithoutSecret(b []byte, c ProtoSerializationConfig, opts ...keyset.Option) (*keyset.Handle, error) {
	if c == nil {
		return nil, fmt.Errorf("protokeysetformat: nil ProtoSerializationConfig")
	}
	ks := &tinkpb.Keyset{}
	if err := proto.Unmarshal(b, ks); err != nil {
		return nil, fmt.Errorf("protokeysetformat: invalid keyset: %v", err)
	}
	if hasSecrets(ks) {
		return nil, fmt.Errorf("protokeysetformat: importing unencrypted secret key material is forbidden")
	}
	return handleFromProto(ks, c, opts...)
}

// ParseEncrypted parses a binary-serialized encrypted proto keyset
// ([tinkpb.EncryptedKeyset]), decrypting it with kek and associated data ad.
func ParseEncrypted(ctx context.Context, b []byte, kek tink.AEADWithContext, ad []byte, c ProtoSerializationConfig, opts ...keyset.Option) (*keyset.Handle, error) {
	if kek == nil {
		return nil, fmt.Errorf("protokeysetformat: nil key encryption AEAD")
	}
	if c == nil {
		return nil, fmt.Errorf("protokeysetformat: nil ProtoSerializationConfig")
	}
	encryptedKeyset := &tinkpb.EncryptedKeyset{}
	if err := proto.Unmarshal(b, encryptedKeyset); err != nil {
		return nil, fmt.Errorf("protokeysetformat: invalid encrypted keyset: %v", err)
	}
	decrypted, err := kek.DecryptWithContext(ctx, encryptedKeyset.GetEncryptedKeyset(), ad)
	if err != nil {
		return nil, fmt.Errorf("protokeysetformat: decryption failed: %v", err)
	}
	return Parse(decrypted, c, insecuresecretdataaccess.Token{}, opts...)
}

// Serialize serializes h, including secret key material, to Tink's binary proto
// keyset format.
//
// Accessing the keys in h is logged as a key export.
func Serialize(h *keyset.Handle, c ProtoSerializationConfig, _ insecuresecretdataaccess.Token) ([]byte, error) {
	ks, err := entriesToProto(monitoredEntries(h), c)
	if err != nil {
		return nil, err
	}
	return proto.Marshal(ks)
}

// SerializeWithoutSecret serializes h to Tink's binary proto keyset format. It
// returns an error if h contains secret key material.
func SerializeWithoutSecret(h *keyset.Handle, c ProtoSerializationConfig) ([]byte, error) {
	ks, err := entriesToProto(unmonitoredEntries(h), c)
	if err != nil {
		return nil, err
	}
	if hasSecrets(ks) {
		return nil, fmt.Errorf("protokeysetformat: exporting unencrypted secret key material is forbidden")
	}
	return proto.Marshal(ks)
}

// SerializeEncrypted serializes h to Tink's binary encrypted proto keyset
// format ([tinkpb.EncryptedKeyset]), encrypting the keyset with kek and
// associated data ad.
func SerializeEncrypted(ctx context.Context, h *keyset.Handle, kek tink.AEADWithContext, ad []byte, c ProtoSerializationConfig) ([]byte, error) {
	if kek == nil {
		return nil, fmt.Errorf("protokeysetformat: nil key encryption AEAD")
	}
	ks, err := entriesToProto(unmonitoredEntries(h), c)
	if err != nil {
		return nil, err
	}
	serialized, err := proto.Marshal(ks)
	if err != nil {
		return nil, fmt.Errorf("protokeysetformat: %v", err)
	}
	encrypted, err := kek.EncryptWithContext(ctx, serialized, ad)
	if err != nil {
		return nil, fmt.Errorf("protokeysetformat: encryption failed: %v", err)
	}
	return proto.Marshal(&tinkpb.EncryptedKeyset{
		EncryptedKeyset: encrypted,
	})
}

var (
	newUnmonitoredEntry  = internal.NewUnmonitoredEntry.(func(key.Key, bool, uint32, keyset.KeyStatus) *keyset.Entry)
	newHandleFromEntries = internal.NewHandleFromEntries.(func([]*keyset.Entry, ...keyset.Option) (*keyset.Handle, error))
)

func idRequirement(protoKey *tinkpb.Keyset_Key) uint32 {
	if protoKey.GetOutputPrefixType() == tinkpb.OutputPrefixType_RAW {
		return 0
	}
	return protoKey.GetKeyId()
}

// handleFromProto creates a keyset handle from a proto keyset.
func handleFromProto(ks *tinkpb.Keyset, c ProtoSerializationConfig, opts ...keyset.Option) (*keyset.Handle, error) {
	if err := keyset.Validate(ks); err != nil {
		return nil, fmt.Errorf("protokeysetformat: invalid keyset: %v", err)
	}
	entries := make([]*keyset.Entry, len(ks.GetKey()))
	for i, protoKey := range ks.GetKey() {
		idReq := idRequirement(protoKey)
		serialization, err := protoserialization.NewKeySerialization(protoKey.GetKeyData(), protoKey.GetOutputPrefixType(), idReq)
		if err != nil {
			return nil, fmt.Errorf("protokeysetformat: %v", err)
		}
		k, err := c.ParseKey(serialization, internalapi.Token{})
		if err != nil {
			return nil, fmt.Errorf("protokeysetformat: %v", err)
		}
		status, err := keyStatusFromProto(protoKey.GetStatus())
		if err != nil {
			return nil, fmt.Errorf("protokeysetformat: %v", err)
		}
		isPrimary := protoKey.GetKeyId() == ks.GetPrimaryKeyId()
		entries[i] = newUnmonitoredEntry(k, isPrimary, protoKey.GetKeyId(), status)
	}
	return newHandleFromEntries(entries, opts...)
}

func entriesToProto(entries iter.Seq2[int, *keyset.Entry], c ProtoSerializationConfig) (*tinkpb.Keyset, error) {
	if c == nil {
		return nil, fmt.Errorf("protokeysetformat: nil ProtoSerializationConfig")
	}
	var ks tinkpb.Keyset
	for _, entry := range entries {
		serialization, err := c.SerializeKey(entry.Key(), internalapi.Token{})
		if err != nil {
			return nil, fmt.Errorf("protokeysetformat: %v", err)
		}
		status, err := keyStatusToProto(entry.KeyStatus())
		if err != nil {
			return nil, fmt.Errorf("protokeysetformat: %v", err)
		}
		ks.Key = append(ks.Key, &tinkpb.Keyset_Key{
			KeyData:          serialization.KeyData(),
			Status:           status,
			KeyId:            entry.KeyID(),
			OutputPrefixType: serialization.OutputPrefixType(),
		})
		if entry.IsPrimary() {
			ks.PrimaryKeyId = entry.KeyID()
		}
	}
	if err := keyset.Validate(&ks); err != nil {
		return nil, fmt.Errorf("protokeysetformat: invalid keyset: %v", err)
	}
	return &ks, nil
}

func hasSecrets(ks *tinkpb.Keyset) bool {
	return slices.ContainsFunc(ks.GetKey(), func(protoKey *tinkpb.Keyset_Key) bool {
		switch protoKey.GetKeyData().GetKeyMaterialType() {
		case tinkpb.KeyData_ASYMMETRIC_PUBLIC, tinkpb.KeyData_REMOTE:
			return false
		default:
			return true
		}
	})
}

func keyStatusFromProto(status tinkpb.KeyStatusType) (keyset.KeyStatus, error) {
	switch status {
	case tinkpb.KeyStatusType_ENABLED:
		return keyset.Enabled, nil
	case tinkpb.KeyStatusType_DISABLED:
		return keyset.Disabled, nil
	case tinkpb.KeyStatusType_DESTROYED:
		return keyset.Destroyed, nil
	default:
		return keyset.Unknown, fmt.Errorf("unknown key status: %v", status)
	}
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

func entries(h *keyset.Handle, monitored bool) iter.Seq2[int, *keyset.Entry] {
	return func(yield func(int, *keyset.Entry) bool) {
		for i := 0; i < h.Len(); i++ {
			entry, err := h.Entry(i)
			if err != nil {
				return
			}
			if !monitored {
				entry = entry.ToUnmonitoredEntry(internalapi.Token{})
			}
			if !yield(i, entry) {
				return
			}
		}
	}
}

func monitoredEntries(h *keyset.Handle) iter.Seq2[int, *keyset.Entry]   { return entries(h, true) }
func unmonitoredEntries(h *keyset.Handle) iter.Seq2[int, *keyset.Entry] { return entries(h, false) }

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
