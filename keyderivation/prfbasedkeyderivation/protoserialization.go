// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package prfbasedkeyderivation

import (
	"fmt"

	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/key"
	prfderpb "github.com/tink-crypto/tink-go/v2/proto/prf_based_deriver_go_proto"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
	"google.golang.org/protobuf/proto"
)

const (
	typeURL = "type.googleapis.com/google.crypto.tink.PrfBasedDeriverKey"
)

// allowedPRFTypeURLs restricts the PRF key and key template slots to concrete
// PRF key types, preventing unbounded recursive dispatch through the global
// serialization registry when parsing untrusted key or template blobs.
var allowedPRFTypeURLs = map[string]bool{
	"type.googleapis.com/google.crypto.tink.AesCmacPrfKey": true,
	"type.googleapis.com/google.crypto.tink.HkdfPrfKey":    true,
	"type.googleapis.com/google.crypto.tink.HmacPrfKey":    true,
}

// allowedDerivedKeyTypeURLs restricts the derived key template slot to
// non-recursive Tink key types supported across Tink implementations for key
// derivation, preventing direct or mutual recursive parsing through the global
// serialization registry.
var allowedDerivedKeyTypeURLs = map[string]bool{
	// AEAD
	"type.googleapis.com/google.crypto.tink.AesCtrHmacAeadKey":    true,
	"type.googleapis.com/google.crypto.tink.AesGcmKey":            true,
	"type.googleapis.com/google.crypto.tink.AesGcmSivKey":         true,
	"type.googleapis.com/google.crypto.tink.XChaCha20Poly1305Key": true,
	// Deterministic AEAD
	"type.googleapis.com/google.crypto.tink.AesSivKey": true,
	// Hybrid
	"type.googleapis.com/google.crypto.tink.HpkePrivateKey": true,
	// MAC
	"type.googleapis.com/google.crypto.tink.HmacKey": true,
	// PRF
	"type.googleapis.com/google.crypto.tink.AesCmacPrfKey": true,
	"type.googleapis.com/google.crypto.tink.HkdfPrfKey":    true,
	"type.googleapis.com/google.crypto.tink.HmacPrfKey":    true,
	// Signature
	"type.googleapis.com/google.crypto.tink.EcdsaPrivateKey":   true,
	"type.googleapis.com/google.crypto.tink.Ed25519PrivateKey": true,
	"type.googleapis.com/google.crypto.tink.MlDsaPrivateKey":   true,
	"type.googleapis.com/google.crypto.tink.SlhDsaPrivateKey":  true,
	// Streaming AEAD
	"type.googleapis.com/google.crypto.tink.AesCtrHmacStreamingKey": true,
	"type.googleapis.com/google.crypto.tink.AesGcmHkdfStreamingKey": true,
}

type keySerializer struct{}

var _ protoserialization.KeySerializer = (*keySerializer)(nil)

// SerializeKey converts a [prfbasedkeyderivation.Key] into its proto serialized form.
// It assumes that the input k is a *[prfbasedkeyderivation.Key] and that this
// struct provides a method like `toProto()` to access the underlying *prfderpb.PrfBasedDeriverKey.
func (s *keySerializer) SerializeKey(k key.Key) (*protoserialization.KeySerialization, error) {
	pbdKey, ok := k.(*Key)
	if !ok || pbdKey == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: unexpected key type: got %T, want %T", k, (*Key)(nil))
	}

	params, ok := pbdKey.Parameters().(*Parameters)
	if !ok || params == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: invalid parameters type: got %T, want %T", pbdKey.Parameters(), (*Parameters)(nil))
	}
	if params.prfParameters == nil || params.derivedKeyParameters == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: invalid parameters")
	}
	if pbdKey.PRFKey() == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: PRF key is nil")
	}
	if _, ok := params.DerivedKeyParameters().(*Parameters); ok {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported derived key parameters type: %T", params.DerivedKeyParameters())
	}
	derivedKeyTemplate, err := protoserialization.SerializeParameters(params.DerivedKeyParameters())
	if err != nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: failed to serialize parameters: %w", err)
	}
	if !allowedDerivedKeyTypeURLs[derivedKeyTemplate.GetTypeUrl()] {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported derived key type URL: %q", derivedKeyTemplate.GetTypeUrl())
	}

	serializedPrfKey, err := protoserialization.SerializeKey(pbdKey.PRFKey())
	if err != nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: failed to serialize PRF key: %w", err)
	}
	if !allowedPRFTypeURLs[serializedPrfKey.KeyData().GetTypeUrl()] {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported PRF key type URL: %q", serializedPrfKey.KeyData().GetTypeUrl())
	}

	protoKey := &prfderpb.PrfBasedDeriverKey{
		Version: 0,
		PrfKey:  serializedPrfKey.KeyData(),
		Params: &prfderpb.PrfBasedDeriverParams{
			DerivedKeyTemplate: derivedKeyTemplate,
		},
	}

	serializedProtoKey, err := proto.Marshal(protoKey)
	if err != nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: failed to marshal key proto: %w", err)
	}

	idRequirement, _ := pbdKey.IDRequirement()

	keyData := &tinkpb.KeyData{
		TypeUrl:         typeURL,
		Value:           serializedProtoKey,
		KeyMaterialType: tinkpb.KeyData_SYMMETRIC, // PRF-based deriver keys are considered symmetric.
	}

	return protoserialization.NewKeySerialization(keyData, derivedKeyTemplate.GetOutputPrefixType(), idRequirement)
}

type keyParser struct{}

var _ protoserialization.KeyParser = (*keyParser)(nil)

// ParseKey converts a proto serialized key into a [prfbasedkeyderivation.Key] object.
func (p *keyParser) ParseKey(keySerialization *protoserialization.KeySerialization) (key.Key, error) {
	if keySerialization == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: key serialization is nil")
	}
	if keySerialization.KeyData().GetTypeUrl() != typeURL {
		return nil, fmt.Errorf("prfbasedkeyderivation: unexpected type URL: got %q, want %q", keySerialization.KeyData().GetTypeUrl(), typeURL)
	}
	if keySerialization.KeyData().GetKeyMaterialType() != tinkpb.KeyData_SYMMETRIC {
		return nil, fmt.Errorf("prfbasedkeyderivation: invalid key material type: got %v, want %v", keySerialization.KeyData().GetKeyMaterialType(), tinkpb.KeyData_SYMMETRIC)
	}

	protoKey := new(prfderpb.PrfBasedDeriverKey)
	if err := proto.Unmarshal(keySerialization.KeyData().GetValue(), protoKey); err != nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: failed to unmarshal key proto: %w", err)
	}
	// Version check for the key proto itself.
	if protoKey.GetVersion() != 0 {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported key version %d", protoKey.GetVersion())
	}
	derivedKeyTemplate := protoKey.GetParams().GetDerivedKeyTemplate()
	if derivedKeyTemplate == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: derived key template is nil")
	}
	if derivedKeyTemplate.GetOutputPrefixType() != keySerialization.OutputPrefixType() {
		return nil, fmt.Errorf("prfbasedkeyderivation: inconsistent output prefix type: got %v, want %v", derivedKeyTemplate.GetOutputPrefixType(), keySerialization.OutputPrefixType())
	}
	if !allowedDerivedKeyTypeURLs[derivedKeyTemplate.GetTypeUrl()] {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported derived key type URL: %q", derivedKeyTemplate.GetTypeUrl())
	}
	prfKeyData := protoKey.GetPrfKey()
	if prfKeyData == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: PRF key is nil")
	}
	if !allowedPRFTypeURLs[prfKeyData.GetTypeUrl()] {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported PRF key type URL: %q", prfKeyData.GetTypeUrl())
	}

	derivedKeyParameters, err := protoserialization.ParseParameters(derivedKeyTemplate)
	if err != nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: failed to parse derived key parameters: %w", err)
	}

	prfKeyProtoSerialization, err := protoserialization.NewKeySerialization(prfKeyData, tinkpb.OutputPrefixType_RAW, 0)
	if err != nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: failed to create PRF key proto serialization: %w", err)
	}
	prfKey, err := protoserialization.ParseKey(prfKeyProtoSerialization)
	if err != nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: failed to parse PRF key: %w", err)
	}

	params, err := NewParameters(prfKey.Parameters(), derivedKeyParameters)
	if err != nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: failed to create parameters: %w", err)
	}
	keyID, _ := keySerialization.IDRequirement()
	return NewKey(params, prfKey, keyID)
}

type parametersSerializer struct{}

var _ protoserialization.ParametersSerializer = (*parametersSerializer)(nil)

// Serialize converts a [prfbasedkeyderivation.Parameters] into its proto serialized form.
func (s *parametersSerializer) Serialize(params key.Parameters) (*tinkpb.KeyTemplate, error) {
	p, ok := params.(*Parameters)
	if !ok || p == nil {
		return nil, fmt.Errorf("unexpected parameters type: got %T, want %T", params, (*Parameters)(nil))
	}
	if p.prfParameters == nil || p.derivedKeyParameters == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: invalid parameters")
	}
	if _, ok := p.derivedKeyParameters.(*Parameters); ok {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported derived key parameters type: %T", p.derivedKeyParameters)
	}
	prfKeyTemplate, err := protoserialization.SerializeParameters(p.prfParameters)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize prf parameters: %w", err)
	}
	if !allowedPRFTypeURLs[prfKeyTemplate.GetTypeUrl()] {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported PRF key type URL: %q", prfKeyTemplate.GetTypeUrl())
	}
	derivedKeyTemplate, err := protoserialization.SerializeParameters(p.derivedKeyParameters)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize derived key parameters: %w", err)
	}
	if !allowedDerivedKeyTypeURLs[derivedKeyTemplate.GetTypeUrl()] {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported derived key type URL: %q", derivedKeyTemplate.GetTypeUrl())
	}

	format := &prfderpb.PrfBasedDeriverKeyFormat{
		PrfKeyTemplate: prfKeyTemplate,
		Params: &prfderpb.PrfBasedDeriverParams{
			DerivedKeyTemplate: derivedKeyTemplate,
		},
	}

	serializedFormat, err := proto.Marshal(format)
	if err != nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: failed to marshal parameters proto: %w", err)
	}
	return &tinkpb.KeyTemplate{
		TypeUrl:          typeURL,
		Value:            serializedFormat,
		OutputPrefixType: derivedKeyTemplate.GetOutputPrefixType(),
	}, nil
}

type parametersParser struct{}

var _ protoserialization.ParametersParser = (*parametersParser)(nil)

// Parse converts a proto serialized parameters into a [prfbasedkeyderivation.Parameters] object.
func (p *parametersParser) Parse(keyTemplate *tinkpb.KeyTemplate) (key.Parameters, error) {
	if keyTemplate == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: key template is nil")
	}
	if keyTemplate.GetTypeUrl() != typeURL {
		return nil, fmt.Errorf("invalid type URL: got %q, want %q", keyTemplate.GetTypeUrl(), typeURL)
	}

	format := new(prfderpb.PrfBasedDeriverKeyFormat)
	if err := proto.Unmarshal(keyTemplate.GetValue(), format); err != nil {
		return nil, fmt.Errorf("failed to unmarshal parameters proto: %w", err)
	}

	derivedKeyTemplate := format.GetParams().GetDerivedKeyTemplate()
	if derivedKeyTemplate == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: derived key template is nil")
	}
	// Force the output prefix type to be consistent with the one of the derived
	// key template.
	if got, want := keyTemplate.GetOutputPrefixType(), derivedKeyTemplate.GetOutputPrefixType(); got != want {
		return nil, fmt.Errorf("invalid output prefix type for the key derivation key template: got %v, want %v", got, want)
	}
	if !allowedDerivedKeyTypeURLs[derivedKeyTemplate.GetTypeUrl()] {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported derived key type URL: %q", derivedKeyTemplate.GetTypeUrl())
	}

	prfKeyTemplate := format.GetPrfKeyTemplate()
	if prfKeyTemplate == nil {
		return nil, fmt.Errorf("prfbasedkeyderivation: PRF key template is nil")
	}
	if !allowedPRFTypeURLs[prfKeyTemplate.GetTypeUrl()] {
		return nil, fmt.Errorf("prfbasedkeyderivation: unsupported PRF key type URL: %q", prfKeyTemplate.GetTypeUrl())
	}

	prfParams, err := protoserialization.ParseParameters(prfKeyTemplate)
	if err != nil {
		return nil, fmt.Errorf("failed to parse prf parameters: %w", err)
	}
	derivedKeyParams, err := protoserialization.ParseParameters(derivedKeyTemplate)
	if err != nil {
		return nil, fmt.Errorf("failed to parse derived key parameters: %w", err)
	}
	return NewParameters(prfParams, derivedKeyParams)
}
