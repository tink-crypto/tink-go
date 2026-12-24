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

package compositemldsa

import (
	"bytes"
	"fmt"

	"github.com/tink-crypto/tink-go/v2/internal/keygenregistry"
	"github.com/tink-crypto/tink-go/v2/internal/outputprefix"
	internalcompmldsa "github.com/tink-crypto/tink-go/v2/internal/signature/compositemldsa"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/signature/ecdsa"
	"github.com/tink-crypto/tink-go/v2/signature/ed25519"
	"github.com/tink-crypto/tink-go/v2/signature/mldsa"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapkcs1"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapss"
)

const (
	// f4 is the public exponent 65537.
	f4 = 65537
)

// Variant is the prefix variant of a ML-DSA key.
//
// It describes the format of the signature. For ML-DSA, there are two options:
//
//   - TINK: prepends '0x01<big endian key id>' to the signature.
//   - NO_PREFIX: adds no prefix to the signature.
type Variant int

const (
	// VariantUnknown is the default value of Variant.
	VariantUnknown Variant = iota
	// VariantTink prefixes '0x01<big endian key id>' to the signature.
	VariantTink
	// VariantNoPrefix does not prefix the signature with the key id.
	VariantNoPrefix
)

// MLDSAInstance is the instance type of the ML-DSA key.
type MLDSAInstance int

const (
	// UnknownInstance is the default value of MLDSAInstance.
	UnknownInstance MLDSAInstance = iota
	// MLDSA44 yields ML-DSA-44 parameters.
	MLDSA44
	// MLDSA65 yields ML-DSA-65 parameters.
	MLDSA65
	// MLDSA87 yields ML-DSA-87 parameters.
	MLDSA87
)

// ClassicalAlgorithm is the description of the classical algorithm. Only the following algorithms are
// supported at the moment:
//
// - Ed25519
// - ECDSA with P256, P384, and P521
// - RSA-PSS with 3072 and 4096 bit keys
// - RSA-PKCS1 with 3072 and 4096 bit keys
type ClassicalAlgorithm int

const (
	// UnknownAlgorithm is the default value of ClassicalAlgorithm.
	UnknownAlgorithm ClassicalAlgorithm = iota
	// Ed25519 is the Ed25519 algorithm.
	Ed25519
	// ECDSAP256 is the ECDSA-P256 algorithm.
	ECDSAP256
	// ECDSAP384 is the ECDSA-P384 algorithm.
	ECDSAP384
	// ECDSAP521 is the ECDSA-P521 algorithm.
	ECDSAP521
	// RSA3072PSS is the RSA-3072-PSS algorithm.
	RSA3072PSS
	// RSA4096PSS is the RSA-4096-PSS algorithm.
	RSA4096PSS
	// RSA3072PKCS1 is the RSA-3072-PKCS1 algorithm.
	RSA3072PKCS1
	// RSA4096PKCS1 is the RSA-4096-PKCS1 algorithm.
	RSA4096PKCS1
)

// Parameters represents the parameters of a composite ML-DSA key.
type Parameters struct {
	classicalAlgorithm ClassicalAlgorithm
	mlDSAInstance      MLDSAInstance
	variant            Variant
}

type mlDSAAndClassicalInstance struct {
	classicalAlgorithm ClassicalAlgorithm
	mlDSAInstance      MLDSAInstance
}

// supportedParameterSets is a set of supported parameter set combinations.
// Supported combinations are defined at https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs-15#name-algorithm-identifiers-and-p.
var supportedParameterSets = map[mlDSAAndClassicalInstance]struct{}{
	// MLDSA44
	{Ed25519, MLDSA44}:   struct{}{},
	{ECDSAP256, MLDSA44}: struct{}{},
	// MLDSA65
	{Ed25519, MLDSA65}:      struct{}{},
	{ECDSAP256, MLDSA65}:    struct{}{},
	{ECDSAP384, MLDSA65}:    struct{}{},
	{RSA3072PSS, MLDSA65}:   struct{}{},
	{RSA4096PSS, MLDSA65}:   struct{}{},
	{RSA3072PKCS1, MLDSA65}: struct{}{},
	{RSA4096PKCS1, MLDSA65}: struct{}{},
	// MLDSA87
	{ECDSAP384, MLDSA87}:  struct{}{},
	{ECDSAP521, MLDSA87}:  struct{}{},
	{RSA3072PSS, MLDSA87}: struct{}{},
	{RSA4096PSS, MLDSA87}: struct{}{},
}

func validateParameters(p *Parameters) error {
	if p == nil {
		return fmt.Errorf("parameters must not be nil")
	}
	if p.variant != VariantTink && p.variant != VariantNoPrefix {
		return fmt.Errorf("unsupported variant: %v", p.variant)
	}
	key := mlDSAAndClassicalInstance{p.classicalAlgorithm, p.mlDSAInstance}
	if _, supported := supportedParameterSets[key]; !supported {
		return fmt.Errorf("unsupported parameter combination: {ClassicalAlgorithm: %v, MLDSAInstance: %v}", p.classicalAlgorithm, p.mlDSAInstance)
	}
	return nil
}

// NewParameters creates a new Parameters.
func NewParameters(classicalAlgorithm ClassicalAlgorithm, mlDSAInstance MLDSAInstance, variant Variant) (*Parameters, error) {
	p := &Parameters{
		classicalAlgorithm: classicalAlgorithm,
		mlDSAInstance:      mlDSAInstance,
		variant:            variant,
	}
	if err := validateParameters(p); err != nil {
		return nil, err
	}
	return p, nil
}

var _ key.Parameters = (*Parameters)(nil)

// ClassicalAlgorithm returns the classical algorithm variant of the parameters.
func (p *Parameters) ClassicalAlgorithm() ClassicalAlgorithm { return p.classicalAlgorithm }

// HasIDRequirement returns true if the key has an ID requirement.
func (p *Parameters) HasIDRequirement() bool { return p.variant != VariantNoPrefix }

// Variant returns the prefix variant of the parameters.
func (p *Parameters) Variant() Variant { return p.variant }

// Equal returns true if this parameters object is equal to other.
func (p *Parameters) Equal(other key.Parameters) bool {
	then, ok := other.(*Parameters)
	return ok && p.classicalAlgorithm == then.classicalAlgorithm &&
		p.mlDSAInstance == then.mlDSAInstance &&
		p.variant == then.variant
}

// MLDSAInstance returns the ML-DSA instance of the parameters.
func (p *Parameters) MLDSAInstance() MLDSAInstance { return p.mlDSAInstance }

// PublicKey represents a composite ML-DSA public key.
// The classical public key must be of one of the following concrete types:
//
//   - ed25519.PublicKey
//   - ecdsa.PublicKey
//   - rsassapss.PublicKey: in this case, modulus should be 3072 or 4096 bits.
//   - rsassapkcs1.PublicKey: in this case, modulus should be 3072 or 4096 bits.
type PublicKey struct {
	mlDSAPublicKey     *mldsa.PublicKey
	classicalPublicKey key.Key
	params             *Parameters
	idRequirement      uint32
	outputPrefix       []byte
}

var _ key.Key = (*PublicKey)(nil)

// Parameters returns the parameters of the key.
func (k *PublicKey) Parameters() key.Parameters { return k.params }

// IDRequirement returns the ID requirement of the key, and whether it is
// required.
func (k *PublicKey) IDRequirement() (uint32, bool) {
	return k.idRequirement, k.params.HasIDRequirement()
}

// OutputPrefix returns the output prefix of the key.
func (k *PublicKey) OutputPrefix() []byte {
	return bytes.Clone(k.outputPrefix)
}

// ClassicalPublicKey returns the classical public key.
func (k *PublicKey) ClassicalPublicKey() key.Key {
	return k.classicalPublicKey
}

// MLDSAPublicKey returns the ML-DSA public key.
func (k *PublicKey) MLDSAPublicKey() *mldsa.PublicKey {
	return k.mlDSAPublicKey
}

// Equal returns true if this key is equal to other.
func (k *PublicKey) Equal(other key.Key) bool {
	if k == other {
		return true
	}
	that, ok := other.(*PublicKey)
	return ok && k.params.Equal(that.Parameters()) &&
		bytes.Equal(k.mlDSAPublicKey.KeyBytes(), that.mlDSAPublicKey.KeyBytes()) &&
		k.classicalPublicKey.Equal(that.classicalPublicKey) &&
		k.idRequirement == that.idRequirement
}

func calculateOutputPrefix(variant Variant, keyID uint32) ([]byte, error) {
	switch variant {
	case VariantTink:
		return outputprefix.Tink(keyID), nil
	case VariantNoPrefix:
		return nil, nil
	default:
		return nil, fmt.Errorf("invalid output prefix variant: %v", variant)
	}
}

func instanceFromMlDsaInstance(mlDSAInstance mldsa.Instance) (MLDSAInstance, error) {
	switch mlDSAInstance {
	case mldsa.MLDSA44:
		return MLDSA44, nil
	case mldsa.MLDSA65:
		return MLDSA65, nil
	case mldsa.MLDSA87:
		return MLDSA87, nil
	default:
		return UnknownInstance, fmt.Errorf("unsupported ML-DSA instance: %v", mlDSAInstance)
	}
}

func variantFromMlDsaVariant(mlDSAVariant mldsa.Variant) (Variant, error) {
	switch mlDSAVariant {
	case mldsa.VariantTink:
		return VariantTink, nil
	case mldsa.VariantNoPrefix:
		return VariantNoPrefix, nil
	default:
		return VariantUnknown, fmt.Errorf("unsupported ML-DSA variant: %v", mlDSAVariant)
	}
}

// parametersForClassicalAlgorithm returns the parameters for the given classical algorithm.
func parametersForClassicalAlgorithm(classicalAlgorithm ClassicalAlgorithm) (key.Parameters, error) {
	return internalcompmldsa.ParametersForClassicalAlgorithm(internalcompmldsa.ClassicalAlgorithm(classicalAlgorithm))
}

// parametersForMLDSA returns the parameters for the given ML-DSA instance.
func parametersForMLDSA(mlDSAInstance MLDSAInstance) (*mldsa.Parameters, error) {
	return internalcompmldsa.ParametersForMLDSA(internalcompmldsa.MLDSAInstance(mlDSAInstance))
}

func validateClassicalPublicKey(classicalPublicKey key.Key, alg ClassicalAlgorithm) error {
	if classicalPublicKey == nil {
		return fmt.Errorf("classical public key must not be nil")
	}
	switch alg {
	case Ed25519:
		k, ok := classicalPublicKey.(*ed25519.PublicKey)
		if !ok || k == nil {
			return fmt.Errorf("classical public key has type %T, want *ed25519.PublicKey", classicalPublicKey)
		}
	case ECDSAP256, ECDSAP384, ECDSAP521:
		k, ok := classicalPublicKey.(*ecdsa.PublicKey)
		if !ok || k == nil {
			return fmt.Errorf("classical public key has type %T, want *ecdsa.PublicKey", classicalPublicKey)
		}
		if params, ok := k.Parameters().(*ecdsa.Parameters); !ok || params == nil {
			return fmt.Errorf("classical public key has nil parameters")
		}
	case RSA3072PSS, RSA4096PSS:
		k, ok := classicalPublicKey.(*rsassapss.PublicKey)
		if !ok || k == nil {
			return fmt.Errorf("classical public key has type %T, want *rsassapss.PublicKey", classicalPublicKey)
		}
		if params, ok := k.Parameters().(*rsassapss.Parameters); !ok || params == nil {
			return fmt.Errorf("classical public key has nil parameters")
		}
	case RSA3072PKCS1, RSA4096PKCS1:
		k, ok := classicalPublicKey.(*rsassapkcs1.PublicKey)
		if !ok || k == nil {
			return fmt.Errorf("classical public key has type %T, want *rsassapkcs1.PublicKey", classicalPublicKey)
		}
		if params, ok := k.Parameters().(*rsassapkcs1.Parameters); !ok || params == nil {
			return fmt.Errorf("classical public key has nil parameters")
		}
	default:
		return fmt.Errorf("unsupported classical algorithm: %v", alg)
	}
	return nil
}

// NewPublicKey creates a new composite ML-DSA public key.
// The provided classical public key needs to be of one of the following concrete types:
//
// - ed25519.PublicKey
// - ecdsa.PublicKey
// - rsassapss.PublicKey: in this case, modulus should be 3072 or 4096 bits and the public exponent must be 65537.
// - rsassapkcs1.PublicKey: in this case, modulus should be 3072 or 4096 bits and the public exponent must be 65537.
func NewPublicKey(mlDSAPublicKey *mldsa.PublicKey, classicalPublicKey key.Key, idRequirement uint32, parameters *Parameters) (*PublicKey, error) {
	if err := validateParameters(parameters); err != nil {
		return nil, err
	}
	if !parameters.HasIDRequirement() && idRequirement != 0 {
		return nil, fmt.Errorf("idRequirement must be zero if parameters doesn't have an ID requirement")
	}
	if mlDSAPublicKey == nil {
		return nil, fmt.Errorf("ML-DSA public key must not be nil")
	}
	if mlDSAParams, ok := mlDSAPublicKey.Parameters().(*mldsa.Parameters); !ok || mlDSAParams == nil {
		return nil, fmt.Errorf("ML-DSA public key has nil parameters")
	}
	if err := validateClassicalPublicKey(classicalPublicKey, parameters.ClassicalAlgorithm()); err != nil {
		return nil, err
	}

	expectedClassicalParams, err := parametersForClassicalAlgorithm(parameters.ClassicalAlgorithm())
	if err != nil {
		return nil, err
	}

	if !classicalPublicKey.Parameters().Equal(expectedClassicalParams) {
		return nil, fmt.Errorf("classical public key parameters do not match expected parameters")
	}

	expectedMlDsaparameters, err := parametersForMLDSA(parameters.MLDSAInstance())
	if err != nil {
		return nil, err
	}
	if !mlDSAPublicKey.Parameters().Equal(expectedMlDsaparameters) {
		return nil, fmt.Errorf("ML-DSA public key parameters do not match expected parameters")
	}

	outputPrefix, err := calculateOutputPrefix(parameters.Variant(), idRequirement)
	if err != nil {
		return nil, err
	}

	return &PublicKey{
		mlDSAPublicKey:     mlDSAPublicKey,
		classicalPublicKey: classicalPublicKey,
		params:             parameters,
		idRequirement:      idRequirement,
		outputPrefix:       outputPrefix,
	}, nil
}

// PrivateKey represents a composite ML-DSA private key.
type PrivateKey struct {
	publicKey           *PublicKey
	mlDSAPrivateKey     *mldsa.PrivateKey
	classicalPrivateKey key.Key
}

var _ key.Key = (*PrivateKey)(nil)

// MLDSAPrivateKey returns the ML-DSA private key.
func (k *PrivateKey) MLDSAPrivateKey() *mldsa.PrivateKey {
	return k.mlDSAPrivateKey
}

// ClassicalPrivateKey returns the classical private key.
func (k *PrivateKey) ClassicalPrivateKey() key.Key {
	return k.classicalPrivateKey
}

// PublicKey returns the public key of the key.
//
// This implements the privateKey interface defined in handle.go.
func (k *PrivateKey) PublicKey() (key.Key, error) { return k.publicKey, nil }

// Parameters returns the parameters of the key.
func (k *PrivateKey) Parameters() key.Parameters { return k.publicKey.params }

// IDRequirement returns the ID requirement of the key, and whether it is
// required.
func (k *PrivateKey) IDRequirement() (uint32, bool) { return k.publicKey.IDRequirement() }

// OutputPrefix returns the output prefix of this key.
func (k *PrivateKey) OutputPrefix() []byte { return bytes.Clone(k.publicKey.outputPrefix) }

// Equal returns true if this key is equal to other.
func (k *PrivateKey) Equal(other key.Key) bool {
	if k == other {
		return true
	}
	that, ok := other.(*PrivateKey)
	return ok && k.publicKey.Equal(that.publicKey) &&
		k.mlDSAPrivateKey.Equal(that.mlDSAPrivateKey) &&
		k.classicalPrivateKey.Equal(that.classicalPrivateKey)
}

func validateClassicalPrivateKey(classicalPrivateKey key.Key, alg ClassicalAlgorithm) error {
	if classicalPrivateKey == nil {
		return fmt.Errorf("classical private key must not be nil")
	}
	switch alg {
	case Ed25519:
		k, ok := classicalPrivateKey.(*ed25519.PrivateKey)
		if !ok || k == nil {
			return fmt.Errorf("classical private key has type %T, want *ed25519.PrivateKey", classicalPrivateKey)
		}
	case ECDSAP256, ECDSAP384, ECDSAP521:
		k, ok := classicalPrivateKey.(*ecdsa.PrivateKey)
		if !ok || k == nil {
			return fmt.Errorf("classical private key has type %T, want *ecdsa.PrivateKey", classicalPrivateKey)
		}
	case RSA3072PSS, RSA4096PSS:
		k, ok := classicalPrivateKey.(*rsassapss.PrivateKey)
		if !ok || k == nil {
			return fmt.Errorf("classical private key has type %T, want *rsassapss.PrivateKey", classicalPrivateKey)
		}
	case RSA3072PKCS1, RSA4096PKCS1:
		k, ok := classicalPrivateKey.(*rsassapkcs1.PrivateKey)
		if !ok || k == nil {
			return fmt.Errorf("classical private key has type %T, want *rsassapkcs1.PrivateKey", classicalPrivateKey)
		}
	default:
		return fmt.Errorf("unsupported classical algorithm: %v", alg)
	}
	return nil
}

// NewPrivateKey creates a new composite ML-DSA private key.
// The provided classical private key needs to be of one of the following concrete types:
//
// - ed25519.PrivateKey
// - ecdsa.PrivateKey
// - rsassapss.PrivateKey: in this case, modulus should be 3072 or 4096 bits.
// - rsassapkcs1.PrivateKey: in this case, modulus should be 4096 bits.
func NewPrivateKey(mlDSAPrivateKey *mldsa.PrivateKey, classicalPrivateKey key.Key, idRequirement uint32, parameters *Parameters) (*PrivateKey, error) {
	if err := validateParameters(parameters); err != nil {
		return nil, err
	}
	if !parameters.HasIDRequirement() && idRequirement != 0 {
		return nil, fmt.Errorf("idRequirement must be zero if parameters doesn't have an ID requirement")
	}
	if mlDSAPrivateKey == nil {
		return nil, fmt.Errorf("ML-DSA private key must not be nil")
	}
	if err := validateClassicalPrivateKey(classicalPrivateKey, parameters.ClassicalAlgorithm()); err != nil {
		return nil, err
	}

	mlDSAPublicKey, err := mlDSAPrivateKey.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("failed to get public key from ML-DSA private key: %v", err)
	}
	mlDSAPubKey, ok := mlDSAPublicKey.(*mldsa.PublicKey)
	if !ok || mlDSAPubKey == nil {
		return nil, fmt.Errorf("ML-DSA private key returned invalid public key")
	}

	classicalPrivPubKeyExposed, ok := classicalPrivateKey.(interface {
		PublicKey() (key.Key, error)
	})
	if !ok {
		return nil, fmt.Errorf("classicalPrivateKey of type %T does not expose a public key", classicalPrivateKey)
	}
	classicalPubKey, err := classicalPrivPubKeyExposed.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("failed to get public key from classical private key: %v", err)
	}

	publicKey, err := NewPublicKey(mlDSAPubKey, classicalPubKey, idRequirement, parameters)
	if err != nil {
		return nil, fmt.Errorf("failed to create composite public key: %v", err)
	}

	return &PrivateKey{
		publicKey:           publicKey,
		mlDSAPrivateKey:     mlDSAPrivateKey,
		classicalPrivateKey: classicalPrivateKey,
	}, nil
}

func createPrivateKey(p key.Parameters, idRequirement uint32) (key.Key, error) {
	params, ok := p.(*Parameters)
	if !ok {
		return nil, fmt.Errorf("invalid parameters type: %T", p)
	}
	if err := validateParameters(params); err != nil {
		return nil, err
	}
	if !params.HasIDRequirement() && idRequirement != 0 {
		return nil, fmt.Errorf("idRequirement must be zero if parameters doesn't have an ID requirement")
	}

	mlDSAParams, err := parametersForMLDSA(params.MLDSAInstance())
	if err != nil {
		return nil, fmt.Errorf("failed to get ML-DSA parameters: %v", err)
	}
	mlDSAPrivKey, err := keygenregistry.CreateKey(mlDSAParams, 0) // ML-DSA part has no ID requirement
	if err != nil {
		return nil, fmt.Errorf("failed to create ML-DSA private key: %v", err)
	}

	classicalParams, err := parametersForClassicalAlgorithm(params.ClassicalAlgorithm())
	if err != nil {
		return nil, fmt.Errorf("failed to get classical parameters: %v", err)
	}
	classicalPrivKey, err := keygenregistry.CreateKey(classicalParams, 0) // Classical part has no ID requirement
	if err != nil {
		return nil, fmt.Errorf("failed to create classical private key: %v", err)
	}

	return NewPrivateKey(mlDSAPrivKey.(*mldsa.PrivateKey), classicalPrivKey, idRequirement, params)
}
