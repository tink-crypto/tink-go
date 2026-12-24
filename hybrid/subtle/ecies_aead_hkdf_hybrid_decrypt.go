// Copyright 2020 Google LLC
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

package subtle

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"

	tinksubtle "github.com/tink-crypto/tink-go/v2/subtle"
	"github.com/tink-crypto/tink-go/v2/tink"
)

// ECIESAEADHKDFHybridDecrypt is an instance of ECIES decryption with HKDF-KEM (key encapsulation mechanism)
// and AEAD-DEM (data encapsulation mechanism).
type ECIESAEADHKDFHybridDecrypt struct {
	privateKey   *ECPrivateKey
	hkdfSalt     []byte
	hkdfHMACAlgo string
	pointFormat  string
	demHelper    EciesAEADHKDFDEMHelper
}

// NewECIESAEADHKDFHybridDecrypt returns ECIES decryption construct with HKDF-KEM (key encapsulation mechanism)
// and AEAD-DEM (data encapsulation mechanism).
func NewECIESAEADHKDFHybridDecrypt(pvt *ECPrivateKey, hkdfSalt []byte, hkdfHMACAlgo string, ptFormat string, demHelper EciesAEADHKDFDEMHelper) (*ECIESAEADHKDFHybridDecrypt, error) {
	if pvt == nil {
		return nil, errors.New("ecies_aead_hkdf_hybrid_decrypt: private key is nil")
	}
	if err := validateCurve(pvt.PublicKey.Curve); err != nil {
		return nil, fmt.Errorf("ecies_aead_hkdf_hybrid_decrypt: %v", err)
	}
	c, err := GetCurve(pvt.PublicKey.Curve.Params().Name)
	if err != nil {
		return nil, err
	}
	if err := validatePrivateScalar(c, pvt.D); err != nil {
		return nil, fmt.Errorf("ecies_aead_hkdf_hybrid_decrypt: %v", err)
	}
	if tinksubtle.GetHashFunc(hkdfHMACAlgo) == nil {
		return nil, fmt.Errorf("ecies_aead_hkdf_hybrid_decrypt: invalid hash algorithm: %s", hkdfHMACAlgo)
	}
	if _, err := encodingSizeInBytes(c, ptFormat); err != nil {
		return nil, fmt.Errorf("ecies_aead_hkdf_hybrid_decrypt: %v", err)
	}
	if demHelper == nil {
		return nil, errors.New("ecies_aead_hkdf_hybrid_decrypt: DEM helper is nil")
	}
	pubPoint := ECPoint{}
	if pvt.PublicKey.Point.X != nil {
		pubPoint.X = new(big.Int).Set(pvt.PublicKey.Point.X)
	}
	if pvt.PublicKey.Point.Y != nil {
		pubPoint.Y = new(big.Int).Set(pvt.PublicKey.Point.Y)
	}
	return &ECIESAEADHKDFHybridDecrypt{
		privateKey: &ECPrivateKey{
			PublicKey: ECPublicKey{
				Curve: c,
				Point: pubPoint,
			},
			D: new(big.Int).Set(pvt.D),
		},
		hkdfSalt:     bytes.Clone(hkdfSalt),
		hkdfHMACAlgo: hkdfHMACAlgo,
		pointFormat:  ptFormat,
		demHelper:    demHelper,
	}, nil
}

// Decrypt is used to decrypt using ECIES with a HKDF-KEM and AEAD-DEM mechanisms.
func (e *ECIESAEADHKDFHybridDecrypt) Decrypt(ciphertext, contextInfo []byte) ([]byte, error) {
	if e == nil || e.privateKey == nil || e.privateKey.PublicKey.Curve == nil || e.demHelper == nil {
		return nil, errors.New("ecies_aead_hkdf_hybrid_decrypt: uninitialized decryptor")
	}
	curve := e.privateKey.PublicKey.Curve
	headerSize, err := encodingSizeInBytes(curve, e.pointFormat)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < headerSize {
		return nil, errors.New("ciphertext too short")
	}
	kemBytes := ciphertext[:headerSize]
	ct := ciphertext[headerSize:]
	rKem := &ECIESHKDFRecipientKem{
		recipientPrivateKey: e.privateKey,
	}
	symmetricKey, err := rKem.decapsulate(kemBytes, e.hkdfHMACAlgo, e.hkdfSalt, contextInfo, e.demHelper.GetSymmetricKeySize(), e.pointFormat)
	if err != nil {
		return nil, err
	}
	prim, err := e.demHelper.GetAEADOrDAEAD(symmetricKey)
	if err != nil {
		return nil, err
	}
	switch a := prim.(type) {
	case tink.AEAD:
		return a.Decrypt(ct, []byte{})
	case tink.DeterministicAEAD:
		return a.DecryptDeterministically(ct, []byte{})
	default:
		return nil, errors.New("Internal error: unexpected primitive type")
	}
}
