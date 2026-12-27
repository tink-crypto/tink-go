// Copyright 2022 Google LLC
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

package jwt

import (
	"fmt"

	"github.com/tink-crypto/tink-go/v2/internal/factoryutil"
	"github.com/tink-crypto/tink-go/v2/internal/registryconfig"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/monitoring"
)

type verifierAndKeyID struct {
	verifier Verifier
	keyID    uint32
}

// NewVerifier generates a new [jwt.Verifier] primitive with the
// global registry.
//
// Deprecated: Use [NewVerifierWithConfig] with jwtconfig.Config2026() instead.
func NewVerifier(handle *keyset.Handle) (Verifier, error) {
	return NewVerifierWithConfig(handle, &registryconfig.RegistryConfig{})
}

// NewVerifierWithConfig generates a new [jwt.Verifier] primitive
// with the provided [keyset.PrimitivesConfig].
func NewVerifierWithConfig(handle *keyset.Handle, config keyset.PrimitivesConfig) (Verifier, error) {
	if handle.Len() == 0 {
		return nil, fmt.Errorf("jwt_verifier_factory: empty or nil keyset handle")
	}
	logger, err := createVerifierLogger(handle)
	if err != nil {
		return nil, err
	}
	var verifiers []verifierAndKeyID
	for entry := range factoryutil.EnabledUnmonitoredEntries(handle) {
		p, isLegacyPrimitive, err := factoryutil.PrimitiveFromKey[Verifier](entry.Key(), config)
		if err != nil {
			return nil, err
		}
		if isLegacyPrimitive {
			// Something is wrong, this should not happen.
			return nil, fmt.Errorf("jwt_verifier_factory: full primitive is nil")
		}
		verifiers = append(verifiers, verifierAndKeyID{
			verifier: p,
			keyID:    entry.KeyID(),
		})
	}
	return &wrappedVerifier{
		verifiers: verifiers,
		logger:    logger,
	}, nil
}

func createVerifierLogger(kh *keyset.Handle) (monitoring.Logger, error) {
	factory, err := factoryutil.NewLoggerFactory(kh)
	if err != nil {
		return nil, err
	}
	return factory.CreateFor("jwtverify", "verify")
}

// wrappedVerifier is a JWT Verifier implementation that tries all the available
// verifiers and returns the first success, if any. It Logs success/filure.
type wrappedVerifier struct {
	verifiers []verifierAndKeyID
	logger    monitoring.Logger
}

var _ Verifier = (*wrappedVerifier)(nil)

func (w *wrappedVerifier) VerifyAndDecode(compact string, validator *Validator) (*VerifiedJWT, error) {
	if validator == nil {
		w.logger.LogFailure()
		return nil, fmt.Errorf("validator can't be nil")
	}
	var interestingErr error
	for _, verifierWithKeyID := range w.verifiers {
		verifier, keyID := verifierWithKeyID.verifier, verifierWithKeyID.keyID
		verifiedJWT, err := verifier.VerifyAndDecode(compact, validator)
		if err != nil {
			if err != errJwtVerification {
				// Any error that is not the generic errJwtVerification is considered
				// interesting.
				interestingErr = err
			}
			continue
		}
		w.logger.Log(keyID, 1)
		return verifiedJWT, nil
	}
	w.logger.LogFailure()
	if interestingErr != nil {
		return nil, interestingErr
	}
	return nil, errJwtVerification
}
