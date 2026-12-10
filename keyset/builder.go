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

package keyset

import (
	"fmt"
	"slices"

	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/key"
)

// Builder is used to build a [Handle].
//
// A Builder must be created with [NewBuilder] or [NewBuilderFromHandle].
// Constructors and mutating methods return *Builder for chaining. If an error
// occurs, the Builder records the first error, skips subsequent operations, and
// returns that error from [Builder.Build]. A failed Builder should be
// discarded.
//
// Builder is not safe for concurrent use.
type Builder struct {
	keyGenConfig KeyGenConfig
	entries      []*entry
	idGenerator  *idGenerator
	err          error
}

// NewBuilder creates a new [Builder] with the given [KeyGenConfig].
//
// If c is nil, the returned [Builder] records an error that is returned by
// [Builder.Build].
func NewBuilder(c KeyGenConfig) *Builder {
	if c == nil {
		return &Builder{err: fmt.Errorf("keyset.NewBuilder: nil KeyGenConfig")}
	}
	return &Builder{
		keyGenConfig: c,
		idGenerator:  newIDGenerator(),
	}
}

// NewBuilderFromHandle creates a new [Builder] initialized with the entries of
// h and using the given [KeyGenConfig].
//
// If h or c is nil, the returned [Builder] records an error that is returned by
// [Builder.Build].
func NewBuilderFromHandle(h *Handle, c KeyGenConfig) *Builder {
	if h == nil {
		return &Builder{err: fmt.Errorf("keyset.NewBuilderFromHandle: nil handle")}
	}
	if c == nil {
		return &Builder{err: fmt.Errorf("keyset.NewBuilderFromHandle: nil KeyGenConfig")}
	}
	entries := fromKeysetEntries(h.entries)
	idg := newIDGenerator()
	for _, e := range entries {
		idg.setUsed(e.fixedID)
	}
	return &Builder{
		keyGenConfig: c,
		entries:      entries,
		idGenerator:  idg,
	}
}

// AddNewKeyFromParameters generates a new key from p and appends it to the
// [Builder] in call order.
//
// If p has an ID requirement, the key is generated with the ID given with
// [WithFixedID], if any, or with a new random ID otherwise. Because keys are
// appended in order, callers that need a newly assigned random key ID can read
// it from the built [Handle] via [Handle.Entry] at index h.Len() - 1 and
// [Entry.KeyID].
//
// If an error occurs, it is recorded on the [Builder] and returned by
// [Builder.Build]. If the [Builder] already has an error, this method is a
// no-op and returns b.
func (b *Builder) AddNewKeyFromParameters(p key.Parameters, opts ...KeyOpts) *Builder {
	if b.err != nil {
		return b
	}
	if p == nil {
		b.err = fmt.Errorf("keyset.Builder: nil parameters")
		return b
	}
	// Apply options before key generation so we know any WithFixedID value to
	// pass as idRequirement and reject invalid options before generating a key.
	e := &entry{status: Enabled}
	if err := applyKeyOpts(e, opts...); err != nil {
		b.err = err
		return b
	}
	keyID, err := b.keyIDForEntry(e)
	if err != nil {
		b.err = err
		return b
	}
	idRequirement := uint32(0)
	if p.HasIDRequirement() {
		idRequirement = keyID
	}
	k, err := b.keyGenConfig.KeyFromParameters(p, idRequirement, internalapi.Token{})
	if err != nil {
		b.err = fmt.Errorf("keyset.Builder: %v", err)
		return b
	}
	e.key = k
	e.fixedID = keyID
	b.commitEntry(e)
	return b
}

// AddKey appends k to the [Builder] in call order.
//
// If an error occurs, it is recorded on the [Builder] and returned by
// [Builder.Build]. If the [Builder] already has an error, this method is a
// no-op and returns b.
func (b *Builder) AddKey(k key.Key, opts ...KeyOpts) *Builder {
	if b.err != nil {
		return b
	}
	if k == nil {
		b.err = fmt.Errorf("keyset.Builder: nil key")
		return b
	}
	e := &entry{key: k, status: Enabled}
	if err := applyKeyOpts(e, opts...); err != nil {
		b.err = err
		return b
	}
	if idReq, isRequired := k.IDRequirement(); isRequired {
		if e.hasFixedID && e.fixedID != idReq {
			b.err = fmt.Errorf("keyset.Builder: key requires ID %d, but WithFixedID was given ID %d", idReq, e.fixedID)
			return b
		}
		e.fixedID = idReq
		e.hasFixedID = true
	}
	keyID, err := b.keyIDForEntry(e)
	if err != nil {
		b.err = err
		return b
	}
	e.fixedID = keyID
	b.commitEntry(e)
	return b
}

// SetPrimary sets the key with the given keyID as the primary key. The primary
// flag moves from the previous primary key, if any, which keeps its status (for
// example, stays [Enabled]).
//
// If keyID is not found or the key is not [Enabled], the error is recorded on
// the [Builder] and returned by [Builder.Build]. If the [Builder] already has
// an error, this method is a no-op and returns b.
func (b *Builder) SetPrimary(keyID uint32) *Builder {
	if b.err != nil {
		return b
	}
	e, _, err := b.findEntry(keyID)
	if err != nil {
		b.err = err
		return b
	}
	if e.status != Enabled {
		b.err = fmt.Errorf("keyset.Builder: primary key must be enabled")
		return b
	}
	for _, other := range b.entries {
		other.isPrimary = false
	}
	e.isPrimary = true
	return b
}

// SetStatus sets the status of the key with the given keyID.
//
// If s is not a valid status, keyID is not found, or the key is the primary key
// and s is not [Enabled], the error is recorded on the [Builder] and returned
// by [Builder.Build]. If the [Builder] already has an error, this method is a
// no-op and returns b.
func (b *Builder) SetStatus(keyID uint32, s KeyStatus) *Builder {
	if b.err != nil {
		return b
	}
	if err := validateKeyStatus(s); err != nil {
		b.err = err
		return b
	}
	e, _, err := b.findEntry(keyID)
	if err != nil {
		b.err = err
		return b
	}
	if e.isPrimary && s != Enabled {
		b.err = fmt.Errorf("keyset.Builder: primary key must be enabled")
		return b
	}
	e.status = s
	return b
}

// Delete deletes the key with the given keyID from the [Builder].
//
// The ID of a deleted key is not reused for new keys added to this [Builder].
// If keyID is not found or the key is the primary key, the error is recorded on
// the [Builder] and returned by [Builder.Build]. If the [Builder] already has
// an error, this method is a no-op and returns b.
func (b *Builder) Delete(keyID uint32) *Builder {
	if b.err != nil {
		return b
	}
	e, i, err := b.findEntry(keyID)
	if err != nil {
		b.err = err
		return b
	}
	if e.isPrimary {
		b.err = fmt.Errorf("keyset.Builder: cannot delete the primary key")
		return b
	}
	b.entries = slices.Delete(b.entries, i, i+1)
	return b
}

// Build creates a new [Handle] from the [Builder] with the given options.
//
// Returns any error recorded by [NewBuilder], [NewBuilderFromHandle], or
// previous mutating methods, or an error if the [Builder] is empty, if there is
// not exactly one primary key, if the primary key is not enabled, or if opts
// are invalid.
func (b *Builder) Build(opts ...Option) (*Handle, error) {
	if b.err != nil {
		return nil, b.err
	}
	entries := make([]*Entry, len(b.entries))
	for i, e := range b.entries {
		entries[i] = newUnmonitoredEntry(e.key, e.isPrimary, e.fixedID, e.status)
	}
	return newFromEntries(entries, opts...)
}

func (b *Builder) findEntry(keyID uint32) (*entry, int, error) {
	i := slices.IndexFunc(b.entries, func(e *entry) bool {
		return e.fixedID == keyID
	})
	if i == -1 {
		return nil, -1, fmt.Errorf("keyset.Builder: key with ID %d not found", keyID)
	}
	return b.entries[i], i, nil
}

func (b *Builder) keyIDForEntry(e *entry) (uint32, error) {
	if e.hasFixedID {
		if !b.idGenerator.canUse(e.fixedID) {
			return 0, fmt.Errorf("keyset.Builder: key ID %d is already used", e.fixedID)
		}
		return e.fixedID, nil
	}
	return b.idGenerator.next(), nil
}

func (b *Builder) commitEntry(e *entry) {
	b.idGenerator.setUsed(e.fixedID)
	if e.isPrimary {
		for _, other := range b.entries {
			other.isPrimary = false
		}
	}
	b.entries = append(b.entries, e)
}

func validateKeyStatus(s KeyStatus) error {
	switch s {
	case Enabled, Disabled, Destroyed:
		return nil
	default:
		return fmt.Errorf("keyset.Builder: invalid key status %v", s)
	}
}

func applyKeyOpts(e *entry, opts ...KeyOpts) error {
	for _, opt := range opts {
		if opt == nil {
			return fmt.Errorf("keyset.Builder: nil option")
		}
		opt.apply(e)
	}
	if err := validateKeyStatus(e.status); err != nil {
		return err
	}
	if e.isPrimary && e.status != Enabled {
		return fmt.Errorf("keyset.Builder: primary key must be enabled")
	}
	return nil
}
