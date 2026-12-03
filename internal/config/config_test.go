// Copyright 2024 Google LLC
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

package config_test

import (
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/key"
)

type testParameters0 struct{}

func (tp testParameters0) HasIDRequirement() bool { return false }
func (tp testParameters0) Equal(other key.Parameters) bool {
	return false
}

type testKey0 struct{}

func (tk testKey0) Parameters() key.Parameters                { return new(testParameters0) }
func (tk testKey0) IDRequirement() (id uint32, required bool) { return 0, false }
func (tk testKey0) Equal(other key.Key) bool                  { return false }

type testPrimitive0 struct{}

type testParameters1 struct{}

func (tp testParameters1) HasIDRequirement() bool { return false }
func (tp testParameters1) Equal(other key.Parameters) bool {
	return false
}

func primitive0Constructor(k key.Key) (any, error) { return testPrimitive0{}, nil }

type testKey1 struct{}

func (tk testKey1) Parameters() key.Parameters                { return new(testParameters1) }
func (tk testKey1) IDRequirement() (id uint32, required bool) { return 0, false }
func (tk testKey1) Equal(other key.Key) bool                  { return false }

type testPrimitive1 struct{}

type testKeyUnregistered struct{}

func (tk testKeyUnregistered) Parameters() key.Parameters                { return new(testParameters1) }
func (tk testKeyUnregistered) IDRequirement() (id uint32, required bool) { return 0, false }
func (tk testKeyUnregistered) Equal(other key.Key) bool                  { return false }

func primitive1Constructor(k key.Key) (any, error) { return testPrimitive1{}, nil }

func TestConfigLegacyPrimitiveFromKeyWorks(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := builder.RegisterLegacyPrimitiveConstructor(reflect.TypeFor[testKey0](), primitive0Constructor, token); err != nil {
		t.Fatalf("builder.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}

	config := builder.Build()

	p0, err := config.LegacyPrimitiveFromKey(testKey0{}, token)
	if err != nil {
		t.Fatalf("config.LegacyPrimitiveFromKey() err = %v, want nil", err)
	}
	if reflect.TypeOf(p0) != reflect.TypeFor[testPrimitive0]() {
		t.Errorf("Wrong primitive returned: got %T, want testPrimitive0", p0)
	}
}

const (
	typeURL0 = "type_url_0"
	typeURL1 = "type_url_1"
)

func TestMultiplePrimitiveConstructors(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := builder.RegisterLegacyPrimitiveConstructor(reflect.TypeFor[testKey0](), primitive0Constructor, token); err != nil {
		t.Fatalf("builder.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}
	if err := builder.RegisterLegacyPrimitiveConstructor(reflect.TypeFor[testKey1](), primitive1Constructor, token); err != nil {
		t.Fatalf("builder.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}

	config := builder.Build()

	p0, err := config.LegacyPrimitiveFromKey(testKey0{}, token)
	if err != nil {
		t.Fatalf("builder.LegacyPrimitiveFromKey() err = %v, want nil", err)
	}
	if reflect.TypeOf(p0) != reflect.TypeFor[testPrimitive0]() {
		t.Errorf("Wrong primitive returned: got %T, want testPrimitive0", p0)
	}
	p1, err := config.LegacyPrimitiveFromKey(testKey1{}, token)
	if err != nil {
		t.Fatalf("builder.LegacyPrimitiveFromKey() err = %v, want nil", err)
	}
	if reflect.TypeOf(p1) != reflect.TypeFor[testPrimitive1]() {
		t.Errorf("Wrong primitive returned: got %T, want testPrimitive0", p1)
	}
}

func TestRegisterLegacyPrimitiveConstructor_FailsOnDuplicate(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := builder.RegisterLegacyPrimitiveConstructor(reflect.TypeFor[testKey1](), primitive1Constructor, token); err != nil {
		t.Fatalf("builder.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}

	// Register another primitiveCreator for the same key type fails.
	if err := builder.RegisterLegacyPrimitiveConstructor(reflect.TypeFor[testKey1](), primitive0Constructor, token); err == nil {
		t.Errorf("builder.RegisterLegacyPrimitiveConstructor() err = nil, want error")
	}
}

func TestUnregisteredPrimitive(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := builder.RegisterLegacyPrimitiveConstructor(reflect.TypeFor[testKey0](), primitive0Constructor, token); err != nil {
		t.Fatalf("builder.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}
	config := builder.Build()

	res, err := config.LegacyPrimitiveFromKey(testKeyUnregistered{}, token)
	if err == nil {
		t.Errorf("config.LegacyPrimitiveFromKey() err = nil, want error")
	}
	if res != nil {
		t.Errorf("config.LegacyPrimitiveFromKey() return value = %v, want nil", res)
	}
}

func TestConfigV0_ConfigIsDeepcopied(t *testing.T) {
	builder := config.NewBuilder()

	if err := builder.RegisterLegacyPrimitiveConstructor(reflect.TypeFor[*testKey0](), primitive0Constructor, internalapi.Token{}); err != nil {
		t.Fatalf("builder.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}

	config := builder.Build()
	if _, err := config.LegacyPrimitiveFromKey(&testKey0{}, internalapi.Token{}); err != nil {
		t.Fatalf("config.LegacyPrimitiveFromKey() err=%v, want nil", err)
	}
	if _, err := config.LegacyPrimitiveFromKey(&testKey1{}, internalapi.Token{}); err == nil {
		t.Fatalf("config.LegacyPrimitiveFromKey() err=nil, want error")
	}

	if err := builder.RegisterLegacyPrimitiveConstructor(reflect.TypeFor[*testKey1](), primitive1Constructor, internalapi.Token{}); err != nil {
		t.Fatalf("builder.RegisterLegacyPrimitiveConstructor() err=%v, want nil", err)
	}
	// This is not available in the original config.
	if _, err := config.LegacyPrimitiveFromKey(&testKey1{}, internalapi.Token{}); err == nil {
		t.Fatalf("config.LegacyPrimitiveFromKey() err=nil, want error")
	}

	config2 := builder.Build()
	if _, err := config2.LegacyPrimitiveFromKey(&testKey1{}, internalapi.Token{}); err != nil {
		t.Fatalf("config.LegacyPrimitiveFromKey() err=%v, want nil", err)
	}
}

func TestConfigPrimitiveFromKeyWorks(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](builder, primitive0Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor() err = %v, want nil", err)
	}

	c := builder.Build()

	p0, err := c.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive0](), token)
	if err != nil {
		t.Fatalf("c.PrimitiveFromKey() err = %v, want nil", err)
	}
	if _, ok := p0.(testPrimitive0); !ok {
		t.Errorf("c.PrimitiveFromKey() = %T, want testPrimitive0", p0)
	}
}

func TestMultiplePrimitivesForSameKeyType(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](builder, primitive0Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKey0, testPrimitive0]() err = %v, want nil", err)
	}
	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive1](builder, primitive1Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKey0, testPrimitive1]() err = %v, want nil", err)
	}

	c := builder.Build()

	p0, err := c.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive0](), token)
	if err != nil {
		t.Fatalf("c.PrimitiveFromKey(testKey0, testPrimitive0) err = %v, want nil", err)
	}
	if _, ok := p0.(testPrimitive0); !ok {
		t.Errorf("c.PrimitiveFromKey(testKey0, testPrimitive0) = %T, want testPrimitive0", p0)
	}

	p1, err := c.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive1](), token)
	if err != nil {
		t.Fatalf("c.PrimitiveFromKey(testKey0, testPrimitive1) err = %v, want nil", err)
	}
	if _, ok := p1.(testPrimitive1); !ok {
		t.Errorf("c.PrimitiveFromKey(testKey0, testPrimitive1) = %T, want testPrimitive1", p1)
	}
}

func TestAddDuplicatePrimitiveConstructorFails(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](builder, primitive0Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor() err = %v, want nil", err)
	}
	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](builder, primitive1Constructor, token); err == nil {
		t.Errorf("config.AddPrimitiveConstructor(duplicate) err = nil, want error")
	}
}

func TestAddPrimitiveConstructorRejectsNilBuilderOrConstructor(t *testing.T) {
	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](nil, primitive0Constructor, internalapi.Token{}); err == nil {
		t.Errorf("config.AddPrimitiveConstructor[testKey0, testPrimitive0](nil, token) err = nil, want error")
	}
	builder := config.NewBuilder()
	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](builder, nil, internalapi.Token{}); err == nil {
		t.Errorf("config.AddPrimitiveConstructor[testKey0, testPrimitive0](nil, token) err = nil, want error")
	}
}

func TestPrimitiveFromKey_UnregisteredKeyOrPrimitiveTypeFails(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](builder, primitive0Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor() err = %v, want nil", err)
	}
	c := builder.Build()

	// Unregistered primitive type for a registered key type fails.
	if got, err := c.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive1](), token); err == nil {
		t.Errorf("c.PrimitiveFromKey(testKey0, testPrimitive1) = %v, nil; want error", got)
	}
	// Unregistered key type fails.
	if got, err := c.PrimitiveFromKey(testKeyUnregistered{}, reflect.TypeFor[testPrimitive0](), token); err == nil {
		t.Errorf("c.PrimitiveFromKey(testKeyUnregistered, testPrimitive0) = %v, nil; want error", got)
	}
}

func TestLegacyAndTypedMapsAreIndependent(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := builder.RegisterLegacyPrimitiveConstructor(reflect.TypeFor[testKey0](), primitive0Constructor, token); err != nil {
		t.Fatalf("builder.RegisterLegacyPrimitiveConstructor(testKey0) err = %v, want nil", err)
	}
	if err := config.AddPrimitiveConstructor[testKey1, testPrimitive1](builder, primitive1Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKey1, testPrimitive1]() err = %v, want nil", err)
	}
	// Register the same key type, testKey0, in the typed map too, with a
	// different constructor, to exercise the same key type registered in both
	// maps.
	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive1](builder, primitive1Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKey0, testPrimitive1]() err = %v, want nil", err)
	}

	c := builder.Build()

	// testKey0 is registered in both maps; each lookup uses its own constructor.
	legacyP, err := c.LegacyPrimitiveFromKey(testKey0{}, token)
	if err != nil {
		t.Fatalf("c.LegacyPrimitiveFromKey(testKey0) err = %v, want nil", err)
	}
	if _, ok := legacyP.(testPrimitive0); !ok {
		t.Errorf("c.LegacyPrimitiveFromKey(testKey0) = %T, want testPrimitive0", legacyP)
	}
	typedP, err := c.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive1](), token)
	if err != nil {
		t.Fatalf("c.PrimitiveFromKey(testKey0, testPrimitive1) err = %v, want nil", err)
	}
	if _, ok := typedP.(testPrimitive1); !ok {
		t.Errorf("c.PrimitiveFromKey(testKey0, testPrimitive1) = %T, want testPrimitive1", typedP)
	}

	// Registered via RegisterLegacyPrimitiveConstructor only: not found by
	// PrimitiveFromKey.
	if got, err := c.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive0](), token); err == nil {
		t.Errorf("c.PrimitiveFromKey(testKey0, testPrimitive0) = %v, nil; want error", got)
	}
	// Registered via config.AddPrimitiveConstructor: not found by LegacyPrimitiveFromKey.
	if got, err := c.LegacyPrimitiveFromKey(testKey1{}, token); err == nil {
		t.Errorf("c.LegacyPrimitiveFromKey(testKey1) = %v, nil; want error", got)
	}
}

func TestBuildCopiesTypedMap(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddPrimitiveConstructor[*testKey0, testPrimitive0](builder, primitive0Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[*testKey0, testPrimitive0]() err = %v, want nil", err)
	}

	c1 := builder.Build()
	if _, err := c1.PrimitiveFromKey(&testKey0{}, reflect.TypeFor[testPrimitive0](), token); err != nil {
		t.Fatalf("c1.PrimitiveFromKey(*testKey0, testPrimitive0) err = %v, want nil", err)
	}
	if _, err := c1.PrimitiveFromKey(&testKey0{}, reflect.TypeFor[testPrimitive1](), token); err == nil {
		t.Fatalf("c1.PrimitiveFromKey(*testKey0, testPrimitive1) err = nil, want error")
	}

	if err := config.AddPrimitiveConstructor[*testKey0, testPrimitive1](builder, primitive1Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[*testKey0, testPrimitive1]() err = %v, want nil", err)
	}
	// Not visible in c1 built prior to registration.
	if _, err := c1.PrimitiveFromKey(&testKey0{}, reflect.TypeFor[testPrimitive1](), token); err == nil {
		t.Errorf("c1.PrimitiveFromKey(*testKey0, testPrimitive1) err = nil, want error")
	}

	c2 := builder.Build()
	if _, err := c2.PrimitiveFromKey(&testKey0{}, reflect.TypeFor[testPrimitive1](), token); err != nil {
		t.Errorf("c2.PrimitiveFromKey(*testKey0, testPrimitive1) err = %v, want nil", err)
	}
}

type testParamsWithID struct {
	id string
}

func (p testParamsWithID) HasIDRequirement() bool { return true }
func (p testParamsWithID) Equal(other key.Parameters) bool {
	o, ok := other.(testParamsWithID)
	return ok && p.id == o.id
}

type testKeyWithID struct {
	params        testParamsWithID
	idRequirement uint32
}

func (k testKeyWithID) Parameters() key.Parameters                { return k.params }
func (k testKeyWithID) IDRequirement() (id uint32, required bool) { return k.idRequirement, true }
func (k testKeyWithID) Equal(other key.Key) bool {
	o, ok := other.(testKeyWithID)
	return ok && k.params.Equal(o.params) && k.idRequirement == o.idRequirement
}

func createTestKeyWithID(params key.Parameters, idRequirement uint32) (key.Key, error) {
	p, ok := params.(testParamsWithID)
	if !ok {
		return nil, fmt.Errorf("unexpected params type %T", params)
	}
	return testKeyWithID{params: p, idRequirement: idRequirement}, nil
}

func createTestKey0(params key.Parameters, _ uint32) (key.Key, error) {
	if _, ok := params.(testParameters0); !ok {
		return nil, fmt.Errorf("unexpected params type %T", params)
	}
	return testKey0{}, nil
}

func TestKeyFromParameters(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddKeyCreator[testParamsWithID](builder, createTestKeyWithID, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParamsWithID]() err = %v, want nil", err)
	}
	if err := config.AddKeyCreator[testParameters0](builder, createTestKey0, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParameters0]() err = %v, want nil", err)
	}
	c := builder.Build()

	params := testParamsWithID{id: "params_0"}
	const idReq = uint32(0x01020304)
	got, err := c.KeyFromParameters(params, idReq, token)
	if err != nil {
		t.Fatalf("c.KeyFromParameters(%v, %#x) err = %v, want nil", params, idReq, err)
	}
	want := testKeyWithID{params: params, idRequirement: idReq}
	if !got.Equal(want) {
		t.Errorf("c.KeyFromParameters(%v, %#x) = %v, want %v", params, idReq, got, want)
	}
	gotID, gotRequired := got.IDRequirement()
	if gotID != idReq || !gotRequired {
		t.Errorf("got.IDRequirement() = (%#x, %v), want (%#x, true)", gotID, gotRequired, idReq)
	}

	got0, err := c.KeyFromParameters(testParameters0{}, 0, token)
	if err != nil {
		t.Fatalf("c.KeyFromParameters(testParameters0{}, 0) err = %v, want nil", err)
	}
	if _, ok := got0.(testKey0); !ok {
		t.Errorf("c.KeyFromParameters(testParameters0{}, 0) = %T, want testKey0", got0)
	}
}

func TestKeyFromParametersFails(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddKeyCreator[testParameters0](builder, createTestKey0, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParameters0]() err = %v, want nil", err)
	}
	c := builder.Build()

	if got, err := c.KeyFromParameters(nil, 0, token); err == nil {
		t.Errorf("c.KeyFromParameters(nil, 0) = %v, nil; want error", got)
	}
	if got, err := c.KeyFromParameters(testParameters1{}, 123, token); err == nil {
		t.Errorf("c.KeyFromParameters(testParameters1{}, 123) = %v, nil; want error", got)
	}
}

func TestKeyFromParametersPropagatesCreatorError(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}
	errCreator := errors.New("creator failure")

	creator := func(key.Parameters, uint32) (key.Key, error) {
		return nil, errCreator
	}
	if err := config.AddKeyCreator[testParameters0](builder, creator, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParameters0]() err = %v, want nil", err)
	}
	c := builder.Build()

	_, err := c.KeyFromParameters(testParameters0{}, 42, token)
	if !errors.Is(err, errCreator) {
		t.Errorf("c.KeyFromParameters(testParameters0{}, 42) err = %v, want %v", err, errCreator)
	}
}

func TestAddKeyCreatorRejectsNilBuilderOrCreator(t *testing.T) {
	tests := []struct {
		name    string
		builder *config.Builder
		creator func(key.Parameters, uint32) (key.Key, error)
	}{
		{
			name:    "nil_builder",
			builder: nil,
			creator: createTestKey0,
		},
		{
			name:    "nil_creator",
			builder: config.NewBuilder(),
			creator: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.AddKeyCreator[testParameters0](tc.builder, tc.creator, internalapi.Token{}); err == nil {
				t.Errorf("config.AddKeyCreator[testParameters0](builder==nil:%v, creator==nil:%v) err = nil, want error", tc.builder == nil, tc.creator == nil)
			}
		})
	}
}

func TestAddDuplicateKeyCreatorFails(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddKeyCreator[testParamsWithID](builder, createTestKeyWithID, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParamsWithID]() err = %v, want nil", err)
	}
	if err := config.AddKeyCreator[testParamsWithID](builder, createTestKeyWithID, token); err == nil {
		t.Errorf("config.AddKeyCreator[testParamsWithID](duplicate) err = nil, want error")
	}
}

func TestZeroValueBuilderAndImmutability(t *testing.T) {
	token := internalapi.Token{}
	var b config.Builder

	// Building a zero-value Builder produces a valid empty Config.
	empty := b.Build()
	if got, err := empty.LegacyPrimitiveFromKey(testKey0{}, token); err == nil {
		t.Errorf("empty.LegacyPrimitiveFromKey(testKey0{}) = %v, nil; want error", got)
	}
	if got, err := empty.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive0](), token); err == nil {
		t.Errorf("empty.PrimitiveFromKey(testKey0{}, testPrimitive0) = %v, nil; want error", got)
	}
	if got, err := empty.KeyFromParameters(testParamsWithID{id: "v0"}, 10, token); err == nil {
		t.Errorf("empty.KeyFromParameters(testParamsWithID, 10) = %v, nil; want error", got)
	}

	// Registering on the zero-value Builder works across all registration functions.
	if err := b.RegisterLegacyPrimitiveConstructor(reflect.TypeFor[testKey0](), primitive0Constructor, token); err != nil {
		t.Fatalf("b.RegisterLegacyPrimitiveConstructor(testKey0) err = %v, want nil", err)
	}
	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](&b, primitive0Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKey0, testPrimitive0](b, primitive0Constructor, token) err = %v, want nil", err)
	}
	if err := config.AddKeyCreator[testParamsWithID](&b, createTestKeyWithID, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParamsWithID]() err = %v, want nil", err)
	}

	// Mutating b after empty := b.Build() must not affect empty.
	if got, err := empty.KeyFromParameters(testParamsWithID{id: "v0"}, 10, token); err == nil {
		t.Errorf("empty.KeyFromParameters(testParamsWithID, 10) after Builder mutation = %v, nil; want error", got)
	}

	c1 := b.Build()
	if _, err := c1.LegacyPrimitiveFromKey(testKey0{}, token); err != nil {
		t.Fatalf("c1.LegacyPrimitiveFromKey(testKey0{}) err = %v, want nil", err)
	}
	if _, err := c1.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive0](), token); err != nil {
		t.Fatalf("c1.PrimitiveFromKey(testKey0{}, testPrimitive0) err = %v, want nil", err)
	}
	if _, err := c1.KeyFromParameters(testParamsWithID{id: "v0"}, 10, token); err != nil {
		t.Fatalf("c1.KeyFromParameters(testParamsWithID, 10) err = %v, want nil", err)
	}

	// Mutate b further and verify c1 remains unaffected.
	if err := config.AddKeyCreator[testParameters0](&b, createTestKey0, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParameters0]() err = %v, want nil", err)
	}
	if got, err := c1.KeyFromParameters(testParameters0{}, 0, token); err == nil {
		t.Errorf("c1.KeyFromParameters(testParameters0{}, 0) = %v, nil; want error", got)
	}

	// A newly built c2 sees the additional registration.
	c2 := b.Build()
	if _, err := c2.KeyFromParameters(testParameters0{}, 0, token); err != nil {
		t.Errorf("c2.KeyFromParameters(testParameters0{}, 0) err = %v, want nil", err)
	}
}

func TestConfigConcurrentUse(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddPrimitiveConstructor[testKeyWithID, testPrimitive0](builder, primitive0Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKeyWithID, testPrimitive0]() err = %v, want nil", err)
	}
	if err := config.AddKeyCreator[testParamsWithID](builder, createTestKeyWithID, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParamsWithID]() err = %v, want nil", err)
	}

	c := builder.Build()

	const numGoroutines = 16
	const numIterations = 50
	var wg sync.WaitGroup
	for g := range numGoroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range numIterations {
				idReq := uint32(g*1000 + i + 1)
				params := testParamsWithID{id: fmt.Sprintf("g%d_i%d", g, i)}

				createdKey, err := c.KeyFromParameters(params, idReq, token)
				if err != nil {
					t.Errorf("c.KeyFromParameters(%v, %d) err = %v, want nil", params, idReq, err)
					return
				}
				wantKey := testKeyWithID{params: params, idRequirement: idReq}
				if !createdKey.Equal(wantKey) {
					t.Errorf("c.KeyFromParameters(%v, %d) = %v, want %v", params, idReq, createdKey, wantKey)
					return
				}

				prim, err := c.PrimitiveFromKey(createdKey, reflect.TypeFor[testPrimitive0](), token)
				if err != nil {
					t.Errorf("c.PrimitiveFromKey(%v, testPrimitive0) err = %v, want nil", createdKey, err)
					return
				}
				if _, ok := prim.(testPrimitive0); !ok {
					t.Errorf("c.PrimitiveFromKey(%v, testPrimitive0) = %T, want testPrimitive0", createdKey, prim)
					return
				}
			}
		}()
	}
	wg.Wait()
}
