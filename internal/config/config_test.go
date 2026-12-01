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
	"reflect"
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

func TestRegisterDifferentPrimitiveConstructor(t *testing.T) {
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

	if err := builder.RegisterPrimitiveConstructor(reflect.TypeFor[testKey0](), reflect.TypeFor[testPrimitive0](), primitive0Constructor, token); err != nil {
		t.Fatalf("builder.RegisterPrimitiveConstructor() err = %v, want nil", err)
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

	if err := builder.RegisterPrimitiveConstructor(reflect.TypeFor[testKey0](), reflect.TypeFor[testPrimitive0](), primitive0Constructor, token); err != nil {
		t.Fatalf("builder.RegisterPrimitiveConstructor(testKey0, testPrimitive0) err = %v, want nil", err)
	}
	if err := builder.RegisterPrimitiveConstructor(reflect.TypeFor[testKey0](), reflect.TypeFor[testPrimitive1](), primitive1Constructor, token); err != nil {
		t.Fatalf("builder.RegisterPrimitiveConstructor(testKey0, testPrimitive1) err = %v, want nil", err)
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

func TestRegisterDuplicatePrimitiveConstructorFails(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := builder.RegisterPrimitiveConstructor(reflect.TypeFor[testKey0](), reflect.TypeFor[testPrimitive0](), primitive0Constructor, token); err != nil {
		t.Fatalf("builder.RegisterPrimitiveConstructor() err = %v, want nil", err)
	}
	if err := builder.RegisterPrimitiveConstructor(reflect.TypeFor[testKey0](), reflect.TypeFor[testPrimitive0](), primitive1Constructor, token); err == nil {
		t.Errorf("builder.RegisterPrimitiveConstructor(duplicate) err = nil, want error")
	}
}

func TestRegisterPrimitiveConstructorRejectsNil(t *testing.T) {
	for _, tc := range []struct {
		name          string
		keyType       reflect.Type
		primitiveType reflect.Type
		constructor   func(key.Key) (any, error)
	}{
		{
			name:          "nil keyType",
			keyType:       nil,
			primitiveType: reflect.TypeFor[testPrimitive0](),
			constructor:   primitive0Constructor,
		},
		{
			name:          "nil primitiveType",
			keyType:       reflect.TypeFor[testKey0](),
			primitiveType: nil,
			constructor:   primitive0Constructor,
		},
		{
			name:          "nil constructor",
			keyType:       reflect.TypeFor[testKey0](),
			primitiveType: reflect.TypeFor[testPrimitive0](),
			constructor:   nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			builder := config.NewBuilder()
			if err := builder.RegisterPrimitiveConstructor(tc.keyType, tc.primitiveType, tc.constructor, internalapi.Token{}); err == nil {
				t.Errorf("builder.RegisterPrimitiveConstructor(%v, %v, constructor) err = nil, want error", tc.keyType, tc.primitiveType)
			}
		})
	}
}

func TestPrimitiveFromKey_UnregisteredKeyOrPrimitiveTypeFails(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := builder.RegisterPrimitiveConstructor(reflect.TypeFor[testKey0](), reflect.TypeFor[testPrimitive0](), primitive0Constructor, token); err != nil {
		t.Fatalf("builder.RegisterPrimitiveConstructor() err = %v, want nil", err)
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
	if err := builder.RegisterPrimitiveConstructor(reflect.TypeFor[testKey1](), reflect.TypeFor[testPrimitive1](), primitive1Constructor, token); err != nil {
		t.Fatalf("builder.RegisterPrimitiveConstructor(testKey1, testPrimitive1) err = %v, want nil", err)
	}
	// Register the same key type, testKey0, in the typed map too, with a
	// different constructor, to exercise the same key type registered in both
	// maps.
	if err := builder.RegisterPrimitiveConstructor(reflect.TypeFor[testKey0](), reflect.TypeFor[testPrimitive1](), primitive1Constructor, token); err != nil {
		t.Fatalf("builder.RegisterPrimitiveConstructor(testKey0, testPrimitive1) err = %v, want nil", err)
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
	// Registered via RegisterPrimitiveConstructor: not found by LegacyPrimitiveFromKey.
	if got, err := c.LegacyPrimitiveFromKey(testKey1{}, token); err == nil {
		t.Errorf("c.LegacyPrimitiveFromKey(testKey1) = %v, nil; want error", got)
	}
}

func TestBuildCopiesTypedMap(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := builder.RegisterPrimitiveConstructor(reflect.TypeFor[*testKey0](), reflect.TypeFor[testPrimitive0](), primitive0Constructor, token); err != nil {
		t.Fatalf("builder.RegisterPrimitiveConstructor(*testKey0, testPrimitive0) err = %v, want nil", err)
	}

	c1 := builder.Build()
	if _, err := c1.PrimitiveFromKey(&testKey0{}, reflect.TypeFor[testPrimitive0](), token); err != nil {
		t.Fatalf("c1.PrimitiveFromKey(*testKey0, testPrimitive0) err = %v, want nil", err)
	}
	if _, err := c1.PrimitiveFromKey(&testKey0{}, reflect.TypeFor[testPrimitive1](), token); err == nil {
		t.Fatalf("c1.PrimitiveFromKey(*testKey0, testPrimitive1) err = nil, want error")
	}

	if err := builder.RegisterPrimitiveConstructor(reflect.TypeFor[*testKey0](), reflect.TypeFor[testPrimitive1](), primitive1Constructor, token); err != nil {
		t.Fatalf("builder.RegisterPrimitiveConstructor(*testKey0, testPrimitive1) err = %v, want nil", err)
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
