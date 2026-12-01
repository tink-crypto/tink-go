// Copyright 2025 Google LLC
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

package primitiveregistry_test

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/tink-crypto/tink-go/v2/internal/primitiveregistry"
	"github.com/tink-crypto/tink-go/v2/key"
)

type testParameters struct {
	key.Parameters
	hasIDRequirement bool
}

func (p *testParameters) HasIDRequirement() bool {
	return p.hasIDRequirement
}

func (p *testParameters) Equal(other key.Parameters) bool {
	otherP, ok := other.(*testParameters)
	if !ok {
		return false
	}
	return p.hasIDRequirement == otherP.hasIDRequirement
}

type testKey struct {
	key.Key
	params *testParameters
	id     uint32
}

func (k *testKey) Parameters() key.Parameters {
	return k.params
}

func (k *testKey) IDRequirement() (uint32, bool) {
	if k.params.HasIDRequirement() {
		return k.id, true
	}
	return 0, false
}

func (k *testKey) Equal(other key.Key) bool {
	otherK, ok := other.(*testKey)
	if !ok {
		return false
	}
	return k.id == otherK.id && k.params.Equal(otherK.params)
}

type testPrimitiveInterface interface {
	primitiveID() uint32
}

type testPrimitive struct {
	ID uint32
}

func (p *testPrimitive) primitiveID() uint32 {
	return p.ID
}

type anotherTestPrimitive struct {
	Label string
}

type anotherTestKey struct {
	key.Key
}

func (k *anotherTestKey) Parameters() key.Parameters {
	return nil
}

func (k *anotherTestKey) IDRequirement() (uint32, bool) {
	return 0, false
}

func (k *anotherTestKey) Equal(other key.Key) bool {
	_, ok := other.(*anotherTestKey)
	return ok
}

func testPrimitiveConstructor(k key.Key) (any, error) {
	testK, ok := k.(*testKey)
	if !ok {
		return nil, fmt.Errorf("unexpected key type: %T", k)
	}
	id, _ := testK.IDRequirement()
	return &testPrimitive{ID: id}, nil
}

func anotherTestPrimitiveConstructor(k key.Key) (any, error) {
	testK, ok := k.(*testKey)
	if !ok {
		return nil, fmt.Errorf("unexpected key type: %T", k)
	}
	id, _ := testK.IDRequirement()
	return &anotherTestPrimitive{Label: fmt.Sprintf("id-%d", id)}, nil
}

func TestRegisterLegacyPrimitiveConstructorAndPrimitive_Success(t *testing.T) {
	if err := primitiveregistry.RegisterLegacyPrimitiveConstructor[*testKey](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}
	defer primitiveregistry.UnregisterLegacyPrimitiveConstructor[*testKey]()
	k := &testKey{params: &testParameters{hasIDRequirement: true}, id: 123}
	p, err := primitiveregistry.LegacyPrimitiveFromKey(k)
	if err != nil {
		t.Fatalf("primitiveregistry.LegacyPrimitiveFromKey() err = %v, want nil", err)
	}
	testP, ok := p.(*testPrimitive)
	if !ok {
		t.Fatalf("primitive is not of type *testPrimitive")
	}
	if !cmp.Equal(testP, &testPrimitive{ID: 123}) {
		t.Errorf("primitiveregistry.LegacyPrimitiveFromKey() = %v, want %v", testP, &testPrimitive{ID: 123})
	}
}

func TestRegisterLegacyPrimitiveConstructor_SameConstructorTwiceIsNoOp(t *testing.T) {
	if err := primitiveregistry.RegisterLegacyPrimitiveConstructor[*testKey](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}
	defer primitiveregistry.UnregisterLegacyPrimitiveConstructor[*testKey]()
	if err := primitiveregistry.RegisterLegacyPrimitiveConstructor[*testKey](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}
}

func TestRegisterLegacyPrimitiveConstructor_FailsIfDifferentConstructorRegistered(t *testing.T) {
	if err := primitiveregistry.RegisterLegacyPrimitiveConstructor[*testKey](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}
	defer primitiveregistry.UnregisterLegacyPrimitiveConstructor[*testKey]()
	anotherConstructor := func(k key.Key) (any, error) {
		return nil, nil
	}
	if err := primitiveregistry.RegisterLegacyPrimitiveConstructor[*testKey](anotherConstructor); err == nil {
		t.Fatalf("primitiveregistry.RegisterLegacyPrimitiveConstructor() err = nil, want error")
	}
}

func TestPrimitive_Fails(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  key.Key
	}{
		{
			name: "anotherTestKey",
			key:  &anotherTestKey{},
		},
		{
			name: "nilKey",
			key:  nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := primitiveregistry.LegacyPrimitiveFromKey(tc.key); err == nil {
				t.Fatalf("primitiveregistry.LegacyPrimitiveFromKey() err = nil, want error")
			}
		})
	}
}

func TestUnregisterRemovesConstructor(t *testing.T) {
	if err := primitiveregistry.RegisterLegacyPrimitiveConstructor[*testKey](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterLegacyPrimitiveConstructor() err = %v, want nil", err)
	}
	k := &testKey{params: &testParameters{hasIDRequirement: true}, id: 123}
	if _, err := primitiveregistry.LegacyPrimitiveFromKey(k); err != nil {
		t.Fatalf("primitiveregistry.LegacyPrimitiveFromKey() err = %v, want nil", err)
	}
	primitiveregistry.UnregisterLegacyPrimitiveConstructor[*testKey]()
	if _, err := primitiveregistry.LegacyPrimitiveFromKey(k); err == nil {
		t.Fatalf("primitiveregistry.LegacyPrimitiveFromKey() err = nil, want error")
	}
}

func TestRegisterPrimitiveConstructorAndPrimitiveFromKey_Success(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *testPrimitive])
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive]() err = %v, want nil", err)
	}

	k := &testKey{params: &testParameters{hasIDRequirement: true}, id: 123}
	primitiveType := reflect.TypeFor[*testPrimitive]()
	p, err := primitiveregistry.PrimitiveFromKey(k, primitiveType)
	if err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) err = %v, want nil", k, primitiveType, err)
	}
	got, ok := p.(*testPrimitive)
	if !ok {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) = %T, want *testPrimitive", k, primitiveType, p)
	}
	want := &testPrimitive{ID: 123}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%v, %v) returned unexpected diff (-want +got):\n%s", k, primitiveType, diff)
	}
}

func TestRegisterPrimitiveConstructor_InterfacePrimitiveType(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, testPrimitiveInterface])
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, testPrimitiveInterface](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, testPrimitiveInterface]() err = %v, want nil", err)
	}

	k := &testKey{params: &testParameters{hasIDRequirement: true}, id: 123}
	ifaceType := reflect.TypeFor[testPrimitiveInterface]()
	p, err := primitiveregistry.PrimitiveFromKey(k, ifaceType)
	if err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) err = %v, want nil", k, ifaceType, err)
	}
	got, ok := p.(testPrimitiveInterface)
	if !ok {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) = %T, want testPrimitiveInterface", k, ifaceType, p)
	}
	var want testPrimitiveInterface = &testPrimitive{ID: 123}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%v, %v) returned unexpected diff (-want +got):\n%s", k, ifaceType, diff)
	}

	// Lookup by the concrete type does not match the interface registration.
	concreteType := reflect.TypeFor[*testPrimitive]()
	if gotConcrete, err := primitiveregistry.PrimitiveFromKey(k, concreteType); err == nil {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%v, %v) = %v, nil; want error", k, concreteType, gotConcrete)
	}
}

func TestRegisterPrimitiveConstructor_MultiplePrimitivesForSameKeyType(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *testPrimitive])
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *anotherTestPrimitive])
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive]() err = %v, want nil", err)
	}
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *anotherTestPrimitive](anotherTestPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *anotherTestPrimitive]() err = %v, want nil", err)
	}

	k := &testKey{params: &testParameters{hasIDRequirement: true}, id: 123}

	p1Type := reflect.TypeFor[*testPrimitive]()
	p1, err := primitiveregistry.PrimitiveFromKey(k, p1Type)
	if err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) err = %v, want nil", k, p1Type, err)
	}
	got1, ok := p1.(*testPrimitive)
	if !ok {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) = %T, want *testPrimitive", k, p1Type, p1)
	}
	want1 := &testPrimitive{ID: 123}
	if diff := cmp.Diff(want1, got1); diff != "" {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%v, %v) returned unexpected diff (-want +got):\n%s", k, p1Type, diff)
	}

	p2Type := reflect.TypeFor[*anotherTestPrimitive]()
	p2, err := primitiveregistry.PrimitiveFromKey(k, p2Type)
	if err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) err = %v, want nil", k, p2Type, err)
	}
	got2, ok := p2.(*anotherTestPrimitive)
	if !ok {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) = %T, want *anotherTestPrimitive", k, p2Type, p2)
	}
	want2 := &anotherTestPrimitive{Label: "id-123"}
	if diff := cmp.Diff(want2, got2); diff != "" {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%v, %v) returned unexpected diff (-want +got):\n%s", k, p2Type, diff)
	}
}

func TestRegisterPrimitiveConstructor_SameConstructorTwiceIsNoOp(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *testPrimitive])
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive]() err = %v, want nil", err)
	}
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](testPrimitiveConstructor); err != nil {
		t.Errorf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](same) err = %v, want nil", err)
	}
}

func TestRegisterPrimitiveConstructor_NilConstructorFails(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *testPrimitive])
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](nil); err == nil {
		t.Errorf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](nil) err = nil, want error")
	}
}

func TestRegisterPrimitiveConstructor_FailsIfDifferentConstructorRegistered(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *testPrimitive])
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive]() err = %v, want nil", err)
	}
	anotherConstructor := func(k key.Key) (any, error) {
		return nil, nil
	}
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](anotherConstructor); err == nil {
		t.Errorf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](different) err = nil, want error")
	}
}

func TestPrimitiveFromKey_Fails(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *testPrimitive])
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive]() err = %v, want nil", err)
	}

	k := &testKey{params: &testParameters{hasIDRequirement: true}, id: 123}
	for _, tc := range []struct {
		name              string
		key               key.Key
		primitiveType     reflect.Type
		wantNoConstructor bool
	}{
		{
			name:              "unregistered_key_type",
			key:               &anotherTestKey{},
			primitiveType:     reflect.TypeFor[*testPrimitive](),
			wantNoConstructor: true,
		},
		{
			name:              "unregistered_primitive_type",
			key:               k,
			primitiveType:     reflect.TypeFor[*anotherTestPrimitive](),
			wantNoConstructor: true,
		},
		{
			name:              "nil_key",
			key:               nil,
			primitiveType:     reflect.TypeFor[*testPrimitive](),
			wantNoConstructor: false,
		},
		{
			name:              "nil_primitive_type",
			key:               k,
			primitiveType:     nil,
			wantNoConstructor: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := primitiveregistry.PrimitiveFromKey(tc.key, tc.primitiveType)
			if err == nil {
				t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) = %v, nil; want error", tc.key, tc.primitiveType, got)
			}
			if gotNoConstructor := errors.Is(err, primitiveregistry.ErrNoPrimitiveConstructor); gotNoConstructor != tc.wantNoConstructor {
				t.Errorf("errors.Is(err, ErrNoPrimitiveConstructor) = %v, want %v (err = %v)", gotNoConstructor, tc.wantNoConstructor, err)
			}
		})
	}
}

func TestPrimitiveFromKey_ConstructorErrorIsNotErrNoPrimitiveConstructor(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *testPrimitive])
	ctorErr := errors.New("constructor failure")
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](func(k key.Key) (any, error) {
		return nil, ctorErr
	}); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive]() err = %v, want nil", err)
	}

	k := &testKey{params: &testParameters{hasIDRequirement: true}, id: 123}
	primitiveType := reflect.TypeFor[*testPrimitive]()
	got, err := primitiveregistry.PrimitiveFromKey(k, primitiveType)
	if !errors.Is(err, ctorErr) {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%v, %v) = (%v, %v), want error %v", k, primitiveType, got, err, ctorErr)
	}
	if errors.Is(err, primitiveregistry.ErrNoPrimitiveConstructor) {
		t.Errorf("errors.Is(%v, ErrNoPrimitiveConstructor) = true, want false", err)
	}
}

func TestLegacyAndTypedRegistriesAreIndependent(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterLegacyPrimitiveConstructor[*testKey])
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*anotherTestKey, *anotherTestPrimitive])
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *anotherTestPrimitive])

	if err := primitiveregistry.RegisterLegacyPrimitiveConstructor[*testKey](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterLegacyPrimitiveConstructor[*testKey]() err = %v, want nil", err)
	}
	anotherKeyConstructor := func(k key.Key) (any, error) {
		return &anotherTestPrimitive{Label: "another"}, nil
	}
	if err := primitiveregistry.RegisterPrimitiveConstructor[*anotherTestKey, *anotherTestPrimitive](anotherKeyConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*anotherTestKey, *anotherTestPrimitive]() err = %v, want nil", err)
	}
	// Register the same key type, *testKey, in the typed registry too, with a
	// different constructor, to exercise the same key type registered in both
	// maps.
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *anotherTestPrimitive](anotherTestPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *anotherTestPrimitive]() err = %v, want nil", err)
	}

	k := &testKey{params: &testParameters{hasIDRequirement: true}, id: 123}
	// *testKey is registered in both maps; each lookup uses its own constructor.
	legacyP, err := primitiveregistry.LegacyPrimitiveFromKey(k)
	if err != nil {
		t.Fatalf("primitiveregistry.LegacyPrimitiveFromKey(%v) err = %v, want nil", k, err)
	}
	gotLegacy, ok := legacyP.(*testPrimitive)
	if !ok {
		t.Fatalf("primitiveregistry.LegacyPrimitiveFromKey(%v) = %T, want *testPrimitive", k, legacyP)
	}
	if diff := cmp.Diff(&testPrimitive{ID: 123}, gotLegacy); diff != "" {
		t.Errorf("primitiveregistry.LegacyPrimitiveFromKey(%v) returned unexpected diff (-want +got):\n%s", k, diff)
	}

	anotherType := reflect.TypeFor[*anotherTestPrimitive]()
	typedP, err := primitiveregistry.PrimitiveFromKey(k, anotherType)
	if err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) err = %v, want nil", k, anotherType, err)
	}
	gotTyped, ok := typedP.(*anotherTestPrimitive)
	if !ok {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) = %T, want *anotherTestPrimitive", k, anotherType, typedP)
	}
	if diff := cmp.Diff(&anotherTestPrimitive{Label: "id-123"}, gotTyped); diff != "" {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%v, %v) returned unexpected diff (-want +got):\n%s", k, anotherType, diff)
	}

	// Registered via RegisterLegacyPrimitiveConstructor only: not found by
	// PrimitiveFromKey.
	if got, err := primitiveregistry.PrimitiveFromKey(k, reflect.TypeFor[*testPrimitive]()); err == nil {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%v, *testPrimitive) = %v, nil; want error", k, got)
	}

	ak := &anotherTestKey{}
	if _, err := primitiveregistry.PrimitiveFromKey(ak, anotherType); err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, %v) err = %v, want nil", ak, anotherType, err)
	}
	// Typed-registered key is not found by LegacyPrimitiveFromKey.
	if got, err := primitiveregistry.LegacyPrimitiveFromKey(ak); err == nil {
		t.Errorf("primitiveregistry.LegacyPrimitiveFromKey(%v) = %v, nil; want error", ak, got)
	}
}

func TestUnregisterPrimitiveConstructorRemovesConstructor(t *testing.T) {
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *testPrimitive])
	t.Cleanup(primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *anotherTestPrimitive])

	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive](testPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *testPrimitive]() err = %v, want nil", err)
	}
	if err := primitiveregistry.RegisterPrimitiveConstructor[*testKey, *anotherTestPrimitive](anotherTestPrimitiveConstructor); err != nil {
		t.Fatalf("primitiveregistry.RegisterPrimitiveConstructor[*testKey, *anotherTestPrimitive]() err = %v, want nil", err)
	}

	k := &testKey{params: &testParameters{hasIDRequirement: true}, id: 123}
	if _, err := primitiveregistry.PrimitiveFromKey(k, reflect.TypeFor[*testPrimitive]()); err != nil {
		t.Fatalf("primitiveregistry.PrimitiveFromKey(%v, *testPrimitive) err = %v, want nil", k, err)
	}

	primitiveregistry.UnregisterPrimitiveConstructor[*testKey, *testPrimitive]()

	if got, err := primitiveregistry.PrimitiveFromKey(k, reflect.TypeFor[*testPrimitive]()); err == nil {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%v, *testPrimitive) after unregister = %v, nil; want error", k, got)
	}
	if _, err := primitiveregistry.PrimitiveFromKey(k, reflect.TypeFor[*anotherTestPrimitive]()); err != nil {
		t.Errorf("primitiveregistry.PrimitiveFromKey(%v, *anotherTestPrimitive) after unregistering *testPrimitive err = %v, want nil", k, err)
	}
}
