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

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/protoserialization"
	"github.com/tink-crypto/tink-go/v2/key"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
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

const (
	typeURL0 = "type_url_0"
	typeURL1 = "type_url_1"
)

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

func TestMultipleKeyTypes(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](builder, primitive0Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKey0, testPrimitive0]() err = %v, want nil", err)
	}
	if err := config.AddPrimitiveConstructor[testKey1, testPrimitive1](builder, primitive1Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKey1, testPrimitive1]() err = %v, want nil", err)
	}

	c := builder.Build()

	p0, err := c.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive0](), token)
	if err != nil {
		t.Fatalf("c.PrimitiveFromKey(testKey0, testPrimitive0) err = %v, want nil", err)
	}
	if _, ok := p0.(testPrimitive0); !ok {
		t.Errorf("c.PrimitiveFromKey(testKey0, testPrimitive0) = %T, want testPrimitive0", p0)
	}
	p1, err := c.PrimitiveFromKey(testKey1{}, reflect.TypeFor[testPrimitive1](), token)
	if err != nil {
		t.Fatalf("c.PrimitiveFromKey(testKey1, testPrimitive1) err = %v, want nil", err)
	}
	if _, ok := p1.(testPrimitive1); !ok {
		t.Errorf("c.PrimitiveFromKey(testKey1, testPrimitive1) = %T, want testPrimitive1", p1)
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
		t.Errorf("config.AddPrimitiveConstructor[testKey0, testPrimitive0](nil, constructor, token) err = nil, want error")
	}
	builder := config.NewBuilder()
	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](builder, nil, internalapi.Token{}); err == nil {
		t.Errorf("config.AddPrimitiveConstructor[testKey0, testPrimitive0](builder, nil, token) err = nil, want error")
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

func TestBuildCopiesPrimitiveConstructors(t *testing.T) {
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

type testKeySerializer struct {
	typeURL string
}

func (s *testKeySerializer) SerializeKey(k key.Key) (*protoserialization.KeySerialization, error) {
	tk, ok := k.(testKeyWithID)
	if !ok {
		return nil, fmt.Errorf("unexpected key type %T", k)
	}
	keyData := &tinkpb.KeyData{
		TypeUrl:         s.typeURL,
		Value:           []byte(tk.params.id),
		KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
	}
	return protoserialization.NewKeySerialization(keyData, tinkpb.OutputPrefixType_TINK, tk.idRequirement)
}

type testKey0Serializer struct{}

func (s *testKey0Serializer) SerializeKey(k key.Key) (*protoserialization.KeySerialization, error) {
	if _, ok := k.(testKey0); !ok {
		return nil, fmt.Errorf("unexpected key type %T", k)
	}
	keyData := &tinkpb.KeyData{
		TypeUrl:         typeURL1,
		Value:           []byte("key0"),
		KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
	}
	return protoserialization.NewKeySerialization(keyData, tinkpb.OutputPrefixType_RAW, 0)
}

type testKeyParser struct {
	tag string
}

func (p *testKeyParser) ParseKey(ks *protoserialization.KeySerialization) (key.Key, error) {
	idReq, _ := ks.IDRequirement()
	return testKeyWithID{
		params:        testParamsWithID{id: p.tag + string(ks.KeyData().GetValue())},
		idRequirement: idReq,
	}, nil
}

type failingKeySerializer struct {
	err error
}

func (s *failingKeySerializer) SerializeKey(key.Key) (*protoserialization.KeySerialization, error) {
	return nil, s.err
}

type failingKeyParser struct {
	err error
}

func (p *failingKeyParser) ParseKey(*protoserialization.KeySerialization) (key.Key, error) {
	return nil, p.err
}

type testParametersSerializer struct {
	typeURL string
}

func (s *testParametersSerializer) Serialize(p key.Parameters) (*tinkpb.KeyTemplate, error) {
	tp, ok := p.(testParamsWithID)
	if !ok {
		return nil, fmt.Errorf("unexpected parameters type %T", p)
	}
	return &tinkpb.KeyTemplate{
		TypeUrl:          s.typeURL,
		Value:            []byte(tp.id),
		OutputPrefixType: tinkpb.OutputPrefixType_TINK,
	}, nil
}

type testParameters0Serializer struct{}

func (s *testParameters0Serializer) Serialize(p key.Parameters) (*tinkpb.KeyTemplate, error) {
	if _, ok := p.(testParameters0); !ok {
		return nil, fmt.Errorf("unexpected parameters type %T", p)
	}
	return &tinkpb.KeyTemplate{
		TypeUrl:          typeURL1,
		Value:            []byte("params0"),
		OutputPrefixType: tinkpb.OutputPrefixType_RAW,
	}, nil
}

type testParametersParser struct {
	tag string
}

func (p *testParametersParser) Parse(t *tinkpb.KeyTemplate) (key.Parameters, error) {
	return testParamsWithID{id: p.tag + string(t.GetValue())}, nil
}

type failingParametersSerializer struct {
	err error
}

func (s *failingParametersSerializer) Serialize(key.Parameters) (*tinkpb.KeyTemplate, error) {
	return nil, s.err
}

type failingParametersParser struct {
	err error
}

func (p *failingParametersParser) Parse(*tinkpb.KeyTemplate) (key.Parameters, error) {
	return nil, p.err
}

func newTestKeySerialization(typeURL string, value []byte, outputPrefixType tinkpb.OutputPrefixType, idRequirement uint32) (*protoserialization.KeySerialization, error) {
	keyData := &tinkpb.KeyData{
		TypeUrl:         typeURL,
		Value:           value,
		KeyMaterialType: tinkpb.KeyData_SYMMETRIC,
	}
	return protoserialization.NewKeySerialization(keyData, outputPrefixType, idRequirement)
}

func newTestParametersSerialization(t *testing.T, typeURL string, value []byte, outputPrefixType tinkpb.OutputPrefixType) *protoserialization.ParametersSerialization {
	t.Helper()
	ps, err := protoserialization.NewParametersSerialization(&tinkpb.KeyTemplate{
		TypeUrl:          typeURL,
		Value:            value,
		OutputPrefixType: outputPrefixType,
	})
	if err != nil {
		t.Fatalf("protoserialization.NewParametersSerialization(%q) err = %v, want nil", typeURL, err)
	}
	return ps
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

func TestSerializeKey(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddKeySerializer[testKeyWithID](builder, &testKeySerializer{typeURL: typeURL0}, token); err != nil {
		t.Fatalf("config.AddKeySerializer[testKeyWithID](builder, &testKeySerializer{typeURL: typeURL0}, token) err = %v, want nil", err)
	}
	if err := config.AddKeySerializer[testKey0](builder, &testKey0Serializer{}, token); err != nil {
		t.Fatalf("config.AddKeySerializer[testKey0](builder, &testKey0Serializer{}, token) err = %v, want nil", err)
	}
	c := builder.Build()

	k := testKeyWithID{params: testParamsWithID{id: "key_bytes"}, idRequirement: 0x01020304}
	got, err := c.SerializeKey(k, token)
	if err != nil {
		t.Fatalf("c.SerializeKey(%v) err = %v, want nil", k, err)
	}
	want, err := newTestKeySerialization(typeURL0, []byte("key_bytes"), tinkpb.OutputPrefixType_TINK, 0x01020304)
	if err != nil {
		t.Fatalf("newTestKeySerialization() err = %v, want nil", err)
	}
	if !got.Equal(want) {
		t.Errorf("c.SerializeKey(%v) = %v, want %v", k, got, want)
	}

	got0, err := c.SerializeKey(testKey0{}, token)
	if err != nil {
		t.Fatalf("c.SerializeKey(testKey0{}) err = %v, want nil", err)
	}
	want0, err := newTestKeySerialization(typeURL1, []byte("key0"), tinkpb.OutputPrefixType_RAW, 0)
	if err != nil {
		t.Fatalf("newTestKeySerialization() err = %v, want nil", err)
	}
	if !got0.Equal(want0) {
		t.Errorf("c.SerializeKey(testKey0{}) = %v, want %v", got0, want0)
	}
}

func TestSerializeKeyFails(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddKeySerializer[testKey0](builder, &testKey0Serializer{}, token); err != nil {
		t.Fatalf("config.AddKeySerializer[testKey0](builder, &testKey0Serializer{}, token) err = %v, want nil", err)
	}
	c := builder.Build()

	if got, err := c.SerializeKey(nil, token); err == nil {
		t.Errorf("c.SerializeKey(nil) = %v, nil; want error", got)
	}
	if got, err := c.SerializeKey(testKeyUnregistered{}, token); err == nil {
		t.Errorf("c.SerializeKey(testKeyUnregistered{}) = %v, nil; want error", got)
	}
}

func TestSerializeKeyPropagatesSerializerError(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}
	errSerializer := errors.New("serializer failure")

	if err := config.AddKeySerializer[testKey0](builder, &failingKeySerializer{err: errSerializer}, token); err != nil {
		t.Fatalf("config.AddKeySerializer[testKey0](builder, &failingKeySerializer{err: errSerializer}, token) err = %v, want nil", err)
	}
	c := builder.Build()

	_, err := c.SerializeKey(testKey0{}, token)
	if !errors.Is(err, errSerializer) {
		t.Errorf("c.SerializeKey(testKey0{}) err = %v, want %v", err, errSerializer)
	}
}

func TestParseKey(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddKeyParser(builder, typeURL0, &testKeyParser{tag: "p0:"}, token); err != nil {
		t.Fatalf("config.AddKeyParser(%q) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddKeyParser(builder, typeURL1, &testKeyParser{tag: "p1:"}, token); err != nil {
		t.Fatalf("config.AddKeyParser(%q) err = %v, want nil", typeURL1, err)
	}
	c := builder.Build()

	ks0, err := newTestKeySerialization(typeURL0, []byte("val0"), tinkpb.OutputPrefixType_TINK, 0x01020304)
	if err != nil {
		t.Fatalf("newTestKeySerialization(%q) err = %v, want nil", typeURL0, err)
	}
	got0, err := c.ParseKey(ks0, token)
	if err != nil {
		t.Fatalf("c.ParseKey(ks0) err = %v, want nil", err)
	}
	want0 := testKeyWithID{params: testParamsWithID{id: "p0:val0"}, idRequirement: 0x01020304}
	if !got0.Equal(want0) {
		t.Errorf("c.ParseKey(ks0) = %v, want %v", got0, want0)
	}

	ks1, err := newTestKeySerialization(typeURL1, []byte("val1"), tinkpb.OutputPrefixType_TINK, 0x05060708)
	if err != nil {
		t.Fatalf("newTestKeySerialization(%q) err = %v, want nil", typeURL1, err)
	}
	got1, err := c.ParseKey(ks1, token)
	if err != nil {
		t.Fatalf("c.ParseKey(ks1) err = %v, want nil", err)
	}
	want1 := testKeyWithID{params: testParamsWithID{id: "p1:val1"}, idRequirement: 0x05060708}
	if !got1.Equal(want1) {
		t.Errorf("c.ParseKey(ks1) = %v, want %v", got1, want1)
	}
}

func TestParseKeyFails(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddKeyParser(builder, typeURL0, &testKeyParser{}, token); err != nil {
		t.Fatalf("config.AddKeyParser(builder, %q, &testKeyParser{}, token) err = %v, want nil", typeURL0, err)
	}
	c := builder.Build()

	if got, err := c.ParseKey(nil, token); err == nil {
		t.Errorf("c.ParseKey(nil) = %v, nil; want error", got)
	}

	unregisteredKS, err := newTestKeySerialization(typeURL1, []byte("val"), tinkpb.OutputPrefixType_TINK, 123)
	if err != nil {
		t.Fatalf("newTestKeySerialization(%q) err = %v, want nil", typeURL1, err)
	}
	if got, err := c.ParseKey(unregisteredKS, token); err == nil {
		t.Errorf("c.ParseKey(unregisteredKS) = %v, nil; want error", got)
	}

	nilKeyDataKS, err := protoserialization.NewKeySerialization(nil, tinkpb.OutputPrefixType_RAW, 0)
	if err != nil {
		t.Fatalf("protoserialization.NewKeySerialization(nil, RAW, 0) err = %v, want nil", err)
	}
	if got, err := c.ParseKey(nilKeyDataKS, token); err == nil {
		t.Errorf("c.ParseKey(nilKeyDataKS) = %v, nil; want error", got)
	}
}

func TestParseKeyPropagatesParserError(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}
	errParser := errors.New("parser failure")

	if err := config.AddKeyParser(builder, typeURL0, &failingKeyParser{err: errParser}, token); err != nil {
		t.Fatalf("config.AddKeyParser(builder, %q) err = %v, want nil", typeURL0, err)
	}
	c := builder.Build()

	ks, err := newTestKeySerialization(typeURL0, []byte("val"), tinkpb.OutputPrefixType_TINK, 123)
	if err != nil {
		t.Fatalf("newTestKeySerialization(%q) err = %v, want nil", typeURL0, err)
	}
	_, err = c.ParseKey(ks, token)
	if !errors.Is(err, errParser) {
		t.Errorf("c.ParseKey(ks) err = %v, want %v", err, errParser)
	}
}

func TestSerializeParameters(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddParametersSerializer[testParamsWithID](builder, &testParametersSerializer{typeURL: typeURL0}, token); err != nil {
		t.Fatalf("config.AddParametersSerializer[testParamsWithID](builder, &testParametersSerializer{typeURL: typeURL0}, token) err = %v, want nil", err)
	}
	if err := config.AddParametersSerializer[testParameters0](builder, &testParameters0Serializer{}, token); err != nil {
		t.Fatalf("config.AddParametersSerializer[testParameters0](builder, &testParameters0Serializer{}, token) err = %v, want nil", err)
	}
	c := builder.Build()

	p := testParamsWithID{id: "params_bytes"}
	got, err := c.SerializeParameters(p, token)
	if err != nil {
		t.Fatalf("c.SerializeParameters(%v) err = %v, want nil", p, err)
	}
	want := &tinkpb.KeyTemplate{
		TypeUrl:          typeURL0,
		Value:            []byte("params_bytes"),
		OutputPrefixType: tinkpb.OutputPrefixType_TINK,
	}
	if diff := cmp.Diff(want, got.KeyTemplate(), protocmp.Transform()); diff != "" {
		t.Errorf("c.SerializeParameters(%v).KeyTemplate() diff (-want +got):\n%s", p, diff)
	}

	got0, err := c.SerializeParameters(testParameters0{}, token)
	if err != nil {
		t.Fatalf("c.SerializeParameters(testParameters0{}) err = %v, want nil", err)
	}
	want0 := &tinkpb.KeyTemplate{
		TypeUrl:          typeURL1,
		Value:            []byte("params0"),
		OutputPrefixType: tinkpb.OutputPrefixType_RAW,
	}
	if diff := cmp.Diff(want0, got0.KeyTemplate(), protocmp.Transform()); diff != "" {
		t.Errorf("c.SerializeParameters(testParameters0{}).KeyTemplate() diff (-want +got):\n%s", diff)
	}
}

func TestSerializeParametersFails(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddParametersSerializer[testParameters0](builder, &testParameters0Serializer{}, token); err != nil {
		t.Fatalf("config.AddParametersSerializer[testParameters0](builder, &testParameters0Serializer{}, token) err = %v, want nil", err)
	}
	c := builder.Build()

	if got, err := c.SerializeParameters(nil, token); err == nil {
		t.Errorf("c.SerializeParameters(nil) = %v, nil; want error", got)
	}
	if got, err := c.SerializeParameters(testParameters1{}, token); err == nil {
		t.Errorf("c.SerializeParameters(testParameters1{}) = %v, nil; want error", got)
	}
}

func TestSerializeParametersPropagatesSerializerError(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}
	errSerializer := errors.New("serializer failure")

	if err := config.AddParametersSerializer[testParameters0](builder, &failingParametersSerializer{err: errSerializer}, token); err != nil {
		t.Fatalf("config.AddParametersSerializer[testParameters0](builder, &failingParametersSerializer{err: errSerializer}, token) err = %v, want nil", err)
	}
	c := builder.Build()

	_, err := c.SerializeParameters(testParameters0{}, token)
	if !errors.Is(err, errSerializer) {
		t.Errorf("c.SerializeParameters(testParameters0{}) err = %v, want %v", err, errSerializer)
	}
}

func TestParseParameters(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddParametersParser(builder, typeURL0, &testParametersParser{tag: "p0:"}, token); err != nil {
		t.Fatalf("config.AddParametersParser(%q) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddParametersParser(builder, typeURL1, &testParametersParser{tag: "p1:"}, token); err != nil {
		t.Fatalf("config.AddParametersParser(%q) err = %v, want nil", typeURL1, err)
	}
	c := builder.Build()

	ps0 := newTestParametersSerialization(t, typeURL0, []byte("val0"), tinkpb.OutputPrefixType_TINK)
	got0, err := c.ParseParameters(ps0, token)
	if err != nil {
		t.Fatalf("c.ParseParameters(%v) err = %v, want nil", ps0, err)
	}
	want0 := testParamsWithID{id: "p0:val0"}
	if !got0.Equal(want0) {
		t.Errorf("c.ParseParameters(%v) = %v, want %v", ps0, got0, want0)
	}

	ps1 := newTestParametersSerialization(t, typeURL1, []byte("val1"), tinkpb.OutputPrefixType_TINK)
	got1, err := c.ParseParameters(ps1, token)
	if err != nil {
		t.Fatalf("c.ParseParameters(%v) err = %v, want nil", ps1, err)
	}
	want1 := testParamsWithID{id: "p1:val1"}
	if !got1.Equal(want1) {
		t.Errorf("c.ParseParameters(%v) = %v, want %v", ps1, got1, want1)
	}
}

func TestParseParametersFails(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddParametersParser(builder, typeURL0, &testParametersParser{}, token); err != nil {
		t.Fatalf("config.AddParametersParser(builder, %q, &testParametersParser{}, token) err = %v, want nil", typeURL0, err)
	}
	c := builder.Build()

	if got, err := c.ParseParameters(nil, token); err == nil {
		t.Errorf("c.ParseParameters(nil) = %v, nil; want error", got)
	}

	zeroPS := &protoserialization.ParametersSerialization{}
	if got, err := c.ParseParameters(zeroPS, token); err == nil {
		t.Errorf("c.ParseParameters(&protoserialization.ParametersSerialization{}) = %v, nil; want error", got)
	}

	unregisteredPS := newTestParametersSerialization(t, typeURL1, []byte("val"), tinkpb.OutputPrefixType_TINK)
	if got, err := c.ParseParameters(unregisteredPS, token); err == nil {
		t.Errorf("c.ParseParameters(%v) = %v, nil; want error", unregisteredPS, got)
	}

	emptyPS, err := protoserialization.NewParametersSerialization(&tinkpb.KeyTemplate{})
	if err != nil {
		t.Fatalf("protoserialization.NewParametersSerialization(&tinkpb.KeyTemplate{}) err = %v, want nil", err)
	}
	if got, err := c.ParseParameters(emptyPS, token); err == nil {
		t.Errorf("c.ParseParameters(emptyPS) = %v, nil; want error", got)
	}
}

func TestParseParametersPropagatesParserError(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}
	errParser := errors.New("parser failure")

	if err := config.AddParametersParser(builder, typeURL0, &failingParametersParser{err: errParser}, token); err != nil {
		t.Fatalf("config.AddParametersParser(builder, %q) err = %v, want nil", typeURL0, err)
	}
	c := builder.Build()

	ps := newTestParametersSerialization(t, typeURL0, []byte("val"), tinkpb.OutputPrefixType_TINK)
	_, err := c.ParseParameters(ps, token)
	if !errors.Is(err, errParser) {
		t.Errorf("c.ParseParameters(%v) err = %v, want %v", ps, err, errParser)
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

func TestAddKeySerializerRejectsNil(t *testing.T) {
	tests := []struct {
		name       string
		builder    *config.Builder
		serializer protoserialization.KeySerializer
	}{
		{
			name:       "nil_builder",
			builder:    nil,
			serializer: &testKeySerializer{},
		},
		{
			name:       "nil_serializer",
			builder:    config.NewBuilder(),
			serializer: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.AddKeySerializer[testKey0](tc.builder, tc.serializer, internalapi.Token{}); err == nil {
				t.Errorf("config.AddKeySerializer[testKey0](builder==nil:%v, serializer==nil:%v, internalapi.Token{}) err = nil, want error", tc.builder == nil, tc.serializer == nil)
			}
		})
	}
}

func TestAddKeySerializerFailsWithDuplicates(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddKeySerializer[testKeyWithID](builder, &testKeySerializer{typeURL: typeURL0}, token); err != nil {
		t.Fatalf("config.AddKeySerializer[testKeyWithID](builder, &testKeySerializer{typeURL: %q}, token) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddKeySerializer[testKeyWithID](builder, &testKeySerializer{typeURL: typeURL1}, token); err == nil {
		t.Errorf("config.AddKeySerializer[testKeyWithID](builder, duplicate testKeyWithID) err = nil, want error")
	}
}

func TestAddKeyParserRejectsInvalidArgs(t *testing.T) {
	tests := []struct {
		name    string
		builder *config.Builder
		typeURL string
		parser  protoserialization.KeyParser
	}{
		{
			name:    "nil_builder",
			builder: nil,
			typeURL: typeURL0,
			parser:  &testKeyParser{},
		},
		{
			name:    "empty_type_url",
			builder: config.NewBuilder(),
			typeURL: "",
			parser:  &testKeyParser{},
		},
		{
			name:    "nil_parser",
			builder: config.NewBuilder(),
			typeURL: typeURL0,
			parser:  nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.AddKeyParser(tc.builder, tc.typeURL, tc.parser, internalapi.Token{}); err == nil {
				t.Errorf("config.AddKeyParser(builder==nil:%v, %q, parser==nil:%v) err = nil, want error", tc.builder == nil, tc.typeURL, tc.parser == nil)
			}
		})
	}
}

func TestAddKeyParserFailsWithDuplicates(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddKeyParser(builder, typeURL0, &testKeyParser{tag: "a"}, token); err != nil {
		t.Fatalf("config.AddKeyParser(builder, %q, &testKeyParser{tag: %q}, token) err = %v, want nil", typeURL0, "a", err)
	}
	if err := config.AddKeyParser(builder, typeURL0, &testKeyParser{tag: "b"}, token); err == nil {
		t.Errorf("config.AddKeyParser(builder, %q, &testKeyParser{tag: %q}, token) err = nil, want error", typeURL0, "b")
	}
}

func TestAddParametersSerializerRejectsNil(t *testing.T) {
	tests := []struct {
		name       string
		builder    *config.Builder
		serializer protoserialization.ParametersSerializer
	}{
		{
			name:       "nil_builder",
			builder:    nil,
			serializer: &testParametersSerializer{},
		},
		{
			name:       "nil_serializer",
			builder:    config.NewBuilder(),
			serializer: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.AddParametersSerializer[testParameters0](tc.builder, tc.serializer, internalapi.Token{}); err == nil {
				t.Errorf("config.AddParametersSerializer[testParameters0](builder==nil:%v, serializer==nil:%v, internalapi.Token{}) err = nil, want error", tc.builder == nil, tc.serializer == nil)
			}
		})
	}
}

func TestAddParametersSerializerFailsWithDuplicates(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddParametersSerializer[testParamsWithID](builder, &testParametersSerializer{typeURL: typeURL0}, token); err != nil {
		t.Fatalf("config.AddParametersSerializer[testParamsWithID](builder, &testParametersSerializer{typeURL: %q}, token) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddParametersSerializer[testParamsWithID](builder, &testParametersSerializer{typeURL: typeURL1}, token); err == nil {
		t.Errorf("config.AddParametersSerializer[testParamsWithID](builder, duplicate testParamsWithID) err = nil, want error")
	}
}

func TestAddParametersParserRejectsInvalidArgs(t *testing.T) {
	tests := []struct {
		name    string
		builder *config.Builder
		typeURL string
		parser  protoserialization.ParametersParser
	}{
		{
			name:    "nil_builder",
			builder: nil,
			typeURL: typeURL0,
			parser:  &testParametersParser{},
		},
		{
			name:    "empty_type_url",
			builder: config.NewBuilder(),
			typeURL: "",
			parser:  &testParametersParser{},
		},
		{
			name:    "nil_parser",
			builder: config.NewBuilder(),
			typeURL: typeURL0,
			parser:  nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.AddParametersParser(tc.builder, tc.typeURL, tc.parser, internalapi.Token{}); err == nil {
				t.Errorf("config.AddParametersParser(builder==nil:%v, %q, parser==nil:%v) err = nil, want error", tc.builder == nil, tc.typeURL, tc.parser == nil)
			}
		})
	}
}

func TestAddParametersParserFailsWithDuplicates(t *testing.T) {
	builder := config.NewBuilder()
	token := internalapi.Token{}

	if err := config.AddParametersParser(builder, typeURL0, &testParametersParser{tag: "a"}, token); err != nil {
		t.Fatalf("config.AddParametersParser(builder, %q, &testParametersParser{tag: %q}, token) err = %v, want nil", typeURL0, "a", err)
	}
	if err := config.AddParametersParser(builder, typeURL0, &testParametersParser{tag: "b"}, token); err == nil {
		t.Errorf("config.AddParametersParser(builder, %q, &testParametersParser{tag: %q}, token) err = nil, want error", typeURL0, "b")
	}
}

func TestZeroValueBuilderAndImmutability(t *testing.T) {
	token := internalapi.Token{}
	var b config.Builder
	ps0 := newTestParametersSerialization(t, typeURL0, []byte("v0"), tinkpb.OutputPrefixType_TINK)
	ps1 := newTestParametersSerialization(t, typeURL1, []byte("v1"), tinkpb.OutputPrefixType_TINK)

	ks0, err := newTestKeySerialization(typeURL0, []byte("v0"), tinkpb.OutputPrefixType_TINK, 10)
	if err != nil {
		t.Fatalf("newTestKeySerialization(%q) err = %v, want nil", typeURL0, err)
	}
	ks1, err := newTestKeySerialization(typeURL1, []byte("v1"), tinkpb.OutputPrefixType_TINK, 20)
	if err != nil {
		t.Fatalf("newTestKeySerialization(%q) err = %v, want nil", typeURL1, err)
	}

	// Building a zero-value Builder produces a valid empty Config.
	empty := b.Build()
	if got, err := empty.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive0](), token); err == nil {
		t.Errorf("empty.PrimitiveFromKey(testKey0{}, testPrimitive0) = %v, nil; want error", got)
	}
	if got, err := empty.KeyFromParameters(testParamsWithID{id: "v0"}, 10, token); err == nil {
		t.Errorf("empty.KeyFromParameters(testParamsWithID, 10) = %v, nil; want error", got)
	}
	if got, err := empty.SerializeKey(testKeyWithID{params: testParamsWithID{id: "v0"}, idRequirement: 10}, token); err == nil {
		t.Errorf("empty.SerializeKey(testKeyWithID) = %v, nil; want error", got)
	}
	if got, err := empty.ParseKey(ks0, token); err == nil {
		t.Errorf("empty.ParseKey(ks0) = %v, nil; want error", got)
	}
	if got, err := empty.SerializeParameters(testParamsWithID{id: "v0"}, token); err == nil {
		t.Errorf("empty.SerializeParameters(testParamsWithID) = %v, nil; want error", got)
	}
	if got, err := empty.ParseParameters(ps0, token); err == nil {
		t.Errorf("empty.ParseParameters(ps0) = %v, nil; want error", got)
	}

	// Registering on the zero-value Builder works across all registration functions.
	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](&b, primitive0Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKey0, testPrimitive0](b, primitive0Constructor, token) err = %v, want nil", err)
	}
	if err := config.AddKeyCreator[testParamsWithID](&b, createTestKeyWithID, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParamsWithID]() err = %v, want nil", err)
	}
	if err := config.AddKeySerializer[testKeyWithID](&b, &testKeySerializer{typeURL: typeURL0}, token); err != nil {
		t.Fatalf("config.AddKeySerializer[testKeyWithID](b, &testKeySerializer{typeURL: %q}, token) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddKeyParser(&b, typeURL0, &testKeyParser{}, token); err != nil {
		t.Fatalf("config.AddKeyParser(&b, %q, &testKeyParser{}, token) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddParametersSerializer[testParamsWithID](&b, &testParametersSerializer{typeURL: typeURL0}, token); err != nil {
		t.Fatalf("config.AddParametersSerializer[testParamsWithID](b, &testParametersSerializer{typeURL: %q}, token) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddParametersParser(&b, typeURL0, &testParametersParser{}, token); err != nil {
		t.Fatalf("config.AddParametersParser(&b, %q, &testParametersParser{}, token) err = %v, want nil", typeURL0, err)
	}

	// Mutating b after empty := b.Build() must not affect empty.
	if got, err := empty.KeyFromParameters(testParamsWithID{id: "v0"}, 10, token); err == nil {
		t.Errorf("empty.KeyFromParameters(testParamsWithID, 10) after Builder mutation = %v, nil; want error", got)
	}

	c1 := b.Build()
	if _, err := c1.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive0](), token); err != nil {
		t.Fatalf("c1.PrimitiveFromKey(testKey0{}, testPrimitive0) err = %v, want nil", err)
	}
	if _, err := c1.KeyFromParameters(testParamsWithID{id: "v0"}, 10, token); err != nil {
		t.Fatalf("c1.KeyFromParameters(testParamsWithID, 10) err = %v, want nil", err)
	}
	if _, err := c1.SerializeKey(testKeyWithID{params: testParamsWithID{id: "v0"}, idRequirement: 10}, token); err != nil {
		t.Fatalf("c1.SerializeKey(testKeyWithID) err = %v, want nil", err)
	}
	if _, err := c1.ParseKey(ks0, token); err != nil {
		t.Fatalf("c1.ParseKey(ks0) err = %v, want nil", err)
	}
	if _, err := c1.SerializeParameters(testParamsWithID{id: "v0"}, token); err != nil {
		t.Fatalf("c1.SerializeParameters(testParamsWithID) err = %v, want nil", err)
	}
	if _, err := c1.ParseParameters(ps0, token); err != nil {
		t.Fatalf("c1.ParseParameters(ps0) err = %v, want nil", err)
	}

	// Mutate b further across all maps and verify c1 remains unaffected.
	if err := config.AddKeyCreator[testParameters0](&b, createTestKey0, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParameters0]() err = %v, want nil", err)
	}
	if err := config.AddKeySerializer[testKey0](&b, &testKey0Serializer{}, token); err != nil {
		t.Fatalf("config.AddKeySerializer[testKey0](b, &testKey0Serializer{}, token) err = %v, want nil", err)
	}
	if err := config.AddKeyParser(&b, typeURL1, &testKeyParser{}, token); err != nil {
		t.Fatalf("config.AddKeyParser(&b, %q, &testKeyParser{}, token) err = %v, want nil", typeURL1, err)
	}
	if err := config.AddParametersSerializer[testParameters0](&b, &testParameters0Serializer{}, token); err != nil {
		t.Fatalf("config.AddParametersSerializer[testParameters0](b, &testParameters0Serializer{}, token) err = %v, want nil", err)
	}
	if err := config.AddParametersParser(&b, typeURL1, &testParametersParser{}, token); err != nil {
		t.Fatalf("config.AddParametersParser(&b, %q, &testParametersParser{}, token) err = %v, want nil", typeURL1, err)
	}

	if got, err := c1.KeyFromParameters(testParameters0{}, 0, token); err == nil {
		t.Errorf("c1.KeyFromParameters(testParameters0{}, 0) = %v, nil; want error", got)
	}
	if got, err := c1.SerializeKey(testKey0{}, token); err == nil {
		t.Errorf("c1.SerializeKey(testKey0{}) = %v, nil; want error", got)
	}
	if got, err := c1.ParseKey(ks1, token); err == nil {
		t.Errorf("c1.ParseKey(ks1) = %v, nil; want error", got)
	}
	if got, err := c1.SerializeParameters(testParameters0{}, token); err == nil {
		t.Errorf("c1.SerializeParameters(testParameters0{}) = %v, nil; want error", got)
	}
	if got, err := c1.ParseParameters(ps1, token); err == nil {
		t.Errorf("c1.ParseParameters(ps1) = %v, nil; want error", got)
	}

	// A newly built c2 sees the additional registrations.
	c2 := b.Build()
	if _, err := c2.KeyFromParameters(testParameters0{}, 0, token); err != nil {
		t.Errorf("c2.KeyFromParameters(testParameters0{}, 0) err = %v, want nil", err)
	}
	if _, err := c2.SerializeKey(testKey0{}, token); err != nil {
		t.Errorf("c2.SerializeKey(testKey0{}) err = %v, want nil", err)
	}
	if _, err := c2.ParseKey(ks1, token); err != nil {
		t.Errorf("c2.ParseKey(ks1) err = %v, want nil", err)
	}
	if _, err := c2.SerializeParameters(testParameters0{}, token); err != nil {
		t.Errorf("c2.SerializeParameters(testParameters0{}) err = %v, want nil", err)
	}
	if _, err := c2.ParseParameters(ps1, token); err != nil {
		t.Errorf("c2.ParseParameters(ps1) err = %v, want nil", err)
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
	if err := config.AddKeySerializer[testKeyWithID](builder, &testKeySerializer{typeURL: typeURL0}, token); err != nil {
		t.Fatalf("config.AddKeySerializer[testKeyWithID](builder, &testKeySerializer{typeURL: %q}, token) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddKeyParser(builder, typeURL0, &testKeyParser{}, token); err != nil {
		t.Fatalf("config.AddKeyParser(builder, %q, &testKeyParser{}) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddParametersFilter(builder, func(p testParamsWithID) error {
		if p.id == "disallowed" {
			return errors.New("disallowed")
		}
		return nil
	}, token); err != nil {
		t.Fatalf("config.AddParametersFilter[testParamsWithID]() err = %v, want nil", err)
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

				serialized, err := c.SerializeKey(createdKey, token)
				if err != nil {
					t.Errorf("c.SerializeKey(%v) err = %v, want nil", createdKey, err)
					return
				}

				parsedKey, err := c.ParseKey(serialized, token)
				if err != nil {
					t.Errorf("c.ParseKey(%v) err = %v, want nil", serialized, err)
					return
				}
				if !parsedKey.Equal(createdKey) {
					t.Errorf("c.ParseKey(%v) = %v, want %v", serialized, parsedKey, createdKey)
					return
				}
			}
		}()
	}
	wg.Wait()
}

type recordingKeySerializer struct {
	called *bool
	inner  protoserialization.KeySerializer
}

func (s *recordingKeySerializer) SerializeKey(k key.Key) (*protoserialization.KeySerialization, error) {
	*s.called = true
	return s.inner.SerializeKey(k)
}

type recordingParametersSerializer struct {
	called *bool
	inner  protoserialization.ParametersSerializer
}

func (s *recordingParametersSerializer) Serialize(p key.Parameters) (*tinkpb.KeyTemplate, error) {
	*s.called = true
	return s.inner.Serialize(p)
}

type testKey0Parser struct{}

func (*testKey0Parser) ParseKey(*protoserialization.KeySerialization) (key.Key, error) {
	return testKey0{}, nil
}

type testParameters0Parser struct{}

func (*testParameters0Parser) Parse(*tinkpb.KeyTemplate) (key.Parameters, error) {
	return testParameters0{}, nil
}

type nilKeyParser struct{}

func (*nilKeyParser) ParseKey(*protoserialization.KeySerialization) (key.Key, error) {
	return nil, nil
}

func TestAddParametersFilter(t *testing.T) {
	errDisallowed := errors.New("disallowed parameters")
	token := internalapi.Token{}
	b := config.NewBuilder()

	var primitiveCalled, creatorCalled, keySerCalled, paramsSerCalled bool
	if err := config.AddPrimitiveConstructor[testKeyWithID, testPrimitive0](b, func(k key.Key) (any, error) {
		primitiveCalled = true
		return testPrimitive0{}, nil
	}, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKeyWithID, testPrimitive0]() err = %v, want nil", err)
	}
	if err := config.AddKeyCreator[testParamsWithID](b, func(params key.Parameters, idReq uint32) (key.Key, error) {
		creatorCalled = true
		return createTestKeyWithID(params, idReq)
	}, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParamsWithID]() err = %v, want nil", err)
	}
	if err := config.AddKeySerializer[testKeyWithID](b, &recordingKeySerializer{called: &keySerCalled, inner: &testKeySerializer{typeURL: typeURL0}}, token); err != nil {
		t.Fatalf("config.AddKeySerializer[testKeyWithID]() err = %v, want nil", err)
	}
	if err := config.AddKeyParser(b, typeURL0, &testKeyParser{}, token); err != nil {
		t.Fatalf("config.AddKeyParser(b, %q) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddParametersSerializer[testParamsWithID](b, &recordingParametersSerializer{called: &paramsSerCalled, inner: &testParametersSerializer{typeURL: typeURL0}}, token); err != nil {
		t.Fatalf("config.AddParametersSerializer[testParamsWithID]() err = %v, want nil", err)
	}
	if err := config.AddParametersParser(b, typeURL0, &testParametersParser{}, token); err != nil {
		t.Fatalf("config.AddParametersParser(b, %q) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddParametersFilter(b, func(p testParamsWithID) error {
		if p.id == "disallowed" {
			return errDisallowed
		}
		return nil
	}, token); err != nil {
		t.Fatalf("config.AddParametersFilter[testParamsWithID]() err = %v, want nil", err)
	}

	// Register a second unfiltered parameter/key type to confirm it is unaffected.
	if err := config.AddPrimitiveConstructor[testKey0, testPrimitive0](b, primitive0Constructor, token); err != nil {
		t.Fatalf("config.AddPrimitiveConstructor[testKey0, testPrimitive0]() err = %v, want nil", err)
	}
	if err := config.AddKeyCreator[testParameters0](b, createTestKey0, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParameters0]() err = %v, want nil", err)
	}
	if err := config.AddKeySerializer[testKey0](b, &testKey0Serializer{}, token); err != nil {
		t.Fatalf("config.AddKeySerializer[testKey0]() err = %v, want nil", err)
	}
	if err := config.AddKeyParser(b, typeURL1, &testKey0Parser{}, token); err != nil {
		t.Fatalf("config.AddKeyParser(b, %q) err = %v, want nil", typeURL1, err)
	}
	if err := config.AddParametersSerializer[testParameters0](b, &testParameters0Serializer{}, token); err != nil {
		t.Fatalf("config.AddParametersSerializer[testParameters0]() err = %v, want nil", err)
	}
	if err := config.AddParametersParser(b, typeURL1, &testParameters0Parser{}, token); err != nil {
		t.Fatalf("config.AddParametersParser(b, %q) err = %v, want nil", typeURL1, err)
	}

	cfg := b.Build()

	// Disallowed parameters are rejected across all 6 operations before invoking
	// creators, constructors, or serializers.
	disallowedParams := testParamsWithID{id: "disallowed"}
	disallowedKey := testKeyWithID{params: disallowedParams, idRequirement: 10}
	ksDisallowed, err := newTestKeySerialization(typeURL0, []byte("disallowed"), tinkpb.OutputPrefixType_TINK, 10)
	if err != nil {
		t.Fatalf("newTestKeySerialization(%q, %q) err = %v, want nil", typeURL0, "disallowed", err)
	}
	psDisallowed := newTestParametersSerialization(t, typeURL0, []byte("disallowed"), tinkpb.OutputPrefixType_TINK)

	if got, err := cfg.PrimitiveFromKey(disallowedKey, reflect.TypeFor[testPrimitive0](), token); !errors.Is(err, errDisallowed) {
		t.Errorf("cfg.PrimitiveFromKey(%v, testPrimitive0) = (%v, %v), want error matching %v", disallowedKey, got, err, errDisallowed)
	}
	if got, err := cfg.KeyFromParameters(disallowedParams, 10, token); !errors.Is(err, errDisallowed) {
		t.Errorf("cfg.KeyFromParameters(%v, 10) = (%v, %v), want error matching %v", disallowedParams, got, err, errDisallowed)
	}
	if got, err := cfg.SerializeKey(disallowedKey, token); !errors.Is(err, errDisallowed) {
		t.Errorf("cfg.SerializeKey(%v) = (%v, %v), want error matching %v", disallowedKey, got, err, errDisallowed)
	}
	if got, err := cfg.ParseKey(ksDisallowed, token); !errors.Is(err, errDisallowed) {
		t.Errorf("cfg.ParseKey(%v) = (%v, %v), want error matching %v", ksDisallowed, got, err, errDisallowed)
	}
	if got, err := cfg.SerializeParameters(disallowedParams, token); !errors.Is(err, errDisallowed) {
		t.Errorf("cfg.SerializeParameters(%v) = (%v, %v), want error matching %v", disallowedParams, got, err, errDisallowed)
	}
	if got, err := cfg.ParseParameters(psDisallowed, token); !errors.Is(err, errDisallowed) {
		t.Errorf("cfg.ParseParameters(%v) = (%v, %v), want error matching %v", psDisallowed, got, err, errDisallowed)
	}
	if primitiveCalled || creatorCalled || keySerCalled || paramsSerCalled {
		t.Errorf("callbacks invoked despite filter rejection: primitive=%v, creator=%v, keySer=%v, paramsSer=%v; want all false", primitiveCalled, creatorCalled, keySerCalled, paramsSerCalled)
	}

	// Allowed parameters of the same filtered type succeed across all 6 operations.
	allowedParams := testParamsWithID{id: "allowed"}
	allowedKey := testKeyWithID{params: allowedParams, idRequirement: 10}
	ksAllowed, err := newTestKeySerialization(typeURL0, []byte("allowed"), tinkpb.OutputPrefixType_TINK, 10)
	if err != nil {
		t.Fatalf("newTestKeySerialization(%q, %q) err = %v, want nil", typeURL0, "allowed", err)
	}
	psAllowed := newTestParametersSerialization(t, typeURL0, []byte("allowed"), tinkpb.OutputPrefixType_TINK)

	if _, err := cfg.PrimitiveFromKey(allowedKey, reflect.TypeFor[testPrimitive0](), token); err != nil {
		t.Errorf("cfg.PrimitiveFromKey(%v, testPrimitive0) err = %v, want nil", allowedKey, err)
	}
	if _, err := cfg.KeyFromParameters(allowedParams, 10, token); err != nil {
		t.Errorf("cfg.KeyFromParameters(%v, 10) err = %v, want nil", allowedParams, err)
	}
	if _, err := cfg.SerializeKey(allowedKey, token); err != nil {
		t.Errorf("cfg.SerializeKey(%v) err = %v, want nil", allowedKey, err)
	}
	if _, err := cfg.ParseKey(ksAllowed, token); err != nil {
		t.Errorf("cfg.ParseKey(%v) err = %v, want nil", ksAllowed, err)
	}
	if _, err := cfg.SerializeParameters(allowedParams, token); err != nil {
		t.Errorf("cfg.SerializeParameters(%v) err = %v, want nil", allowedParams, err)
	}
	if _, err := cfg.ParseParameters(psAllowed, token); err != nil {
		t.Errorf("cfg.ParseParameters(%v) err = %v, want nil", psAllowed, err)
	}

	// Unfiltered parameter type is unaffected across all 6 operations.
	ks1, err := newTestKeySerialization(typeURL1, []byte("disallowed"), tinkpb.OutputPrefixType_RAW, 0)
	if err != nil {
		t.Fatalf("newTestKeySerialization(%q, %q) err = %v, want nil", typeURL1, "disallowed", err)
	}
	ps1 := newTestParametersSerialization(t, typeURL1, []byte("disallowed"), tinkpb.OutputPrefixType_RAW)

	if _, err := cfg.PrimitiveFromKey(testKey0{}, reflect.TypeFor[testPrimitive0](), token); err != nil {
		t.Errorf("cfg.PrimitiveFromKey(testKey0{}, testPrimitive0) err = %v, want nil", err)
	}
	if _, err := cfg.KeyFromParameters(testParameters0{}, 0, token); err != nil {
		t.Errorf("cfg.KeyFromParameters(testParameters0{}, 0) err = %v, want nil", err)
	}
	if _, err := cfg.SerializeKey(testKey0{}, token); err != nil {
		t.Errorf("cfg.SerializeKey(testKey0{}) err = %v, want nil", err)
	}
	if gotKey, err := cfg.ParseKey(ks1, token); err != nil {
		t.Errorf("cfg.ParseKey(%v) err = %v, want nil", ks1, err)
	} else if _, ok := gotKey.(testKey0); !ok {
		t.Errorf("cfg.ParseKey(%v) type = %T, want testKey0", ks1, gotKey)
	}
	if _, err := cfg.SerializeParameters(testParameters0{}, token); err != nil {
		t.Errorf("cfg.SerializeParameters(testParameters0{}) err = %v, want nil", err)
	}
	if gotParams, err := cfg.ParseParameters(ps1, token); err != nil {
		t.Errorf("cfg.ParseParameters(%v) err = %v, want nil", ps1, err)
	} else if _, ok := gotParams.(testParameters0); !ok {
		t.Errorf("cfg.ParseParameters(%v) type = %T, want testParameters0", ps1, gotParams)
	}
}

func TestAddParametersFilterFailsWithNil(t *testing.T) {
	token := internalapi.Token{}
	noopFilter := func(testParamsWithID) error { return nil }

	for _, tc := range []struct {
		name    string
		builder *config.Builder
		filter  func(testParamsWithID) error
	}{
		{name: "nil_builder", builder: nil, filter: noopFilter},
		{name: "nil_filter", builder: config.NewBuilder(), filter: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.AddParametersFilter(tc.builder, tc.filter, token); err == nil {
				t.Errorf("config.AddParametersFilter(builder==nil:%v, filter==nil:%v, token) err = nil, want error", tc.builder == nil, tc.filter == nil)
			}
		})
	}
}

func TestAddParametersFilterFailsWithDuplicates(t *testing.T) {
	b := config.NewBuilder()
	token := internalapi.Token{}
	noopFilter := func(testParamsWithID) error { return nil }

	if err := config.AddParametersFilter(b, noopFilter, token); err != nil {
		t.Fatalf("config.AddParametersFilter(b, noopFilter, token) err = %v, want nil", err)
	}
	if err := config.AddParametersFilter(b, noopFilter, token); err == nil {
		t.Errorf("config.AddParametersFilter(b, duplicate, token) err = nil, want error")
	}
}

func TestAddParametersFilterFailsWithInterfaceType(t *testing.T) {
	b := config.NewBuilder()
	token := internalapi.Token{}
	if err := config.AddParametersFilter(b, func(key.Parameters) error { return nil }, token); err == nil {
		t.Errorf("config.AddParametersFilter[key.Parameters](b, filter, token) err = nil, want error")
	}
}

func TestParseKeyNilParsedKeyWithParametersFilter(t *testing.T) {
	b := config.NewBuilder()
	token := internalapi.Token{}
	if err := config.AddKeyParser(b, typeURL0, &nilKeyParser{}, token); err != nil {
		t.Fatalf("config.AddKeyParser(b, %q, &nilKeyParser{}, token) err = %v, want nil", typeURL0, err)
	}
	if err := config.AddParametersFilter(b, func(testParamsWithID) error { return errors.New("disallowed") }, token); err != nil {
		t.Fatalf("config.AddParametersFilter[testParamsWithID]() err = %v, want nil", err)
	}
	cfg := b.Build()
	ks, err := newTestKeySerialization(typeURL0, []byte("value"), tinkpb.OutputPrefixType_RAW, 0)
	if err != nil {
		t.Fatalf("newTestKeySerialization(%q, %q) err = %v, want nil", typeURL0, "value", err)
	}
	got, err := cfg.ParseKey(ks, token)
	if err != nil {
		t.Fatalf("cfg.ParseKey(%v, token) err = %v, want nil", ks, err)
	}
	if got != nil {
		t.Errorf("cfg.ParseKey(%v, token) = %v, want nil", ks, got)
	}
}

func TestZeroValueBuilderAndImmutabilityWithParametersFilter(t *testing.T) {
	token := internalapi.Token{}
	errDisallowed0 := errors.New("disallowed_0")
	errDisallowed1 := errors.New("disallowed_1")
	var b config.Builder

	if err := config.AddKeyCreator[testParamsWithID](&b, createTestKeyWithID, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParamsWithID]() err = %v, want nil", err)
	}
	if err := config.AddKeyCreator[testParameters0](&b, createTestKey0, token); err != nil {
		t.Fatalf("config.AddKeyCreator[testParameters0]() err = %v, want nil", err)
	}
	// Register a first filter so b.config.parametersFilters is already non-nil
	// before building c1, ensuring Build() actually clones the map.
	if err := config.AddParametersFilter(&b, func(p testParamsWithID) error {
		if p.id == "disallowed" {
			return errDisallowed0
		}
		return nil
	}, token); err != nil {
		t.Fatalf("config.AddParametersFilter[testParamsWithID](&b, filter, token) err = %v, want nil", err)
	}
	c1 := b.Build()

	if err := config.AddParametersFilter(&b, func(testParameters0) error {
		return errDisallowed1
	}, token); err != nil {
		t.Fatalf("config.AddParametersFilter[testParameters0](&b, filter, token) err = %v, want nil", err)
	}

	disallowed := testParamsWithID{id: "disallowed"}
	// c1 enforces the first filter, and must not enforce the filter added after Build().
	if got, err := c1.KeyFromParameters(disallowed, 10, token); !errors.Is(err, errDisallowed0) {
		t.Errorf("c1.KeyFromParameters(%v, 10) = (%v, %v), want error matching %v", disallowed, got, err, errDisallowed0)
	}
	if _, err := c1.KeyFromParameters(testParameters0{}, 0, token); err != nil {
		t.Errorf("c1.KeyFromParameters(testParameters0{}, 0) err = %v, want nil", err)
	}

	// c2 built after the second AddParametersFilter enforces both filters.
	c2 := b.Build()
	if got, err := c2.KeyFromParameters(disallowed, 10, token); !errors.Is(err, errDisallowed0) {
		t.Errorf("c2.KeyFromParameters(%v, 10) = (%v, %v), want error matching %v", disallowed, got, err, errDisallowed0)
	}
	if got, err := c2.KeyFromParameters(testParameters0{}, 0, token); !errors.Is(err, errDisallowed1) {
		t.Errorf("c2.KeyFromParameters(testParameters0{}, 0) = (%v, %v), want error matching %v", got, err, errDisallowed1)
	}
}
