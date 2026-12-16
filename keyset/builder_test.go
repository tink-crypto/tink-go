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

package keyset_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/tink-crypto/tink-go/v2/insecuresecretdataaccess"
	"github.com/tink-crypto/tink-go/v2/internal/config"
	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/internal/internalregistry"
	"github.com/tink-crypto/tink-go/v2/internal/keytest"
	"github.com/tink-crypto/tink-go/v2/internal/registryconfig"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/monitoring"
	"github.com/tink-crypto/tink-go/v2/secretdata"
	"github.com/tink-crypto/tink-go/v2/testing/fakemonitoring"
)

func mustNewKeytestKey(t *testing.T, variant keytest.Variant, keyBytes []byte, idRequirement uint32) *keytest.Key {
	t.Helper()
	params := mustNewKeytestParameters(t, variant)
	k, err := keytest.NewKey(secretdata.NewBytesFromData(keyBytes, insecuresecretdataaccess.Token{}), idRequirement, params)
	if err != nil {
		t.Fatalf("keytest.NewKey(keyBytes, %d, %v) err = %v, want nil", idRequirement, params, err)
	}
	return k
}

func TestBuilder_AddNewKeyFromParameters(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	regCfg := &registryconfig.RegistryConfig{}

	tests := []struct {
		name         string
		variant      keytest.Variant
		kgc          keyset.KeyGenConfig
		opts         []keyset.KeyOpts
		hasWantFixed bool
		wantFixed    uint32
	}{
		{name: "config_tink", variant: keytest.VariantTink, kgc: cfg, opts: []keyset.KeyOpts{keyset.AsPrimary()}},
		{name: "config_tink_fixed_id", variant: keytest.VariantTink, kgc: cfg, opts: []keyset.KeyOpts{keyset.WithFixedID(0x11223344), keyset.AsPrimary()}, hasWantFixed: true, wantFixed: 0x11223344},
		{name: "config_crunchy", variant: keytest.VariantCrunchy, kgc: cfg, opts: []keyset.KeyOpts{keyset.AsPrimary()}},
		{name: "config_no_prefix", variant: keytest.VariantNoPrefix, kgc: cfg, opts: []keyset.KeyOpts{keyset.AsPrimary()}},
		{name: "config_no_prefix_fixed_id", variant: keytest.VariantNoPrefix, kgc: cfg, opts: []keyset.KeyOpts{keyset.WithFixedID(0x55667788), keyset.AsPrimary()}, hasWantFixed: true, wantFixed: 0x55667788},
		{name: "config_no_prefix_fixed_id_zero", variant: keytest.VariantNoPrefix, kgc: cfg, opts: []keyset.KeyOpts{keyset.WithFixedID(0), keyset.AsPrimary()}, hasWantFixed: true, wantFixed: 0},
		{name: "registry_config_tink", variant: keytest.VariantTink, kgc: regCfg, opts: []keyset.KeyOpts{keyset.AsPrimary()}},
		{name: "registry_config_no_prefix", variant: keytest.VariantNoPrefix, kgc: regCfg, opts: []keyset.KeyOpts{keyset.AsPrimary()}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			params := mustNewKeytestParameters(t, tc.variant)
			h, err := keyset.NewBuilder().
				AddNewKeyFromParameters(params, tc.kgc, tc.opts...).
				Build()
			if err != nil {
				t.Fatalf("keyset.NewBuilder().AddNewKeyFromParameters(%v, %T, %v).Build() err = %v, want nil", params, tc.kgc, tc.opts, err)
			}
			if got := h.Len(); got != 1 {
				t.Fatalf("h.Len() = %d, want 1", got)
			}
			primary, err := h.Primary()
			if err != nil {
				t.Fatalf("h.Primary() err = %v, want nil", err)
			}
			entry, err := h.Entry(0)
			if err != nil {
				t.Fatalf("h.Entry(0) err = %v, want nil", err)
			}
			if !primary.Equal(entry) {
				t.Errorf("h.Primary() = %v, want equal to h.Entry(0) = %v", primary, entry)
			}
			if tc.hasWantFixed && primary.KeyID() != tc.wantFixed {
				t.Errorf("AddNewKeyFromParameters(%v, %T, %v) produced primary.KeyID() = %d, want %d", params, tc.kgc, tc.opts, primary.KeyID(), tc.wantFixed)
			}
			if got := primary.KeyStatus(); got != keyset.Enabled {
				t.Errorf("primary.KeyStatus() = %v, want %v", got, keyset.Enabled)
			}
			if !primary.IsPrimary() {
				t.Errorf("primary.IsPrimary() = false, want true")
			}
			k := primary.Key()
			if !k.Parameters().Equal(params) {
				t.Errorf("primary.Key().Parameters() = %v, want %v", k.Parameters(), params)
			}
			wantIDReq := uint32(0)
			if params.HasIDRequirement() {
				wantIDReq = primary.KeyID()
			}
			if idReq, hasIDReq := k.IDRequirement(); idReq != wantIDReq || hasIDReq != params.HasIDRequirement() {
				t.Errorf("primary.Key().IDRequirement() = (%d, %v), want (%d, %v)", idReq, hasIDReq, wantIDReq, params.HasIDRequirement())
			}
		})
	}
}

func TestBuilder_AddNewKeyFromParameters_MultipleCallsWithDistinctConfigs(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	regCfg := &registryconfig.RegistryConfig{}
	tinkParams := mustNewKeytestParameters(t, keytest.VariantTink)
	noPrefixParams := mustNewKeytestParameters(t, keytest.VariantNoPrefix)

	cfgCalls := 0
	wrappedCfg := &stubKeyGenConfig{
		keyFromParameters: func(p key.Parameters, idRequirement uint32) (key.Key, error) {
			cfgCalls++
			return cfg.KeyFromParameters(p, idRequirement, internalapi.Token{})
		},
	}
	regCfgCalls := 0
	wrappedRegCfg := &stubKeyGenConfig{
		keyFromParameters: func(p key.Parameters, idRequirement uint32) (key.Key, error) {
			regCfgCalls++
			return regCfg.KeyFromParameters(p, idRequirement, internalapi.Token{})
		},
	}

	h, err := keyset.NewBuilder().
		AddNewKeyFromParameters(tinkParams, wrappedCfg, keyset.AsPrimary()).
		AddNewKeyFromParameters(noPrefixParams, wrappedRegCfg, keyset.WithStatus(keyset.Disabled)).
		Build()
	if err != nil {
		t.Fatalf("keyset.NewBuilder().AddNewKeyFromParameters(%v, wrappedCfg, AsPrimary()).AddNewKeyFromParameters(%v, wrappedRegCfg, WithStatus(Disabled)).Build() err = %v, want nil", tinkParams, noPrefixParams, err)
	}
	if cfgCalls != 1 {
		t.Errorf("wrappedCfg KeyFromParameters call count = %d, want 1", cfgCalls)
	}
	if regCfgCalls != 1 {
		t.Errorf("wrappedRegCfg KeyFromParameters call count = %d, want 1", regCfgCalls)
	}
	if got := h.Len(); got != 2 {
		t.Fatalf("h.Len() = %d, want 2", got)
	}

	entry0, err := h.Entry(0)
	if err != nil {
		t.Fatalf("h.Entry(0) err = %v, want nil", err)
	}
	entry1, err := h.Entry(1)
	if err != nil {
		t.Fatalf("h.Entry(1) err = %v, want nil", err)
	}
	if entry0.KeyID() == entry1.KeyID() {
		t.Errorf("multiple AddNewKeyFromParameters calls assigned duplicate KeyID = %d, want distinct IDs", entry0.KeyID())
	}
	if entry0.KeyStatus() != keyset.Enabled || !entry0.IsPrimary() {
		t.Errorf("h.Entry(0) = (status=%v, primary=%v), want (status=Enabled, primary=true)", entry0.KeyStatus(), entry0.IsPrimary())
	}
	if !entry0.Key().Parameters().Equal(tinkParams) {
		t.Errorf("h.Entry(0).Key().Parameters() = %v, want %v", entry0.Key().Parameters(), tinkParams)
	}
	if idReq, hasIDReq := entry0.Key().IDRequirement(); !hasIDReq || idReq != entry0.KeyID() {
		t.Errorf("h.Entry(0).Key().IDRequirement() = (%d, %v), want (%d, true)", idReq, hasIDReq, entry0.KeyID())
	}
	if entry1.KeyStatus() != keyset.Disabled || entry1.IsPrimary() {
		t.Errorf("h.Entry(1) = (status=%v, primary=%v), want (status=Disabled, primary=false)", entry1.KeyStatus(), entry1.IsPrimary())
	}
	if !entry1.Key().Parameters().Equal(noPrefixParams) {
		t.Errorf("h.Entry(1).Key().Parameters() = %v, want %v", entry1.Key().Parameters(), noPrefixParams)
	}
	if idReq, hasIDReq := entry1.Key().IDRequirement(); hasIDReq || idReq != 0 {
		t.Errorf("h.Entry(1).Key().IDRequirement() = (%d, %v), want (0, false)", idReq, hasIDReq)
	}
	if entry0.Key().Equal(entry1.Key()) {
		t.Errorf("h.Entry(0).Key().Equal(h.Entry(1).Key()) = true, want false")
	}
}

func TestBuilder_AddKey(t *testing.T) {
	tinkKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	noPrefixKey := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes2, 0)

	tests := []struct {
		name         string
		key          key.Key
		opts         []keyset.KeyOpts
		hasWantFixed bool
		wantFixed    uint32
	}{
		{
			name:         "tink_default_id",
			key:          tinkKey,
			opts:         []keyset.KeyOpts{keyset.AsPrimary()},
			hasWantFixed: true,
			wantFixed:    101,
		},
		{
			name:         "tink_matching_fixed_id",
			key:          tinkKey,
			opts:         []keyset.KeyOpts{keyset.WithFixedID(101), keyset.AsPrimary()},
			hasWantFixed: true,
			wantFixed:    101,
		},
		{
			name: "no_prefix_random_id",
			key:  noPrefixKey,
			opts: []keyset.KeyOpts{keyset.AsPrimary()},
		},
		{
			name:         "no_prefix_fixed_id",
			key:          noPrefixKey,
			opts:         []keyset.KeyOpts{keyset.WithFixedID(202), keyset.AsPrimary()},
			hasWantFixed: true,
			wantFixed:    202,
		},
		{
			name:         "no_prefix_fixed_id_zero",
			key:          noPrefixKey,
			opts:         []keyset.KeyOpts{keyset.WithFixedID(0), keyset.AsPrimary()},
			hasWantFixed: true,
			wantFixed:    0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, err := keyset.NewBuilder().
				AddKey(tc.key, tc.opts...).
				Build()
			if err != nil {
				t.Fatalf("keyset.NewBuilder().AddKey(%v, %v).Build() err = %v, want nil", tc.key, tc.opts, err)
			}
			if got := h.Len(); got != 1 {
				t.Fatalf("h.Len() = %d, want 1", got)
			}
			primary, err := h.Primary()
			if err != nil {
				t.Fatalf("h.Primary() err = %v, want nil", err)
			}
			entry, err := h.Entry(0)
			if err != nil {
				t.Fatalf("h.Entry(0) err = %v, want nil", err)
			}
			if !primary.Equal(entry) {
				t.Errorf("h.Primary() = %v, want equal to h.Entry(0) = %v", primary, entry)
			}
			if tc.hasWantFixed && primary.KeyID() != tc.wantFixed {
				t.Errorf("AddKey(%v, %v) produced primary.KeyID() = %d, want %d", tc.key, tc.opts, primary.KeyID(), tc.wantFixed)
			}
			if got := primary.KeyStatus(); got != keyset.Enabled {
				t.Errorf("primary.KeyStatus() = %v, want %v", got, keyset.Enabled)
			}
			if !primary.IsPrimary() {
				t.Errorf("primary.IsPrimary() = false, want true")
			}
			if !primary.Key().Equal(tc.key) {
				t.Errorf("primary.Key() = %v, want %v", primary.Key(), tc.key)
			}
		})
	}
}

func TestBuilder_AddKey_NoPrefixAssignsDistinctIDs(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes1, 0)
	k2 := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes2, 0)

	h, err := keyset.NewBuilder().
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2).
		Build()
	if err != nil {
		t.Fatalf("keyset.NewBuilder().AddKey(%v, AsPrimary()).AddKey(%v).Build() err = %v, want nil", k1, k2, err)
	}
	if got := h.Len(); got != 2 {
		t.Fatalf("h.Len() = %d, want 2", got)
	}
	entry0, err := h.Entry(0)
	if err != nil {
		t.Fatalf("h.Entry(0) err = %v, want nil", err)
	}
	entry1, err := h.Entry(1)
	if err != nil {
		t.Fatalf("h.Entry(1) err = %v, want nil", err)
	}
	if entry0.KeyID() == entry1.KeyID() {
		t.Errorf("AddKey(%v, AsPrimary()).AddKey(%v) assigned duplicate KeyID = %d, want distinct IDs", k1, k2, entry0.KeyID())
	}
	if entry0.KeyStatus() != keyset.Enabled || !entry0.IsPrimary() || !entry0.Key().Equal(k1) {
		t.Errorf("h.Entry(0) = (status=%v, primary=%v, key=%v), want (status=Enabled, primary=true, key=%v)",
			entry0.KeyStatus(), entry0.IsPrimary(), entry0.Key(), k1)
	}
	if entry1.KeyStatus() != keyset.Enabled || entry1.IsPrimary() || !entry1.Key().Equal(k2) {
		t.Errorf("h.Entry(1) = (status=%v, primary=%v, key=%v), want (status=Enabled, primary=false, key=%v)",
			entry1.KeyStatus(), entry1.IsPrimary(), entry1.Key(), k2)
	}
}

func TestBuilder_MultiKeyAndOptions(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes2, 0)
	k3 := mustNewKeytestKey(t, keytest.VariantCrunchy, equalTestKeyBytes1, 303)
	params := mustNewKeytestParameters(t, keytest.VariantTink)

	// Adding a second primary moves primary off k1 while keeping k1 Enabled.
	h, err := keyset.NewBuilder().
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2, keyset.WithFixedID(202), keyset.AsPrimary()).
		AddKey(k3, keyset.WithStatus(keyset.Disabled)).
		AddNewKeyFromParameters(params, cfg, keyset.WithStatus(keyset.Destroyed)).
		Build()
	if err != nil {
		t.Fatalf("chained NewBuilder().AddKey(k1, AsPrimary()).AddKey(k2, WithFixedID(202), AsPrimary()).AddKey(k3, WithStatus(Disabled)).AddNewKeyFromParameters(%v, cfg, WithStatus(Destroyed)).Build() err = %v, want nil", params, err)
	}

	if got := h.Len(); got != 4 {
		t.Fatalf("h.Len() = %d, want 4", got)
	}
	primary, err := h.Primary()
	if err != nil {
		t.Fatalf("h.Primary() err = %v, want nil", err)
	}
	if got := primary.KeyID(); got != 202 {
		t.Errorf("h.Primary().KeyID() = %d, want 202", got)
	}

	wantExplicitEntries := []struct {
		key       key.Key
		keyID     uint32
		status    keyset.KeyStatus
		isPrimary bool
	}{
		{key: k1, keyID: 101, status: keyset.Enabled, isPrimary: false},
		{key: k2, keyID: 202, status: keyset.Enabled, isPrimary: true},
		{key: k3, keyID: 303, status: keyset.Disabled, isPrimary: false},
	}
	for i, want := range wantExplicitEntries {
		entry, err := h.Entry(i)
		if err != nil {
			t.Fatalf("h.Entry(%d) err = %v, want nil", i, err)
		}
		if entry.KeyID() != want.keyID || entry.KeyStatus() != want.status || entry.IsPrimary() != want.isPrimary {
			t.Errorf("h.Entry(%d) = (id=%d, status=%v, primary=%v), want (id=%d, status=%v, primary=%v)",
				i, entry.KeyID(), entry.KeyStatus(), entry.IsPrimary(), want.keyID, want.status, want.isPrimary)
		}
		if !entry.Key().Equal(want.key) {
			t.Errorf("h.Entry(%d).Key() = %v, want %v", i, entry.Key(), want.key)
		}
	}

	entry3, err := h.Entry(h.Len() - 1)
	if err != nil {
		t.Fatalf("h.Entry(%d) err = %v, want nil", h.Len()-1, err)
	}
	if entry3.KeyID() == 101 || entry3.KeyID() == 202 || entry3.KeyID() == 303 {
		t.Errorf("AddNewKeyFromParameters(%v, cfg, WithStatus(Destroyed)) assigned existing key ID %d, want distinct ID", params, entry3.KeyID())
	}
	if entry3.KeyStatus() != keyset.Destroyed || entry3.IsPrimary() {
		t.Errorf("h.Entry(3) = (status=%v, primary=%v), want (status=Destroyed, primary=false)",
			entry3.KeyStatus(), entry3.IsPrimary())
	}
	if !entry3.Key().Parameters().Equal(params) {
		t.Errorf("h.Entry(3).Key().Parameters() = %v, want %v", entry3.Key().Parameters(), params)
	}
	if idReq, hasIDReq := entry3.Key().IDRequirement(); !hasIDReq || idReq != entry3.KeyID() {
		t.Errorf("h.Entry(3).Key().IDRequirement() = (%d, %v), want (%d, true)", idReq, hasIDReq, entry3.KeyID())
	}
}

func TestBuilder_MutationsAfterBuildDoNotAffectHandle(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	params := mustNewKeytestParameters(t, keytest.VariantTink)

	b := keyset.NewBuilder().AddKey(k1, keyset.AsPrimary())
	h, err := b.Build()
	if err != nil {
		t.Fatalf("NewBuilder().AddKey(%v, AsPrimary()).Build() err = %v, want nil", k1, err)
	}
	h2, err := b.AddNewKeyFromParameters(params, cfg, keyset.AsPrimary()).Build()
	if err != nil {
		t.Fatalf("b.AddNewKeyFromParameters(%v, cfg, AsPrimary()).Build() after first Build err = %v, want nil", params, err)
	}
	if got := h2.Len(); got != 2 {
		t.Errorf("second Build h2.Len() = %d, want 2", got)
	}

	if got := h.Len(); got != 1 {
		t.Fatalf("first Build h.Len() = %d, want 1", got)
	}
	primary, err := h.Primary()
	if err != nil {
		t.Fatalf("h.Primary() err = %v, want nil", err)
	}
	if primary.KeyID() != 101 || primary.KeyStatus() != keyset.Enabled || !primary.IsPrimary() {
		t.Errorf("h.Primary() = (id=%d, status=%v, primary=%v), want (id=101, status=Enabled, primary=true)",
			primary.KeyID(), primary.KeyStatus(), primary.IsPrimary())
	}
	if !primary.Key().Equal(k1) {
		t.Errorf("h.Primary().Key() = %v, want %v", primary.Key(), k1)
	}
}

func TestBuilder_BuildWithAnnotations(t *testing.T) {
	t.Cleanup(func() { internalregistry.ClearMonitoringClient() })
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient(%v) err = %v, want nil", fakeClient, err)
	}

	cfg := mustNewKeyGenTestConfig(t)
	params := mustNewKeytestParameters(t, keytest.VariantTink)
	annotations := map[string]string{"env": "test"}

	h, err := keyset.NewBuilder().
		AddNewKeyFromParameters(params, cfg, keyset.AsPrimary()).
		Build(keyset.WithAnnotations(annotations))
	if err != nil {
		t.Fatalf("keyset.NewBuilder().AddNewKeyFromParameters(%v, cfg, AsPrimary()).Build(WithAnnotations(%v)) err = %v, want nil", params, annotations, err)
	}
	if diff := cmp.Diff(annotations, h.Annotations(internalapi.Token{})); diff != "" {
		t.Errorf("h.Annotations() diff (-want +got):\n%s", diff)
	}
	if got := len(fakeClient.KeyExportsLogs()); got != 0 {
		t.Errorf("len(fakeClient.KeyExportsLogs()) before entry.Key() = %d, want 0", got)
	}

	entry, err := h.Primary()
	if err != nil {
		t.Fatalf("h.Primary() err = %v, want nil", err)
	}
	k := entry.Key()
	want := []*fakemonitoring.LogKeyExport{
		{
			KeyID: entry.KeyID(),
			Context: &monitoring.Context{
				Primitive:   "keyset_handle",
				APIFunction: "get_key",
				KeysetInfo: &monitoring.KeysetInfo{
					Annotations:  annotations,
					PrimaryKeyID: entry.KeyID(),
					Entries: []*monitoring.Entry{
						{Status: monitoring.Enabled, KeyID: entry.KeyID(), Key: k},
					},
				},
			},
		},
	}
	if diff := cmp.Diff(want, fakeClient.KeyExportsLogs()); diff != "" {
		t.Errorf("fakeClient.KeyExportsLogs() diff (-want +got):\n%s", diff)
	}
}

func TestBuilder_AddNewKeyFromParameters_FailFastBeforeKeyGen(t *testing.T) {
	tinkParams := mustNewKeytestParameters(t, keytest.VariantTink)
	noPrefixParams := mustNewKeytestParameters(t, keytest.VariantNoPrefix)
	existingKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 100)

	tests := []struct {
		name   string
		params key.Parameters
		opts   []keyset.KeyOpts
	}{
		{name: "nil_params", params: nil},
		{name: "nil_option", params: tinkParams, opts: []keyset.KeyOpts{nil}},
		{name: "unknown_status", params: tinkParams, opts: []keyset.KeyOpts{keyset.WithStatus(keyset.Unknown)}},
		{name: "invalid_status", params: tinkParams, opts: []keyset.KeyOpts{keyset.WithStatus(keyset.KeyStatus(99))}},
		{name: "primary_disabled", params: tinkParams, opts: []keyset.KeyOpts{keyset.WithStatus(keyset.Disabled), keyset.AsPrimary()}},
		{name: "primary_destroyed", params: tinkParams, opts: []keyset.KeyOpts{keyset.WithStatus(keyset.Destroyed), keyset.AsPrimary()}},
		{name: "duplicate_fixed_id_tink", params: tinkParams, opts: []keyset.KeyOpts{keyset.WithFixedID(100)}},
		{name: "duplicate_fixed_id_no_prefix", params: noPrefixParams, opts: []keyset.KeyOpts{keyset.WithFixedID(100)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keyGenCalls := 0
			countingCfg := &stubKeyGenConfig{
				keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
					keyGenCalls++
					return nil, errors.New("unexpected call to KeyFromParameters")
				},
			}
			_, err := keyset.NewBuilder().
				AddKey(existingKey, keyset.AsPrimary()).
				AddNewKeyFromParameters(tc.params, countingCfg, tc.opts...).
				Build()
			if err == nil {
				t.Errorf("NewBuilder().AddKey(existingKey, AsPrimary()).AddNewKeyFromParameters(%v, countingCfg, %v).Build() err = nil, want error", tc.params, tc.opts)
			}
			if keyGenCalls != 0 {
				t.Errorf("AddNewKeyFromParameters(%v, countingCfg, %v): KeyFromParameters call count = %d, want 0", tc.params, tc.opts, keyGenCalls)
			}
		})
	}
}

func TestBuilder_AddNewKeyFromParameters_Errors(t *testing.T) {
	emptyCfg := config.NewBuilder().Build()
	tinkParams := mustNewKeytestParameters(t, keytest.VariantTink)
	existingKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 100)

	tests := []struct {
		name   string
		kgc    keyset.KeyGenConfig
		params key.Parameters
	}{
		{name: "nil_config", kgc: nil, params: tinkParams},
		{name: "nil_params_and_nil_config", kgc: nil, params: nil},
		{name: "unregistered_params", kgc: &emptyCfg, params: tinkParams},
		{
			name:   "key_from_parameters_error",
			kgc:    &stubKeyGenConfig{keyFromParameters: func(key.Parameters, uint32) (key.Key, error) { return nil, errors.New("boom") }},
			params: tinkParams,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := keyset.NewBuilder().
				AddKey(existingKey, keyset.AsPrimary()).
				AddNewKeyFromParameters(tc.params, tc.kgc, keyset.WithFixedID(200), keyset.AsPrimary()).
				Build()
			if err == nil {
				t.Errorf("NewBuilder().AddKey(existingKey, AsPrimary()).AddNewKeyFromParameters(%v, %T, WithFixedID(200), AsPrimary()).Build() err = nil, want error", tc.params, tc.kgc)
			}
		})
	}
}

func TestBuilder_AddKey_Errors(t *testing.T) {
	existingKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 100)
	sameIDKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 100)
	otherTinkKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 200)
	rawKey := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes2, 0)

	tests := []struct {
		name string
		key  key.Key
		opts []keyset.KeyOpts
	}{
		{name: "nil_key", key: nil},
		{name: "nil_option", key: otherTinkKey, opts: []keyset.KeyOpts{nil}},
		{name: "unknown_status", key: otherTinkKey, opts: []keyset.KeyOpts{keyset.WithStatus(keyset.Unknown)}},
		{name: "invalid_status", key: otherTinkKey, opts: []keyset.KeyOpts{keyset.WithStatus(keyset.KeyStatus(99))}},
		{name: "primary_disabled", key: otherTinkKey, opts: []keyset.KeyOpts{keyset.WithStatus(keyset.Disabled), keyset.AsPrimary()}},
		{name: "primary_destroyed", key: otherTinkKey, opts: []keyset.KeyOpts{keyset.WithStatus(keyset.Destroyed), keyset.AsPrimary()}},
		{name: "duplicate_id_requirement", key: sameIDKey},
		{name: "duplicate_fixed_id", key: rawKey, opts: []keyset.KeyOpts{keyset.WithFixedID(100)}},
		{name: "conflicting_fixed_id", key: otherTinkKey, opts: []keyset.KeyOpts{keyset.WithFixedID(999)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := keyset.NewBuilder().
				AddKey(existingKey, keyset.AsPrimary()).
				AddKey(tc.key, tc.opts...).
				Build()
			if err == nil {
				t.Errorf("NewBuilder().AddKey(existingKey, AsPrimary()).AddKey(%v, %v).Build() err = nil, want error", tc.key, tc.opts)
			}
		})
	}
}

func TestBuilder_StickyError_AfterAddKeyError(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	existingKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 100)
	otherKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 200)
	rawKey := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes2, 0)
	tinkParams := mustNewKeytestParameters(t, keytest.VariantTink)

	_, secondErr := keyset.NewBuilder().AddNewKeyFromParameters(nil, cfg).Build()
	if secondErr == nil {
		t.Fatalf("NewBuilder().AddNewKeyFromParameters(nil, cfg).Build() err = nil, want error")
	}

	tests := []struct {
		name string
		key  key.Key
		opts []keyset.KeyOpts
	}{
		{name: "nil_key", key: nil},
		{name: "invalid_option", key: otherKey, opts: []keyset.KeyOpts{keyset.WithStatus(keyset.Unknown)}},
		{name: "duplicate_fixed_id", key: rawKey, opts: []keyset.KeyOpts{keyset.WithFixedID(100)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, wantErr := keyset.NewBuilder().
				AddKey(existingKey, keyset.AsPrimary()).
				AddKey(tc.key, tc.opts...).
				Build()
			if wantErr == nil {
				t.Fatalf("NewBuilder().AddKey(existingKey, AsPrimary()).AddKey(%v, %v).Build() err = nil, want error", tc.key, tc.opts)
			}
			if wantErr.Error() == secondErr.Error() {
				t.Fatalf("AddKey(%v, %v) err = %q matches second err, want distinct errors", tc.key, tc.opts, wantErr)
			}

			keyGenCalls := 0
			countingCfg := &stubKeyGenConfig{
				keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
					keyGenCalls++
					return nil, errors.New("second keygen error")
				},
			}
			_, gotErr := keyset.NewBuilder().
				AddKey(existingKey, keyset.AsPrimary()).
				AddKey(tc.key, tc.opts...).
				AddNewKeyFromParameters(tinkParams, countingCfg).
				AddNewKeyFromParameters(nil, countingCfg).
				Build(nil)
			if keyGenCalls != 0 {
				t.Errorf("chained AddKey(%v, %v).AddNewKeyFromParameters(%v, countingCfg): KeyFromParameters call count = %d, want 0", tc.key, tc.opts, tinkParams, keyGenCalls)
			}
			if gotErr == nil {
				t.Fatalf("chained AddKey(%v, %v)...Build(nil) err = nil, want %q", tc.key, tc.opts, wantErr)
			}
			if gotErr.Error() != wantErr.Error() {
				t.Errorf("chained AddKey(%v, %v)...Build(nil) err = %q, want first error %q", tc.key, tc.opts, gotErr, wantErr)
			}
		})
	}
}

func TestBuilder_StickyError_AfterAddNewKeyError(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	existingKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 100)
	tinkParams := mustNewKeytestParameters(t, keytest.VariantTink)

	_, secondErr := keyset.NewBuilder().AddKey(nil).Build()
	if secondErr == nil {
		t.Fatalf("NewBuilder().AddKey(nil).Build() err = nil, want error")
	}

	tests := []struct {
		name   string
		params key.Parameters
		opts   []keyset.KeyOpts
	}{
		{name: "nil_params", params: nil},
		{name: "invalid_option", params: tinkParams, opts: []keyset.KeyOpts{keyset.WithStatus(keyset.Unknown)}},
		{name: "duplicate_fixed_id", params: tinkParams, opts: []keyset.KeyOpts{keyset.WithFixedID(100)}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, wantErr := keyset.NewBuilder().
				AddKey(existingKey, keyset.AsPrimary()).
				AddNewKeyFromParameters(tc.params, cfg, tc.opts...).
				Build()
			if wantErr == nil {
				t.Fatalf("NewBuilder().AddKey(existingKey, AsPrimary()).AddNewKeyFromParameters(%v, cfg, %v).Build() err = nil, want error", tc.params, tc.opts)
			}
			if wantErr.Error() == secondErr.Error() {
				t.Fatalf("AddNewKeyFromParameters(%v, cfg, %v) err = %q matches second err, want distinct errors", tc.params, tc.opts, wantErr)
			}

			keyGenCalls := 0
			countingCfg := &stubKeyGenConfig{
				keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
					keyGenCalls++
					return nil, errors.New("second keygen error")
				},
			}
			_, gotErr := keyset.NewBuilder().
				AddKey(existingKey, keyset.AsPrimary()).
				AddNewKeyFromParameters(tc.params, countingCfg, tc.opts...).
				AddNewKeyFromParameters(tinkParams, countingCfg).
				AddKey(nil).
				Build(nil)
			if keyGenCalls != 0 {
				t.Errorf("chained AddNewKeyFromParameters(%v, countingCfg, %v).AddNewKeyFromParameters(%v, countingCfg): KeyFromParameters call count = %d, want 0", tc.params, tc.opts, tinkParams, keyGenCalls)
			}
			if gotErr == nil {
				t.Fatalf("chained AddNewKeyFromParameters(%v, countingCfg, %v)...Build(nil) err = nil, want %q", tc.params, tc.opts, wantErr)
			}
			if gotErr.Error() != wantErr.Error() {
				t.Errorf("chained AddNewKeyFromParameters(%v, countingCfg, %v)...Build(nil) err = %q, want first error %q", tc.params, tc.opts, gotErr, wantErr)
			}
		})
	}
}

func TestBuilder_StickyError_AfterAddNewKeyNilConfig(t *testing.T) {
	existingKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 100)
	tinkParams := mustNewKeytestParameters(t, keytest.VariantTink)

	_, wantErr := keyset.NewBuilder().
		AddKey(existingKey, keyset.AsPrimary()).
		AddNewKeyFromParameters(tinkParams, nil).
		Build()
	if wantErr == nil {
		t.Fatalf("NewBuilder().AddKey(existingKey, AsPrimary()).AddNewKeyFromParameters(%v, nil).Build() err = nil, want error", tinkParams)
	}
	_, addNilKeyErr := keyset.NewBuilder().AddKey(nil).Build()
	if addNilKeyErr == nil {
		t.Fatalf("NewBuilder().AddKey(nil).Build() err = nil, want error")
	}
	if wantErr.Error() == addNilKeyErr.Error() {
		t.Fatalf("AddNewKeyFromParameters(%v, nil) err = %q matches AddKey(nil) err, want distinct errors", tinkParams, wantErr)
	}

	keyGenCalls := 0
	countingCfg := &stubKeyGenConfig{
		keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
			keyGenCalls++
			return nil, errors.New("unexpected call to KeyFromParameters")
		},
	}
	_, gotErr := keyset.NewBuilder().
		AddKey(existingKey, keyset.AsPrimary()).
		AddNewKeyFromParameters(tinkParams, nil).
		AddNewKeyFromParameters(tinkParams, countingCfg, keyset.AsPrimary()).
		AddKey(nil).
		Build(nil)
	if keyGenCalls != 0 {
		t.Errorf("chained AddNewKeyFromParameters(%v, nil).AddNewKeyFromParameters(%v, countingCfg): KeyFromParameters call count = %d, want 0", tinkParams, tinkParams, keyGenCalls)
	}
	if gotErr == nil {
		t.Fatalf("chained AddNewKeyFromParameters(%v, nil)...Build(nil) err = nil, want %q", tinkParams, wantErr)
	}
	if gotErr.Error() != wantErr.Error() {
		t.Errorf("chained AddNewKeyFromParameters(%v, nil)...Build(nil) err = %q, want first error %q", tinkParams, gotErr, wantErr)
	}
}

func TestBuilder_StickyError_AfterKeyFromParametersError(t *testing.T) {
	existingKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 100)
	tinkParams := mustNewKeytestParameters(t, keytest.VariantTink)
	errFirst := errors.New("first keygen failure")
	errSecond := errors.New("second keygen failure")

	keyGenCalls := 0
	countingCfg := &stubKeyGenConfig{
		keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
			keyGenCalls++
			if keyGenCalls == 1 {
				return nil, errFirst
			}
			return nil, errSecond
		},
	}

	_, err := keyset.NewBuilder().
		AddKey(existingKey, keyset.AsPrimary()).
		AddNewKeyFromParameters(tinkParams, countingCfg).
		AddNewKeyFromParameters(tinkParams, countingCfg).
		AddKey(nil).
		Build(nil)
	if keyGenCalls != 1 {
		t.Errorf("chained AddNewKeyFromParameters(%v, countingCfg).AddNewKeyFromParameters(%v, countingCfg): KeyFromParameters call count = %d, want 1", tinkParams, tinkParams, keyGenCalls)
	}
	if err == nil {
		t.Fatalf("chained AddNewKeyFromParameters(%v, countingCfg)...Build(nil) err = nil, want error containing %q", tinkParams, errFirst)
	}
	if !strings.Contains(err.Error(), errFirst.Error()) {
		t.Errorf("chained AddNewKeyFromParameters(%v, countingCfg)...Build(nil) err = %q, want error containing %q", tinkParams, err, errFirst)
	}
}

func TestBuilder_BuildEmptyAndNoPrimaryFail(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 1)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 2)

	b := keyset.NewBuilder()
	if _, err := b.Build(); err == nil {
		t.Errorf("empty NewBuilder().Build() err = nil, want error")
	}
	b.AddKey(k1)
	if _, err := b.Build(); err == nil {
		t.Errorf("NewBuilder().AddKey(%v).Build() without primary err = nil, want error", k1)
	}
	// Build validation errors are not sticky: adding a primary key afterward still succeeds.
	h, err := b.AddKey(k2, keyset.AsPrimary()).Build()
	if err != nil {
		t.Fatalf("b.AddKey(%v, AsPrimary()).Build() after Build errors err = %v, want nil", k2, err)
	}
	if got := h.Len(); got != 2 {
		t.Errorf("b.AddKey(%v, AsPrimary()).Build() h.Len() = %d, want 2", k2, got)
	}
}

func TestBuilder_BuildInvalidOptionsFail(t *testing.T) {
	k := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 1)
	dupOpt := keyset.WithAnnotations(map[string]string{"env": "test"})

	tests := []struct {
		name string
		opts []keyset.Option
	}{
		{name: "nil_option", opts: []keyset.Option{nil}},
		{name: "duplicate_with_annotations", opts: []keyset.Option{dupOpt, dupOpt}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := keyset.NewBuilder().AddKey(k, keyset.AsPrimary())
			if _, err := b.Build(tc.opts...); err == nil {
				t.Errorf("b.Build(%v) err = nil, want error", tc.opts)
			}
			// Build option errors are not sticky: a subsequent Build() still succeeds.
			if _, err := b.Build(); err != nil {
				t.Errorf("b.Build() after failed Build(%v) err = %v, want nil", tc.opts, err)
			}
		})
	}
}

func TestNewBuilderFromHandle_NilHandleFails(t *testing.T) {
	params := mustNewKeytestParameters(t, keytest.VariantTink)
	_, addNilKeyErr := keyset.NewBuilder().AddKey(nil).Build()
	if addNilKeyErr == nil {
		t.Fatalf("keyset.NewBuilder().AddKey(nil).Build() err = nil, want error")
	}

	_, wantErr := keyset.NewBuilderFromHandle(nil).Build()
	if wantErr == nil {
		t.Fatalf("keyset.NewBuilderFromHandle(nil).Build() err = nil, want error")
	}
	if wantErr.Error() == addNilKeyErr.Error() {
		t.Fatalf("keyset.NewBuilderFromHandle(nil).Build() err = %q matches AddKey(nil) err, want distinct errors", wantErr)
	}

	keyGenCalls := 0
	countingCfg := &stubKeyGenConfig{
		keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
			keyGenCalls++
			return nil, errors.New("unexpected call to KeyFromParameters")
		},
	}
	_, gotErr := keyset.NewBuilderFromHandle(nil).
		AddNewKeyFromParameters(params, countingCfg, keyset.AsPrimary()).
		SetPrimary(999).
		SetStatus(999, keyset.Unknown).
		Delete(999).
		AddKey(nil).
		Build(nil)
	if keyGenCalls != 0 {
		t.Errorf("NewBuilderFromHandle(nil).AddNewKeyFromParameters(%v, countingCfg): KeyFromParameters call count = %d, want 0", params, keyGenCalls)
	}
	if gotErr == nil {
		t.Fatalf("chained NewBuilderFromHandle(nil)...Build(nil) err = nil, want %q", wantErr)
	}
	if gotErr.Error() != wantErr.Error() {
		t.Errorf("chained NewBuilderFromHandle(nil)...Build(nil) err = %q, want first error %q", gotErr, wantErr)
	}
}

func TestNewBuilderFromHandle_CopiesEntriesAndAddsNewKey(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	k3 := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes1, 0)

	h1, err := keyset.NewBuilder().
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2, keyset.WithStatus(keyset.Disabled)).
		Build()
	if err != nil {
		t.Fatalf("NewBuilder().AddKey(k1, AsPrimary()).AddKey(k2, WithStatus(Disabled)).Build() err = %v, want nil", err)
	}

	h2, err := keyset.NewBuilderFromHandle(h1).
		AddKey(k3).
		Build()
	if err != nil {
		t.Fatalf("NewBuilderFromHandle(h1).AddKey(%v).Build() err = %v, want nil", k3, err)
	}

	if got := h2.Len(); got != 3 {
		t.Fatalf("h2.Len() = %d, want 3", got)
	}
	entry2, err := h2.Entry(2)
	if err != nil {
		t.Fatalf("h2.Entry(2) err = %v, want nil", err)
	}
	id3 := entry2.KeyID()
	if id3 == 101 || id3 == 202 {
		t.Errorf("NewBuilderFromHandle(h1).AddKey(%v) assigned existing key ID %d, want ID distinct from 101 and 202", k3, id3)
	}

	wantEntries := []struct {
		key       key.Key
		keyID     uint32
		status    keyset.KeyStatus
		isPrimary bool
	}{
		{key: k1, keyID: 101, status: keyset.Enabled, isPrimary: true},
		{key: k2, keyID: 202, status: keyset.Disabled, isPrimary: false},
		{key: k3, keyID: id3, status: keyset.Enabled, isPrimary: false},
	}
	for i, want := range wantEntries {
		entry, err := h2.Entry(i)
		if err != nil {
			t.Fatalf("h2.Entry(%d) err = %v, want nil", i, err)
		}
		if entry.KeyID() != want.keyID || entry.KeyStatus() != want.status || entry.IsPrimary() != want.isPrimary {
			t.Errorf("h2.Entry(%d) = (id=%d, status=%v, primary=%v), want (id=%d, status=%v, primary=%v)",
				i, entry.KeyID(), entry.KeyStatus(), entry.IsPrimary(), want.keyID, want.status, want.isPrimary)
		}
		if !entry.Key().Equal(want.key) {
			t.Errorf("h2.Entry(%d).Key() = %v, want %v", i, entry.Key(), want.key)
		}
	}
}

func TestNewBuilderFromHandle_MutatesWithoutKeyGenConfig(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	k3 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 303)

	h1, err := keyset.NewBuilder().
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2).
		AddKey(k3, keyset.WithStatus(keyset.Disabled)).
		Build()
	if err != nil {
		t.Fatalf("NewBuilder().AddKey(k1, AsPrimary()).AddKey(k2).AddKey(k3, WithStatus(Disabled)).Build() err = %v, want nil", err)
	}

	h2, err := keyset.NewBuilderFromHandle(h1).
		SetPrimary(202).
		SetStatus(101, keyset.Disabled).
		Delete(303).
		Build()
	if err != nil {
		t.Fatalf("NewBuilderFromHandle(h1).SetPrimary(202).SetStatus(101, Disabled).Delete(303).Build() err = %v, want nil", err)
	}
	if got := h2.Len(); got != 2 {
		t.Fatalf("h2.Len() = %d, want 2", got)
	}

	wantH2 := []struct {
		key       key.Key
		keyID     uint32
		status    keyset.KeyStatus
		isPrimary bool
	}{
		{key: k1, keyID: 101, status: keyset.Disabled, isPrimary: false},
		{key: k2, keyID: 202, status: keyset.Enabled, isPrimary: true},
	}
	for i, want := range wantH2 {
		entry, err := h2.Entry(i)
		if err != nil {
			t.Fatalf("h2.Entry(%d) err = %v, want nil", i, err)
		}
		if entry.KeyID() != want.keyID || entry.KeyStatus() != want.status || entry.IsPrimary() != want.isPrimary {
			t.Errorf("h2.Entry(%d) = (id=%d, status=%v, primary=%v), want (id=%d, status=%v, primary=%v)",
				i, entry.KeyID(), entry.KeyStatus(), entry.IsPrimary(), want.keyID, want.status, want.isPrimary)
		}
		if !entry.Key().Equal(want.key) {
			t.Errorf("h2.Entry(%d).Key() = %v, want %v", i, entry.Key(), want.key)
		}
	}

	if got := h1.Len(); got != 3 {
		t.Fatalf("original h1.Len() = %d, want 3", got)
	}
}

func TestNewBuilderFromHandle_AddKeyRejectsExistingKeyIDs(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	rawKey := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes1, 0)

	h1, err := keyset.NewBuilder().
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2, keyset.WithStatus(keyset.Disabled)).
		Build()
	if err != nil {
		t.Fatalf("NewBuilder().AddKey(k1, AsPrimary()).AddKey(k2, WithStatus(Disabled)).Build() err = %v, want nil", err)
	}

	tests := []struct {
		name  string
		keyID uint32
	}{
		{name: "existing_primary_id", keyID: 101},
		{name: "existing_disabled_id", keyID: 202},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := keyset.NewBuilderFromHandle(h1).AddKey(rawKey, keyset.WithFixedID(tc.keyID)).Build(); err == nil {
				t.Errorf("NewBuilderFromHandle(h1).AddKey(rawKey, WithFixedID(%d)).Build() err = nil, want error", tc.keyID)
			}
		})
	}
}

func TestNewBuilderFromHandle_AddNewKeyRejectsExistingKeyIDBeforeKeyGen(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	params := mustNewKeytestParameters(t, keytest.VariantTink)

	h1, err := keyset.NewBuilder().AddKey(k1, keyset.AsPrimary()).Build()
	if err != nil {
		t.Fatalf("NewBuilder().AddKey(k1, AsPrimary()).Build() err = %v, want nil", err)
	}

	keyGenCalls := 0
	countingCfg := &stubKeyGenConfig{
		keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
			keyGenCalls++
			return nil, errors.New("unexpected call to KeyFromParameters")
		},
	}
	if _, err := keyset.NewBuilderFromHandle(h1).AddNewKeyFromParameters(params, countingCfg, keyset.WithFixedID(101)).Build(); err == nil {
		t.Errorf("NewBuilderFromHandle(h1).AddNewKeyFromParameters(%v, countingCfg, WithFixedID(101)).Build() err = nil, want error", params)
	}
	if keyGenCalls != 0 {
		t.Errorf("AddNewKeyFromParameters(%v, countingCfg, WithFixedID(101)): KeyFromParameters call count = %d, want 0", params, keyGenCalls)
	}
}

func TestNewBuilderFromHandle_MutationsDoNotAffectOriginalHandle(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	params := mustNewKeytestParameters(t, keytest.VariantTink)

	h1, err := keyset.NewBuilder().
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2).
		Build()
	if err != nil {
		t.Fatalf("NewBuilder().AddKey(k1, AsPrimary()).AddKey(k2).Build() err = %v, want nil", err)
	}

	if _, err := keyset.NewBuilderFromHandle(h1).
		SetPrimary(202).
		SetStatus(101, keyset.Disabled).
		Delete(101).
		AddNewKeyFromParameters(params, cfg, keyset.AsPrimary()).
		Build(); err != nil {
		t.Fatalf("NewBuilderFromHandle(h1).SetPrimary(202).SetStatus(101, Disabled).Delete(101).AddNewKeyFromParameters(%v, cfg, AsPrimary()).Build() err = %v, want nil", params, err)
	}

	if got := h1.Len(); got != 2 {
		t.Fatalf("h1.Len() = %d, want 2", got)
	}
	wantEntries := []struct {
		key       key.Key
		keyID     uint32
		isPrimary bool
	}{
		{key: k1, keyID: 101, isPrimary: true},
		{key: k2, keyID: 202, isPrimary: false},
	}
	for i, want := range wantEntries {
		entry, err := h1.Entry(i)
		if err != nil {
			t.Fatalf("h1.Entry(%d) err = %v, want nil", i, err)
		}
		if entry.KeyID() != want.keyID || entry.KeyStatus() != keyset.Enabled || entry.IsPrimary() != want.isPrimary {
			t.Errorf("h1.Entry(%d) = (id=%d, status=%v, primary=%v), want (id=%d, status=Enabled, primary=%v)",
				i, entry.KeyID(), entry.KeyStatus(), entry.IsPrimary(), want.keyID, want.isPrimary)
		}
		if !entry.Key().Equal(want.key) {
			t.Errorf("h1.Entry(%d).Key() = %v, want %v", i, entry.Key(), want.key)
		}
	}
}

func TestBuilder_NewBuilderFromHandleDoesNotLogKeyExport(t *testing.T) {
	t.Cleanup(func() { internalregistry.ClearMonitoringClient() })
	fakeClient := fakemonitoring.NewClient("fake_client")
	if err := internalregistry.RegisterMonitoringClient(fakeClient); err != nil {
		t.Fatalf("internalregistry.RegisterMonitoringClient(%v) err = %v, want nil", fakeClient, err)
	}

	cfg := mustNewKeyGenTestConfig(t)
	params := mustNewKeytestParameters(t, keytest.VariantTink)
	annotations := map[string]string{"env": "test"}
	h, err := keyset.NewHandleFromParameters(params, cfg, keyset.WithAnnotations(annotations))
	if err != nil {
		t.Fatalf("keyset.NewHandleFromParameters(%v, cfg, WithAnnotations(%v)) err = %v, want nil", params, annotations, err)
	}

	if _, err := keyset.NewBuilderFromHandle(h).
		AddNewKeyFromParameters(params, cfg).
		Build(); err != nil {
		t.Fatalf("keyset.NewBuilderFromHandle(h).AddNewKeyFromParameters(%v, cfg).Build() err = %v, want nil", params, err)
	}
	if got := len(fakeClient.KeyExportsLogs()); got != 0 {
		t.Errorf("len(fakeClient.KeyExportsLogs()) = %d, want 0", got)
	}
}

func TestBuilder_SetPrimary(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	k3 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 303)

	tests := []struct {
		name        string
		targetID    uint32
		wantPrimary uint32
	}{
		{name: "idempotent_on_current_primary", targetID: 101, wantPrimary: 101},
		{name: "promotes_enabled_key", targetID: 202, wantPrimary: 202},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, err := keyset.NewBuilder().
				AddKey(k1, keyset.AsPrimary()).
				AddKey(k2).
				AddKey(k3, keyset.WithStatus(keyset.Disabled)).
				SetPrimary(tc.targetID).
				Build()
			if err != nil {
				t.Fatalf("NewBuilder()...SetPrimary(%d).Build() err = %v, want nil", tc.targetID, err)
			}
			if got := h.Len(); got != 3 {
				t.Fatalf("h.Len() = %d, want 3", got)
			}
			primary, err := h.Primary()
			if err != nil {
				t.Fatalf("h.Primary() err = %v, want nil", err)
			}
			if got := primary.KeyID(); got != tc.wantPrimary {
				t.Errorf("SetPrimary(%d) produced h.Primary().KeyID() = %d, want %d", tc.targetID, got, tc.wantPrimary)
			}
			wantEntries := []struct {
				keyID  uint32
				status keyset.KeyStatus
			}{
				{keyID: 101, status: keyset.Enabled},
				{keyID: 202, status: keyset.Enabled},
				{keyID: 303, status: keyset.Disabled},
			}
			for i, want := range wantEntries {
				entry, err := h.Entry(i)
				if err != nil {
					t.Fatalf("h.Entry(%d) err = %v, want nil", i, err)
				}
				wantIsPrimary := want.keyID == tc.wantPrimary
				if entry.KeyID() != want.keyID || entry.KeyStatus() != want.status || entry.IsPrimary() != wantIsPrimary {
					t.Errorf("h.Entry(%d) = (id=%d, status=%v, primary=%v), want (id=%d, status=%v, primary=%v)",
						i, entry.KeyID(), entry.KeyStatus(), entry.IsPrimary(), want.keyID, want.status, wantIsPrimary)
				}
			}
		})
	}
}

func TestBuilder_SetPrimary_ErrorsAndStickyError(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	k3 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 303)
	params := mustNewKeytestParameters(t, keytest.VariantTink)

	_, addNilKeyErr := keyset.NewBuilder().AddKey(nil).Build()
	if addNilKeyErr == nil {
		t.Fatalf("NewBuilder().AddKey(nil).Build() err = nil, want error")
	}

	tests := []struct {
		name  string
		keyID uint32
	}{
		{name: "unknown_id", keyID: 999},
		{name: "disabled_key", keyID: 202},
		{name: "destroyed_key", keyID: 303},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, wantErr := keyset.NewBuilder().
				AddKey(k1, keyset.AsPrimary()).
				AddKey(k2, keyset.WithStatus(keyset.Disabled)).
				AddKey(k3, keyset.WithStatus(keyset.Destroyed)).
				SetPrimary(tc.keyID).
				Build()
			if wantErr == nil {
				t.Fatalf("NewBuilder()...SetPrimary(%d).Build() err = nil, want error", tc.keyID)
			}
			if wantErr.Error() == addNilKeyErr.Error() {
				t.Fatalf("SetPrimary(%d) err = %q matches AddKey(nil) err, want distinct errors", tc.keyID, wantErr)
			}

			keyGenCalls := 0
			countingCfg := &stubKeyGenConfig{
				keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
					keyGenCalls++
					return nil, errors.New("unexpected call to KeyFromParameters")
				},
			}
			_, gotErr := keyset.NewBuilder().
				AddKey(k1, keyset.AsPrimary()).
				AddKey(k2, keyset.WithStatus(keyset.Disabled)).
				AddKey(k3, keyset.WithStatus(keyset.Destroyed)).
				SetPrimary(tc.keyID).
				AddNewKeyFromParameters(params, countingCfg).
				SetPrimary(101).
				AddKey(nil).
				Build(nil)
			if keyGenCalls != 0 {
				t.Errorf("SetPrimary(%d).AddNewKeyFromParameters(%v, countingCfg): KeyFromParameters call count = %d, want 0", tc.keyID, params, keyGenCalls)
			}
			if gotErr == nil {
				t.Fatalf("chained SetPrimary(%d)...Build(nil) err = nil, want %q", tc.keyID, wantErr)
			}
			if gotErr.Error() != wantErr.Error() {
				t.Errorf("chained SetPrimary(%d)...Build(nil) err = %q, want first error %q", tc.keyID, gotErr, wantErr)
			}
		})
	}
}

func TestBuilder_SetStatus(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)

	tests := []struct {
		name         string
		initialK2    keyset.KeyStatus
		targetID     uint32
		targetStatus keyset.KeyStatus
		wantK2Status keyset.KeyStatus
	}{
		{name: "primary_enabled_idempotent", initialK2: keyset.Enabled, targetID: 101, targetStatus: keyset.Enabled, wantK2Status: keyset.Enabled},
		{name: "enabled_to_disabled", initialK2: keyset.Enabled, targetID: 202, targetStatus: keyset.Disabled, wantK2Status: keyset.Disabled},
		{name: "enabled_to_destroyed", initialK2: keyset.Enabled, targetID: 202, targetStatus: keyset.Destroyed, wantK2Status: keyset.Destroyed},
		{name: "disabled_to_destroyed", initialK2: keyset.Disabled, targetID: 202, targetStatus: keyset.Destroyed, wantK2Status: keyset.Destroyed},
		{name: "disabled_to_enabled", initialK2: keyset.Disabled, targetID: 202, targetStatus: keyset.Enabled, wantK2Status: keyset.Enabled},
		{name: "destroyed_to_enabled", initialK2: keyset.Destroyed, targetID: 202, targetStatus: keyset.Enabled, wantK2Status: keyset.Enabled},
		{name: "destroyed_to_disabled", initialK2: keyset.Destroyed, targetID: 202, targetStatus: keyset.Disabled, wantK2Status: keyset.Disabled},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, err := keyset.NewBuilder().
				AddKey(k1, keyset.AsPrimary()).
				AddKey(k2, keyset.WithStatus(tc.initialK2)).
				SetStatus(tc.targetID, tc.targetStatus).
				Build()
			if err != nil {
				t.Fatalf("NewBuilder()...SetStatus(%d, %v).Build() err = %v, want nil", tc.targetID, tc.targetStatus, err)
			}
			entry0, err := h.Entry(0)
			if err != nil {
				t.Fatalf("h.Entry(0) err = %v, want nil", err)
			}
			if entry0.KeyID() != 101 || entry0.KeyStatus() != keyset.Enabled || !entry0.IsPrimary() {
				t.Errorf("h.Entry(0) = (id=%d, status=%v, primary=%v), want (id=101, status=Enabled, primary=true)",
					entry0.KeyID(), entry0.KeyStatus(), entry0.IsPrimary())
			}
			entry1, err := h.Entry(1)
			if err != nil {
				t.Fatalf("h.Entry(1) err = %v, want nil", err)
			}
			if entry1.KeyID() != 202 || entry1.KeyStatus() != tc.wantK2Status || entry1.IsPrimary() {
				t.Errorf("SetStatus(%d, %v) produced h.Entry(1) = (id=%d, status=%v, primary=%v), want (id=202, status=%v, primary=false)",
					tc.targetID, tc.targetStatus, entry1.KeyID(), entry1.KeyStatus(), entry1.IsPrimary(), tc.wantK2Status)
			}
		})
	}
}

func TestBuilder_SetStatus_ErrorsAndStickyError(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	params := mustNewKeytestParameters(t, keytest.VariantTink)

	_, addNilKeyErr := keyset.NewBuilder().AddKey(nil).Build()
	if addNilKeyErr == nil {
		t.Fatalf("NewBuilder().AddKey(nil).Build() err = nil, want error")
	}

	tests := []struct {
		name   string
		keyID  uint32
		status keyset.KeyStatus
	}{
		{name: "unknown_id", keyID: 999, status: keyset.Disabled},
		{name: "primary_disabled", keyID: 101, status: keyset.Disabled},
		{name: "primary_destroyed", keyID: 101, status: keyset.Destroyed},
		{name: "primary_unknown", keyID: 101, status: keyset.Unknown},
		{name: "primary_invalid", keyID: 101, status: keyset.KeyStatus(99)},
		{name: "non_primary_unknown", keyID: 202, status: keyset.Unknown},
		{name: "non_primary_invalid", keyID: 202, status: keyset.KeyStatus(99)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, wantErr := keyset.NewBuilder().
				AddKey(k1, keyset.AsPrimary()).
				AddKey(k2).
				SetStatus(tc.keyID, tc.status).
				Build()
			if wantErr == nil {
				t.Fatalf("NewBuilder()...SetStatus(%d, %v).Build() err = nil, want error", tc.keyID, tc.status)
			}
			if wantErr.Error() == addNilKeyErr.Error() {
				t.Fatalf("SetStatus(%d, %v) err = %q matches AddKey(nil) err, want distinct errors", tc.keyID, tc.status, wantErr)
			}

			keyGenCalls := 0
			countingCfg := &stubKeyGenConfig{
				keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
					keyGenCalls++
					return nil, errors.New("unexpected call to KeyFromParameters")
				},
			}
			_, gotErr := keyset.NewBuilder().
				AddKey(k1, keyset.AsPrimary()).
				AddKey(k2).
				SetStatus(tc.keyID, tc.status).
				AddNewKeyFromParameters(params, countingCfg).
				SetStatus(202, keyset.Disabled).
				AddKey(nil).
				Build(nil)
			if keyGenCalls != 0 {
				t.Errorf("SetStatus(%d, %v).AddNewKeyFromParameters(%v, countingCfg): KeyFromParameters call count = %d, want 0", tc.keyID, tc.status, params, keyGenCalls)
			}
			if gotErr == nil {
				t.Fatalf("chained SetStatus(%d, %v)...Build(nil) err = nil, want %q", tc.keyID, tc.status, wantErr)
			}
			if gotErr.Error() != wantErr.Error() {
				t.Errorf("chained SetStatus(%d, %v)...Build(nil) err = %q, want first error %q", tc.keyID, tc.status, gotErr, wantErr)
			}
		})
	}
}

func TestBuilder_Delete(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	k3 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 303)

	tests := []struct {
		name   string
		status keyset.KeyStatus
	}{
		{name: "enabled_non_primary", status: keyset.Enabled},
		{name: "disabled_non_primary", status: keyset.Disabled},
		{name: "destroyed_non_primary", status: keyset.Destroyed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, err := keyset.NewBuilder().
				AddKey(k1, keyset.AsPrimary()).
				AddKey(k2, keyset.WithStatus(tc.status)).
				AddKey(k3, keyset.WithStatus(keyset.Disabled)).
				Delete(202).
				Build()
			if err != nil {
				t.Fatalf("NewBuilder()...AddKey(k2, WithStatus(%v))...Delete(202).Build() err = %v, want nil", tc.status, err)
			}
			if got := h.Len(); got != 2 {
				t.Fatalf("h.Len() = %d, want 2", got)
			}
			wantEntries := []struct {
				key       key.Key
				keyID     uint32
				status    keyset.KeyStatus
				isPrimary bool
			}{
				{key: k1, keyID: 101, status: keyset.Enabled, isPrimary: true},
				{key: k3, keyID: 303, status: keyset.Disabled, isPrimary: false},
			}
			for i, want := range wantEntries {
				entry, err := h.Entry(i)
				if err != nil {
					t.Fatalf("h.Entry(%d) err = %v, want nil", i, err)
				}
				if entry.KeyID() != want.keyID || entry.KeyStatus() != want.status || entry.IsPrimary() != want.isPrimary {
					t.Errorf("h.Entry(%d) = (id=%d, status=%v, primary=%v), want (id=%d, status=%v, primary=%v)",
						i, entry.KeyID(), entry.KeyStatus(), entry.IsPrimary(), want.keyID, want.status, want.isPrimary)
				}
				if !entry.Key().Equal(want.key) {
					t.Errorf("h.Entry(%d).Key() = %v, want %v", i, entry.Key(), want.key)
				}
			}
		})
	}
}

func TestBuilder_Delete_DoesNotReuseKeyID(t *testing.T) {
	keyGenCalls := 0
	countingCfg := &stubKeyGenConfig{
		keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
			keyGenCalls++
			return nil, errors.New("unexpected call to KeyFromParameters")
		},
	}
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	rawKey := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes1, 0)
	params := mustNewKeytestParameters(t, keytest.VariantTink)

	if _, err := keyset.NewBuilder().
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2).
		Delete(202).
		Delete(202).
		Build(); err == nil {
		t.Errorf("NewBuilder()...Delete(202).Delete(202).Build() err = nil, want error")
	}
	if _, err := keyset.NewBuilder().
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2).
		Delete(202).
		AddKey(rawKey, keyset.WithFixedID(202)).
		Build(); err == nil {
		t.Errorf("NewBuilder()...Delete(202).AddKey(rawKey, WithFixedID(202)).Build() err = nil, want error")
	}
	if _, err := keyset.NewBuilder().
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2).
		Delete(202).
		AddNewKeyFromParameters(params, countingCfg, keyset.WithFixedID(202)).
		Build(); err == nil {
		t.Errorf("NewBuilder()...Delete(202).AddNewKeyFromParameters(%v, countingCfg, WithFixedID(202)).Build() err = nil, want error", params)
	}
	if keyGenCalls != 0 {
		t.Errorf("Delete(202).AddNewKeyFromParameters(%v, countingCfg, WithFixedID(202)): KeyFromParameters call count = %d, want 0", params, keyGenCalls)
	}
}

func TestBuilder_Delete_ErrorsAndStickyError(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	params := mustNewKeytestParameters(t, keytest.VariantTink)

	_, addNilKeyErr := keyset.NewBuilder().AddKey(nil).Build()
	if addNilKeyErr == nil {
		t.Fatalf("NewBuilder().AddKey(nil).Build() err = nil, want error")
	}

	tests := []struct {
		name  string
		keyID uint32
	}{
		{name: "unknown_id", keyID: 999},
		{name: "primary_key", keyID: 101},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, wantErr := keyset.NewBuilder().
				AddKey(k1, keyset.AsPrimary()).
				AddKey(k2, keyset.WithStatus(keyset.Disabled)).
				Delete(tc.keyID).
				Build()
			if wantErr == nil {
				t.Fatalf("NewBuilder()...Delete(%d).Build() err = nil, want error", tc.keyID)
			}
			if wantErr.Error() == addNilKeyErr.Error() {
				t.Fatalf("Delete(%d) err = %q matches AddKey(nil) err, want distinct errors", tc.keyID, wantErr)
			}

			keyGenCalls := 0
			countingCfg := &stubKeyGenConfig{
				keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
					keyGenCalls++
					return nil, errors.New("unexpected call to KeyFromParameters")
				},
			}
			_, gotErr := keyset.NewBuilder().
				AddKey(k1, keyset.AsPrimary()).
				AddKey(k2, keyset.WithStatus(keyset.Disabled)).
				Delete(tc.keyID).
				AddNewKeyFromParameters(params, countingCfg).
				Delete(202).
				AddKey(nil).
				Build(nil)
			if keyGenCalls != 0 {
				t.Errorf("Delete(%d).AddNewKeyFromParameters(%v, countingCfg): KeyFromParameters call count = %d, want 0", tc.keyID, params, keyGenCalls)
			}
			if gotErr == nil {
				t.Fatalf("chained Delete(%d)...Build(nil) err = nil, want %q", tc.keyID, wantErr)
			}
			if gotErr.Error() != wantErr.Error() {
				t.Errorf("chained Delete(%d)...Build(nil) err = %q, want first error %q", tc.keyID, gotErr, wantErr)
			}
		})
	}
}

func TestBuilder_Delete_EmptyBuilderFails(t *testing.T) {
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)

	_, wantErr := keyset.NewBuilder().Delete(101).Build()
	if wantErr == nil {
		t.Fatalf("empty NewBuilder().Delete(101).Build() err = nil, want error")
	}
	_, gotErr := keyset.NewBuilder().Delete(101).AddKey(k1, keyset.AsPrimary()).Build()
	if gotErr == nil {
		t.Fatalf("empty NewBuilder().Delete(101).AddKey(k1, AsPrimary()).Build() err = nil, want %q", wantErr)
	}
	if gotErr.Error() != wantErr.Error() {
		t.Errorf("empty NewBuilder().Delete(101).AddKey(k1, AsPrimary()).Build() err = %q, want %q", gotErr, wantErr)
	}
}

func TestBuilder_RotationWorkflow(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	params := mustNewKeytestParameters(t, keytest.VariantTink)
	oldestKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)
	olderKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 202)
	oldKey := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 303)

	h0, err := keyset.NewBuilder().
		AddKey(oldestKey, keyset.WithStatus(keyset.Destroyed)).
		AddKey(olderKey, keyset.WithStatus(keyset.Disabled)).
		AddKey(oldKey, keyset.AsPrimary()).
		Build()
	if err != nil {
		t.Fatalf("initial NewBuilder()...Build() err = %v, want nil", err)
	}

	// Step 1: Add a new enabled non-primary key and read its assigned ID.
	h1, err := keyset.NewBuilderFromHandle(h0).
		AddNewKeyFromParameters(params, cfg).
		Build()
	if err != nil {
		t.Fatalf("step 1 NewBuilderFromHandle(h0).AddNewKeyFromParameters(%v, cfg).Build() err = %v, want nil", params, err)
	}
	if got := h1.Len(); got != 4 {
		t.Fatalf("step 1 h1.Len() = %d, want 4", got)
	}
	newEntry, err := h1.Entry(h1.Len() - 1)
	if err != nil {
		t.Fatalf("step 1 h1.Entry(%d) err = %v, want nil", h1.Len()-1, err)
	}
	newID := newEntry.KeyID()
	if newEntry.KeyStatus() != keyset.Enabled || newEntry.IsPrimary() {
		t.Errorf("step 1 newEntry = (status=%v, primary=%v), want (status=Enabled, primary=false)",
			newEntry.KeyStatus(), newEntry.IsPrimary())
	}

	// Step 2: Promote the new key, demote/retire old keys, and delete the oldest key.
	h2, err := keyset.NewBuilderFromHandle(h1).
		SetPrimary(newID).
		SetStatus(303, keyset.Disabled).
		SetStatus(202, keyset.Destroyed).
		Delete(101).
		Build()
	if err != nil {
		t.Fatalf("step 2 NewBuilderFromHandle(h1).SetPrimary(%d).SetStatus(303, Disabled).SetStatus(202, Destroyed).Delete(101).Build() err = %v, want nil", newID, err)
	}

	if got := h2.Len(); got != 3 {
		t.Fatalf("step 2 h2.Len() = %d, want 3", got)
	}
	wantRetained := []struct {
		key    key.Key
		keyID  uint32
		status keyset.KeyStatus
	}{
		{key: olderKey, keyID: 202, status: keyset.Destroyed},
		{key: oldKey, keyID: 303, status: keyset.Disabled},
	}
	for i, want := range wantRetained {
		entry, err := h2.Entry(i)
		if err != nil {
			t.Fatalf("step 2 h2.Entry(%d) err = %v, want nil", i, err)
		}
		if entry.KeyID() != want.keyID || entry.KeyStatus() != want.status || entry.IsPrimary() {
			t.Errorf("step 2 h2.Entry(%d) = (id=%d, status=%v, primary=%v), want (id=%d, status=%v, primary=false)",
				i, entry.KeyID(), entry.KeyStatus(), entry.IsPrimary(), want.keyID, want.status)
		}
		if !entry.Key().Equal(want.key) {
			t.Errorf("step 2 h2.Entry(%d).Key() = %v, want %v", i, entry.Key(), want.key)
		}
	}
	primary, err := h2.Primary()
	if err != nil {
		t.Fatalf("step 2 h2.Primary() err = %v, want nil", err)
	}
	if primary.KeyID() != newID || primary.KeyStatus() != keyset.Enabled || !primary.IsPrimary() {
		t.Errorf("step 2 h2.Primary() = (id=%d, status=%v, primary=%v), want (id=%d, status=Enabled, primary=true)",
			primary.KeyID(), primary.KeyStatus(), primary.IsPrimary(), newID)
	}
	if !primary.Key().Equal(newEntry.Key()) {
		t.Errorf("step 2 h2.Primary().Key() = %v, want %v", primary.Key(), newEntry.Key())
	}
	if !primary.Key().Parameters().Equal(params) {
		t.Errorf("step 2 h2.Primary().Key().Parameters() = %v, want %v", primary.Key().Parameters(), params)
	}
	if idReq, hasIDReq := primary.Key().IDRequirement(); !hasIDReq || idReq != newID {
		t.Errorf("step 2 h2.Primary().Key().IDRequirement() = (%d, %v), want (%d, true)", idReq, hasIDReq, newID)
	}
	if primary.Key().Equal(oldKey) {
		t.Errorf("step 2 h2.Primary().Key().Equal(oldKey) = true, want false")
	}
}
