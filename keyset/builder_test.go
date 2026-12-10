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

func TestNewBuilder_NilConfigFails(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	params := mustNewKeytestParameters(t, keytest.VariantTink)
	k := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 101)

	_, wantErr := keyset.NewBuilder(nil).Build()
	if wantErr == nil {
		t.Fatalf("keyset.NewBuilder(nil).Build() err = nil, want error")
	}
	_, addNilKeyErr := keyset.NewBuilder(cfg).AddKey(nil).Build()
	if addNilKeyErr == nil {
		t.Fatalf("keyset.NewBuilder(cfg).AddKey(nil).Build() err = nil, want error")
	}
	if wantErr.Error() == addNilKeyErr.Error() {
		t.Fatalf("keyset.NewBuilder(nil).Build() err = %q matches AddKey(nil) err, want distinct errors", wantErr)
	}

	_, err := keyset.NewBuilder(nil).
		AddNewKeyFromParameters(params, keyset.AsPrimary()).
		AddKey(k, keyset.AsPrimary()).
		AddKey(nil).
		Build(nil)
	if err == nil {
		t.Fatalf("keyset.NewBuilder(nil).AddNewKeyFromParameters(%v, AsPrimary()).AddKey(%v, AsPrimary()).AddKey(nil).Build(nil) err = nil, want error", params, k)
	}
	if err.Error() != wantErr.Error() {
		t.Errorf("keyset.NewBuilder(nil).AddNewKeyFromParameters(%v, AsPrimary()).AddKey(%v, AsPrimary()).AddKey(nil).Build(nil) err = %q, want %q", params, k, err, wantErr)
	}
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
			h, err := keyset.NewBuilder(tc.kgc).
				AddNewKeyFromParameters(params, tc.opts...).
				Build()
			if err != nil {
				t.Fatalf("keyset.NewBuilder(%T).AddNewKeyFromParameters(%v, %v).Build() err = %v, want nil", tc.kgc, params, tc.opts, err)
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
				t.Errorf("AddNewKeyFromParameters(%v, %v) produced primary.KeyID() = %d, want %d", params, tc.opts, primary.KeyID(), tc.wantFixed)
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

func TestBuilder_AddKey(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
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
			h, err := keyset.NewBuilder(cfg).
				AddKey(tc.key, tc.opts...).
				Build()
			if err != nil {
				t.Fatalf("keyset.NewBuilder(cfg).AddKey(%v, %v).Build() err = %v, want nil", tc.key, tc.opts, err)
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
	cfg := mustNewKeyGenTestConfig(t)
	k1 := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes1, 0)
	k2 := mustNewKeytestKey(t, keytest.VariantNoPrefix, equalTestKeyBytes2, 0)

	h, err := keyset.NewBuilder(cfg).
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2).
		Build()
	if err != nil {
		t.Fatalf("keyset.NewBuilder(cfg).AddKey(%v, AsPrimary()).AddKey(%v).Build() err = %v, want nil", k1, k2, err)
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
	h, err := keyset.NewBuilder(cfg).
		AddKey(k1, keyset.AsPrimary()).
		AddKey(k2, keyset.WithFixedID(202), keyset.AsPrimary()).
		AddKey(k3, keyset.WithStatus(keyset.Disabled)).
		AddNewKeyFromParameters(params, keyset.WithStatus(keyset.Destroyed)).
		Build()
	if err != nil {
		t.Fatalf("chained NewBuilder(cfg).AddKey(k1, AsPrimary()).AddKey(k2, WithFixedID(202), AsPrimary()).AddKey(k3, WithStatus(Disabled)).AddNewKeyFromParameters(%v, WithStatus(Destroyed)).Build() err = %v, want nil", params, err)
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
		t.Errorf("AddNewKeyFromParameters(%v, WithStatus(Destroyed)) assigned existing key ID %d, want distinct ID", params, entry3.KeyID())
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

	b := keyset.NewBuilder(cfg).AddKey(k1, keyset.AsPrimary())
	h, err := b.Build()
	if err != nil {
		t.Fatalf("NewBuilder(cfg).AddKey(%v, AsPrimary()).Build() err = %v, want nil", k1, err)
	}
	h2, err := b.AddNewKeyFromParameters(params, keyset.AsPrimary()).Build()
	if err != nil {
		t.Fatalf("b.AddNewKeyFromParameters(%v, AsPrimary()).Build() after first Build err = %v, want nil", params, err)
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

	h, err := keyset.NewBuilder(cfg).
		AddNewKeyFromParameters(params, keyset.AsPrimary()).
		Build(keyset.WithAnnotations(annotations))
	if err != nil {
		t.Fatalf("keyset.NewBuilder(cfg).AddNewKeyFromParameters(%v, AsPrimary()).Build(WithAnnotations(%v)) err = %v, want nil", params, annotations, err)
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
			_, err := keyset.NewBuilder(countingCfg).
				AddKey(existingKey, keyset.AsPrimary()).
				AddNewKeyFromParameters(tc.params, tc.opts...).
				Build()
			if err == nil {
				t.Errorf("NewBuilder(countingCfg).AddKey(existingKey, AsPrimary()).AddNewKeyFromParameters(%v, %v).Build() err = nil, want error", tc.params, tc.opts)
			}
			if keyGenCalls != 0 {
				t.Errorf("AddNewKeyFromParameters(%v, %v): KeyFromParameters call count = %d, want 0", tc.params, tc.opts, keyGenCalls)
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
		{name: "unregistered_params", kgc: &emptyCfg, params: tinkParams},
		{
			name:   "key_from_parameters_error",
			kgc:    &stubKeyGenConfig{keyFromParameters: func(key.Parameters, uint32) (key.Key, error) { return nil, errors.New("boom") }},
			params: tinkParams,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := keyset.NewBuilder(tc.kgc).
				AddKey(existingKey, keyset.AsPrimary()).
				AddNewKeyFromParameters(tc.params, keyset.WithFixedID(200), keyset.AsPrimary()).
				Build()
			if err == nil {
				t.Errorf("NewBuilder(%T).AddKey(existingKey, AsPrimary()).AddNewKeyFromParameters(%v, WithFixedID(200), AsPrimary()).Build() err = nil, want error", tc.kgc, tc.params)
			}
		})
	}
}

func TestBuilder_AddKey_Errors(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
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
			_, err := keyset.NewBuilder(cfg).
				AddKey(existingKey, keyset.AsPrimary()).
				AddKey(tc.key, tc.opts...).
				Build()
			if err == nil {
				t.Errorf("NewBuilder(cfg).AddKey(existingKey, AsPrimary()).AddKey(%v, %v).Build() err = nil, want error", tc.key, tc.opts)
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

	_, secondErr := keyset.NewBuilder(cfg).AddNewKeyFromParameters(nil).Build()
	if secondErr == nil {
		t.Fatalf("NewBuilder(cfg).AddNewKeyFromParameters(nil).Build() err = nil, want error")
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
			_, wantErr := keyset.NewBuilder(cfg).
				AddKey(existingKey, keyset.AsPrimary()).
				AddKey(tc.key, tc.opts...).
				Build()
			if wantErr == nil {
				t.Fatalf("NewBuilder(cfg).AddKey(existingKey, AsPrimary()).AddKey(%v, %v).Build() err = nil, want error", tc.key, tc.opts)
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
			_, gotErr := keyset.NewBuilder(countingCfg).
				AddKey(existingKey, keyset.AsPrimary()).
				AddKey(tc.key, tc.opts...).
				AddNewKeyFromParameters(tinkParams).
				AddNewKeyFromParameters(nil).
				Build(nil)
			if keyGenCalls != 0 {
				t.Errorf("chained AddKey(%v, %v).AddNewKeyFromParameters(%v): KeyFromParameters call count = %d, want 0", tc.key, tc.opts, tinkParams, keyGenCalls)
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

	_, secondErr := keyset.NewBuilder(cfg).AddKey(nil).Build()
	if secondErr == nil {
		t.Fatalf("NewBuilder(cfg).AddKey(nil).Build() err = nil, want error")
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
			_, wantErr := keyset.NewBuilder(cfg).
				AddKey(existingKey, keyset.AsPrimary()).
				AddNewKeyFromParameters(tc.params, tc.opts...).
				Build()
			if wantErr == nil {
				t.Fatalf("NewBuilder(cfg).AddKey(existingKey, AsPrimary()).AddNewKeyFromParameters(%v, %v).Build() err = nil, want error", tc.params, tc.opts)
			}
			if wantErr.Error() == secondErr.Error() {
				t.Fatalf("AddNewKeyFromParameters(%v, %v) err = %q matches second err, want distinct errors", tc.params, tc.opts, wantErr)
			}

			keyGenCalls := 0
			countingCfg := &stubKeyGenConfig{
				keyFromParameters: func(key.Parameters, uint32) (key.Key, error) {
					keyGenCalls++
					return nil, errors.New("second keygen error")
				},
			}
			_, gotErr := keyset.NewBuilder(countingCfg).
				AddKey(existingKey, keyset.AsPrimary()).
				AddNewKeyFromParameters(tc.params, tc.opts...).
				AddNewKeyFromParameters(tinkParams).
				AddKey(nil).
				Build(nil)
			if keyGenCalls != 0 {
				t.Errorf("chained AddNewKeyFromParameters(%v, %v).AddNewKeyFromParameters(%v): KeyFromParameters call count = %d, want 0", tc.params, tc.opts, tinkParams, keyGenCalls)
			}
			if gotErr == nil {
				t.Fatalf("chained AddNewKeyFromParameters(%v, %v)...Build(nil) err = nil, want %q", tc.params, tc.opts, wantErr)
			}
			if gotErr.Error() != wantErr.Error() {
				t.Errorf("chained AddNewKeyFromParameters(%v, %v)...Build(nil) err = %q, want first error %q", tc.params, tc.opts, gotErr, wantErr)
			}
		})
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

	_, err := keyset.NewBuilder(countingCfg).
		AddKey(existingKey, keyset.AsPrimary()).
		AddNewKeyFromParameters(tinkParams).
		AddNewKeyFromParameters(tinkParams).
		AddKey(nil).
		Build(nil)
	if keyGenCalls != 1 {
		t.Errorf("chained AddNewKeyFromParameters(%v).AddNewKeyFromParameters(%v): KeyFromParameters call count = %d, want 1", tinkParams, tinkParams, keyGenCalls)
	}
	if err == nil {
		t.Fatalf("chained AddNewKeyFromParameters(%v)...Build(nil) err = nil, want error containing %q", tinkParams, errFirst)
	}
	if !strings.Contains(err.Error(), errFirst.Error()) {
		t.Errorf("chained AddNewKeyFromParameters(%v)...Build(nil) err = %q, want error containing %q", tinkParams, err, errFirst)
	}
}

func TestBuilder_BuildEmptyAndNoPrimaryFail(t *testing.T) {
	cfg := mustNewKeyGenTestConfig(t)
	k1 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes1, 1)
	k2 := mustNewKeytestKey(t, keytest.VariantTink, equalTestKeyBytes2, 2)

	b := keyset.NewBuilder(cfg)
	if _, err := b.Build(); err == nil {
		t.Errorf("empty NewBuilder(cfg).Build() err = nil, want error")
	}
	b.AddKey(k1)
	if _, err := b.Build(); err == nil {
		t.Errorf("NewBuilder(cfg).AddKey(%v).Build() without primary err = nil, want error", k1)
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
	cfg := mustNewKeyGenTestConfig(t)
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
			b := keyset.NewBuilder(cfg).AddKey(k, keyset.AsPrimary())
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
