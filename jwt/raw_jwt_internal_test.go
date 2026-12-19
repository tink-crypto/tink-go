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

package jwt

import (
	"math"
	"testing"

	spb "google.golang.org/protobuf/types/known/structpb"
)

func TestValidateTimeClaimEdgeCases(t *testing.T) {
	for _, tc := range []struct {
		name    string
		val     float64
		wantErr bool
	}{
		{name: "zero", val: 0, wantErr: false},
		{name: "valid_fractional", val: 0.5, wantErr: false},
		{name: "max_timestamp", val: jwtTimestampMax, wantErr: false},
		{name: "just_below_min", val: math.Nextafter(0, -1), wantErr: true},
		{name: "just_above_max", val: math.Nextafter(jwtTimestampMax, math.Inf(1)), wantErr: true},
		{name: "negative_fractional", val: -0.5, wantErr: true},
		{name: "above_max_fractional", val: jwtTimestampMax + 0.5, wantErr: true},
		{name: "nan", val: math.NaN(), wantErr: true},
		{name: "pos_inf", val: math.Inf(1), wantErr: true},
		{name: "neg_inf", val: math.Inf(-1), wantErr: true},
		{name: "above_int64", val: 1e30, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateTimeClaim(claimExpiration, spb.NewNumberValue(tc.val))
			if tc.wantErr && err == nil {
				t.Errorf("validateTimeClaim(%v) err = nil, want error", tc.val)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("validateTimeClaim(%v) err = %v, want nil", tc.val, err)
			}
		})
	}
}
