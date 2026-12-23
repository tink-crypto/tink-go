// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package jwk_test

import (
	"encoding/base64"
	"fmt"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/tink-crypto/tink-go/v2/internal/jwk"
	"google.golang.org/protobuf/testing/protocmp"
	spb "google.golang.org/protobuf/types/known/structpb"
)

func TestEd25519KeyConversion(t *testing.T) {
	jwkSet := `{
		"keys":[
			{
				"kty":"OKP",
				"crv":"Ed25519",
				"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPmd1Xo",
				"use":"sig",
				"alg":"EdDSA",
				"key_ops":["verify"]
			}
		]
	}`

	// Convert JWK Set to KeysetHandle.
	handle, err := jwk.ToPublicKeysetHandle([]byte(jwkSet), jwk.Ed25519SupportTink)
	if err != nil {
		t.Fatalf("ToPublicKeysetHandle() err = %v, want nil", err)
	}

	// Convert KeysetHandle back to JWK Set.
	gotJWKSet, err := jwk.FromPublicKeysetHandle(handle, jwk.Ed25519SupportTink)
	if err != nil {
		t.Fatalf("FromPublicKeysetHandle() err = %v, want nil", err)
	}

	// Compare the original and converted JWK Sets.
	want := &spb.Struct{}
	if err := want.UnmarshalJSON([]byte(jwkSet)); err != nil {
		t.Fatalf("want.UnmarshalJSON() err = %v, want nil", err)
	}
	got := &spb.Struct{}
	if err := got.UnmarshalJSON(gotJWKSet); err != nil {
		t.Fatalf("got.UnmarshalJSON() err = %v, want nil", err)
	}

	if got.GetFields()["keys"].GetListValue().GetValues()[0].GetStructValue().GetFields()["kid"].GetStringValue() == "" {
		t.Errorf("kid is empty, expected a randomly generated value")
	}

	// Remove the random generated kid from the got JWK Set to compare with the original JWK Set.
	delete(got.GetFields()["keys"].GetListValue().GetValues()[0].GetStructValue().GetFields(), "kid")

	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("mismatch in jwk sets: diff (-want +got):\n%s", diff)
	}
}

// n2048Base64 is a base64url-encoded 2048-bit RSA modulus used in tests.
// Taken from:
// https://github.com/C2SP/wycheproof/blob/cd27d6419bedd83cbd24611ec54b6d4bfdb0cdca/testvectors/rsa_pkcs1_2048_test.json#L13
const n2048Base64 = "s1EKK81M5kTFtZSuUFnhKy8FS2WNXaWVmi_fGHG4CLw98-Yo0nkuUarVwSS0O9pFPcpc3kvPKOe9Tv-6DLS3Qru21aATy2PRqjqJ4CYn71OYtSwM_ZfSCKvrjXybzgu-sBmobdtYm-sppbdL-GEHXGd8gdQw8DDCZSR6-dPJFAzLZTCdB-Ctwe_RXPF-ewVdfaOGjkZIzDoYDw7n-OHnsYCYozkbTOcWHpjVevipR-IBpGPi1rvKgFnlcG6d_tj0hWRl_6cS7RqhjoiNEtxqoJzpXs_Kg8xbCxXbCchkf11STA8udiCjQWuWI8rcDwl69XMmHJjIQAqhKvOOQ8rYTQ"

// TestRS256OversizedPublicExponentRejected verifies that a JWK with a
// public exponent that cannot be represented as int64 is rejected when
// importing an RS256 (PKCS1) key. This mirrors the existing check in the
// PSS (PS256/PS384/PS512) import path and prevents silent truncation of
// a malformed exponent via big.Int.Int64().
//
// The crafted exponent is 2^64 + 65537 (base64url: AQAAAAAAAQAB). Its
// big.Int.Int64() value happens to equal 65537 (low-64-bit wrap-around),
// so without the IsInt64 guard the import would silently succeed with the
// truncated value instead of returning an error.
func TestRS256OversizedPublicExponentRejected(t *testing.T) {
	// "e" encodes 2^64 + 65537 (9 bytes: 0x010000000000010001).
	// IsInt64() returns false; Int64() silently wraps to 65537.
	jwkSet := `{
		"keys":[
			{
				"kty":"RSA",
				"alg":"RS256",
				"n":"` + n2048Base64 + `",
				"e":"AQAAAAAAAQAB",
				"use":"sig",
				"key_ops":["verify"]
			}
		]
	}`

	_, err := jwk.ToPublicKeysetHandle([]byte(jwkSet), jwk.Ed25519SupportNone)
	if err == nil {
		t.Errorf("ToPublicKeysetHandle() err = nil, want error for oversized public exponent")
	}
}

// TestRS256NormalPublicExponentAccepted verifies that a well-formed RS256 JWK
// with the standard exponent 65537 (base64url: AQAB) is imported successfully.
func TestRS256NormalPublicExponentAccepted(t *testing.T) {
	jwkSet := `{
		"keys":[
			{
				"kty":"RSA",
				"alg":"RS256",
				"n":"` + n2048Base64 + `",
				"e":"AQAB",
				"use":"sig",
				"key_ops":["verify"]
			}
		]
	}`

	_, err := jwk.ToPublicKeysetHandle([]byte(jwkSet), jwk.Ed25519SupportNone)
	if err != nil {
		t.Errorf("ToPublicKeysetHandle() err = %v, want nil for valid RS256 key", err)
	}
}

func TestEd25519KeyConversionNotSupported(t *testing.T) {
	jwkSet := `{
		"keys":[
			{
				"kty":"OKP",
				"crv":"Ed25519",
				"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPmd1Xo",
				"use":"sig",
				"alg":"EdDSA",
				"key_ops":["verify"]
			}
		]
	}`

	// Attempt to convert JWK Set to KeysetHandle with Ed25519SupportNone.
	_, err := jwk.ToPublicKeysetHandle([]byte(jwkSet), jwk.Ed25519SupportNone)
	if err == nil {
		t.Fatalf("ToPublicKeysetHandle() err = nil, want error")
	}

	// Convert JWK Set to KeysetHandle.
	handle, err := jwk.ToPublicKeysetHandle([]byte(jwkSet), jwk.Ed25519SupportTink)
	if err != nil {
		t.Fatalf("ToPublicKeysetHandle() err = %v, want nil", err)
	}

	// Attempt to convert KeysetHandle back to JWK Set with Ed25519SupportNone.
	_, err = jwk.FromPublicKeysetHandle(handle, jwk.Ed25519SupportNone)
	if err == nil {
		t.Fatalf("FromPublicKeysetHandle() err = nil, want error")
	}
}

// TestNonCanonicalBase64Rejected verifies that a JWK containing a base64url-encoded
// field with non-zero unused trailing bits is rejected per RFC 4648 §3.5.
func TestNonCanonicalBase64Rejected(t *testing.T) {
	// Canonical Ed25519 "x" ends in 'o' (unused bits are 0).
	validJWKSet := `{
		"keys":[
			{
				"kty":"OKP",
				"crv":"Ed25519",
				"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPmd1Xo",
				"use":"sig",
				"alg":"EdDSA",
				"key_ops":["verify"]
			}
		]
	}`
	if _, err := jwk.ToPublicKeysetHandle([]byte(validJWKSet), jwk.Ed25519SupportTink); err != nil {
		t.Fatalf("ToPublicKeysetHandle() err = %v, want nil for valid key", err)
	}

	// Non-canonical "x" ends in 'p' (unused bits are non-zero).
	invalidJWKSet := `{
		"keys":[
			{
				"kty":"OKP",
				"crv":"Ed25519",
				"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPmd1Xp",
				"use":"sig",
				"alg":"EdDSA",
				"key_ops":["verify"]
			}
		]
	}`
	if _, err := jwk.ToPublicKeysetHandle([]byte(invalidJWKSet), jwk.Ed25519SupportTink); err == nil {
		t.Errorf("ToPublicKeysetHandle() err = nil, want error for non-canonical base64 encoding")
	}
}

// TestESPublicKeyNonCanonicalCoordinateLengthsRejected verifies that ECDSA JWK
// imports enforce per-coordinate byte length checks (RFC 7518 §§6.2.1.2-6.2.1.3)
// rather than only checking the concatenated x||y buffer length in crypto/ecdh.
func TestESPublicKeyNonCanonicalCoordinateLengthsRejected(t *testing.T) {
	b64Enc := base64.URLEncoding.WithPadding(base64.NoPadding)
	mustDecode := func(t *testing.T, s string) []byte {
		t.Helper()
		b, err := b64Enc.DecodeString(s)
		if err != nil {
			t.Fatalf("DecodeString(%q) err = %v", s, err)
		}
		return b
	}

	curves := []struct {
		alg     string
		crv     string
		coordSz int
		validX  string
		validY  string
	}{
		{
			alg:     "ES256",
			crv:     "P-256",
			coordSz: 32,
			validX:  "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
			validY:  "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
		},
		{
			alg:     "ES384",
			crv:     "P-384",
			coordSz: 48,
			validX:  "AEUCTkKhRDEgJ2pTiyPoSsIOERywrB2xjBDgUH8LLg0Ao9xT2SxKadxLdRFIr8Ll",
			validY:  "wQcqkI9pV66PJFmJVyZ7BsqvFaqoWT-jAFvYNjsgdvAIpyB3MHWXkxNhlPYcpEIf",
		},
		{
			alg:     "ES512",
			crv:     "P-521",
			coordSz: 66,
			validX:  "AKRFrHHoTaFAO-d4sCOw78KyUlZijBgqfp2rXtkLZ_QQGLtDM2nScAilkryvw3c_4fM39CEygtSunFLI9xyUyE3m",
			validY:  "ANZK5JjTcNAKtezmXFvDSkrxdxPiuX2uPq6oR3M0pb2wqnfDL-nWeWcKb2nAOxYSyydsrZ98bxBL60lEr20x1Gc_",
		},
	}

	makeJWKSet := func(alg, crv, x, y string) []byte {
		return []byte(fmt.Sprintf(`{
			"keys":[
				{
					"kty":"EC",
					"crv":%q,
					"alg":%q,
					"x":%q,
					"y":%q,
					"use":"sig",
					"key_ops":["verify"]
				}
			]
		}`, crv, alg, x, y))
	}

	for _, c := range curves {
		t.Run(c.alg, func(t *testing.T) {
			rawX := mustDecode(t, c.validX)
			rawY := mustDecode(t, c.validY)
			if len(rawX) != c.coordSz || len(rawY) != c.coordSz {
				t.Fatalf("unexpected test vector sizes: len(x)=%d, len(y)=%d, want %d", len(rawX), len(rawY), c.coordSz)
			}

			// Baseline: canonical coordinate lengths must be accepted.
			if _, err := jwk.ToPublicKeysetHandle(makeJWKSet(c.alg, c.crv, c.validX, c.validY), jwk.Ed25519SupportNone); err != nil {
				t.Fatalf("ToPublicKeysetHandle() err = %v, want nil for canonical %s key", err, c.alg)
			}

			// Shifted splits of the valid point bytes (len(x) + len(y) == 2*coordSz, but len(x) != coordSz).
			xy := slices.Concat(rawX, rawY)
			for _, split := range []int{0, 1, c.coordSz - 1, c.coordSz + 1, 2*c.coordSz - 1, 2 * c.coordSz} {
				badX := b64Enc.EncodeToString(xy[:split])
				badY := b64Enc.EncodeToString(xy[split:])
				if _, err := jwk.ToPublicKeysetHandle(makeJWKSet(c.alg, c.crv, badX, badY), jwk.Ed25519SupportNone); err == nil {
					t.Errorf("ToPublicKeysetHandle() with split (%d, %d) err = nil, want error", split, 2*c.coordSz-split)
				}
			}

			// Extra leading zero byte on x or y.
			paddedX := b64Enc.EncodeToString(slices.Concat([]byte{0x00}, rawX))
			if _, err := jwk.ToPublicKeysetHandle(makeJWKSet(c.alg, c.crv, paddedX, c.validY), jwk.Ed25519SupportNone); err == nil {
				t.Errorf("ToPublicKeysetHandle() with oversized x err = nil, want error")
			}
			paddedY := b64Enc.EncodeToString(slices.Concat([]byte{0x00}, rawY))
			if _, err := jwk.ToPublicKeysetHandle(makeJWKSet(c.alg, c.crv, c.validX, paddedY), jwk.Ed25519SupportNone); err == nil {
				t.Errorf("ToPublicKeysetHandle() with oversized y err = nil, want error")
			}
		})
	}
}

// ML-DSA JWK public keys from RFC 9964.
const (
	mlDSA44PublicKeyB64 = "unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi" +
		"1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFx" +
		"e3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-X" +
		"SQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP" +
		"2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d" +
		"6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5Mfgp" +
		"F5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqi" +
		"AzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0" +
		"ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA" +
		"9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgo" +
		"l25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC" +
		"1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcX" +
		"IpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuri" +
		"CdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-N" +
		"Q-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2" +
		"v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXO" +
		"rz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75" +
		"X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqke" +
		"QuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2S" +
		"j4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5Olt" +
		"tvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeH" +
		"nXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F" +
		"92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fX" +
		"kE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gO" +
		"Dicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ"

	mlDSA65PublicKeyB64 = "QksvJn5Y1bO0TXGs_Gpla7JpUNV8YdsciAvPof6rRD8JQquL2619cIq7w1YH" +
		"j22ZolInH-YsdAkeuUr7m5JkxQqIjg3-2AzV-yy9NmfmDVOevkSTAhnNT67RXbs0VaJkgCuf" +
		"SbzkLudVD-_91GQqVa3mk4aKRgy-wD9PyZpOMLzP-opHXlOVOWZ067galJN1h4gPbb0nvxxP" +
		"Wp7kPN2LDlOzt_tJxzrfvC1PjFQwNSDCm_l-Ju5X2zQtlXyJOTZSLQlCtB2C7jdyoAVwrftU" +
		"XBFDkisElvgmoKlwBks23fU0tfjhwc0LVWXqhGtFQx8GGBQ-zol3e7P2EXmtIClf4KbgYq5u" +
		"7Lwu848qwaItyTt7EmM2IjxVth64wHlVQruy3GXnIurcaGb_qWg764qZmteoPl5uAWwuTDX2" +
		"92Sa071S7GfsHFxue5lydxIYvpVUu6dyfwuExEubCovYMfz_LJd5zNTKMMatdbBJg-Qd6JPu" +
		"Xznqc1UYC3CccEXCLTOgg_auB6EUdG0b_cy-5bkEOHm7Wi4SDipGNig_ShzUkkot5qSqPZnd" +
		"2I9IqqToi_0ep2nYLBB3ny3teW21Qpccoom3aGPt5Zl7fpzhg7Q8zsJ4sQ2SuHRCzgQ1uxYl" +
		"Fx21VUtHAjnFDSoMOkGyo4gH2wcLR7-z59EPPNl51pljyNefgCnMSkjrBPyz1wiET-uqi23f" +
		"8Bq2TVk1jmUFxOwdfLsU7SIS30WOzvwD_gMDexUFpMlEQyL1-Y36kaTLjEWGCi2tx1FTULtt" +
		"Qx5JpryPW6lW5oKw5RMyGpfRliYCiRyQePYqipZGoxOHpvCWhCZIN4meDY7H0RxWWQEpiyCz" +
		"RQgWkOtMViwao6Jb7wZWbLNMebwLJeQJXWunk-gTEeQaMykVJobwDUiX-E_E7fSybVRTZXhe" +
		"rY1jrvZKh8C5Gi5VADg5Vs319uN8-dVILRyOOlvjjxclmsRcn6HEvTvxd9MS7lKm2gI8BXIq" +
		"hzgnTdqNGwTpmDHPV8hygqJWxWXCltBSSgY6OkGkioMAmXjZjYq_Ya9o6AE7WU_hUdm-wZmQ" +
		"LExwtJWEIBdDxrUxA9L9JL3weNyQtaGItPjXcheZiNBBbJTUxXwIYLnXtT1M0mHzMqGFFWXV" +
		"KsN_AIdHyv4yDzY9m-tuQRfbQ_2K7r5eDOL1Tj8DZ-s8yXG74MMBqOUvlglJNgNcbuPKLRPb" +
		"SDoN0E3BYkfeDgiUrXy34a5-vU-PkAWCsgAh539wJUUBxqw90V1Du7eTHFKDJEMSFYwusbPh" +
		"EX4ZTwoeTHg--8Ysn4HCFWLQ00pfBCteqvMvMflcWwVfTnogcPsJb1bEFVSc3nTzhk6Ln8J-" +
		"MplyS0Y5mGBEtVko_WlyeFsoDCWj4hqrgU7L-ww8vsCRSQfskH8lodiLzj0xmugiKjWUXbYq" +
		"98x1zSnB9dmPy5P3UNwwMQdpebtR38N9I-jup4Bzok0-JsaOe7EORZ8ld7kAgDWa4K7BAxjc" +
		"2eD540Apwxs-VLGFVkXbQgYYeDNG2tW1Xt20-XezJqZVUl6-IZXsqc7DijwNInO3fT5o8ZAc" +
		"LKUUlzSlEXe8sIlHaxjLoJ-oubRtlKKUbzWOHeyxmYZSxYqQhSQj4sheedGXJEYWJ-Y5DRqB" +
		"-xpy-cftxL10fdXIUhe1hWFBAoQU3b5xRY8KCytYnfLhsFF4O49xhnax3vuumLpJbCqTXpLu" +
		"reoKg5PvWfnpFPB0P-ZWQN35mBzqbb3ZV6U0rU55DvyXTuiZOK2Z1TxbaAd1OZMmg0cpuzew" +
		"gueV-Nh_UubIqNto5RXCd7vqgqdXDUKAiWyYegYIkD4wbGMqIjxV8Oo2ggOcSj9UQPS1rD5u" +
		"0rLckAzsxyty9Q5JsmKa0w8Eh7Jwe4Yob4xPVWWbJfm916avRgzDxXo5gmY7txdGFYHhlolJ" +
		"KdhBU9h6f0gtKEtbiUzhp4IWsqAR8riHQs7lLVEz6P537a4kL1r5FjfDf_yjJDBQmy_kdWMD" +
		"qaNln-MlKK8eENjUO-qZGy0Ql4bMZtNbHXjfJUuSzapA-RqYfkqSLKgQUOW8NTDKhUk73yqC" +
		"U3TQqDEKaGAoTsPscyMm7u_8QrvUK8kbc-XnxrWZ0BZJBjdinzh2w-QvjbWQ5mqFp4OMgY94" +
		"__tIU8vvCUNJiYA1RdyodlfPfH5-avpxOCvBD6C7ZIDyQ-6huGEQEAb6DP8ydWIZQ8xY603D" +
		"oEKKXkJWcP6CJo3nHFEdj_vcEbDQ-WESDpcQFa1fRIiGuALj-sEWcjGdSHyE8QATOcuWl4TL" +
		"VzRPKAf4tCXx1zyvhJbXQu0jf0yfzVpOhPun4n-xqK4SxPBCeuJOkQ2VG9jDXWH4pnjbAcrq" +
		"jveJqVti7huMXTLGuqU2uoihBw6mGqu_WSlOP2-XTEyRyvxbv2t-z9V6GPt1V9ceBukA0oGw" +
		"tJqgD-q7NXFK8zhw7desI5PZMXf3nuVgbJ3xdvAlzkmm5f9RoqQS6_hqwPQEcclq1MEZ3yML" +
		"5hc99TDtZWy9gGkhR0Hs3QJxxgP7bEqGFP-HjTPnJsrGaT6TjKP7qCxJlcFKLUr5AU_kxMUL" +
		"eUysWWtSGJ9mpxBvsyW1Juo"

	mlDSA87PublicKeyB64 = "5F_8jMc9uIXcZi5ioYzY44AylxF_pWWIFKmFtf8dt7Roz8gruSnx2Gt37RT1" +
		"rhamU2h3LOUZEkEBBeBFaXWukf22Q7US8STV5gvWi4x-Mf4Bx7DcZa5HBQHMVlpuHfz8_RJW" +
		"VDPEr-3VEYIeLpYQxFJ14oNt7jXO1p1--mcv0eQxi-9etuiX6LRRqiAt7QQrKq73envj9pkU" +
		"baIpqL2z_6SWRFln51IXv7yQSPmVZEPYcx-DPrMN4Q2slv_-fPZeoERcPjHoYB4TO-ahAHZP" +
		"4xluJncmRB8xdR-_mm9YgGRPTnJ15X3isPEF5NsFXVDdHJyTT931NbjeKLDHTARJ8iLNLtC7" +
		"j7x3XM7oyUBmW0D3EvT34AdQ6eHkzZz_JdGUXD6bylPM1PEu7nWBhW69aPJoRZVuPnvrdh8P" +
		"51vdMb_i-gGBEzl7OHvVnWKmi4r3-iRauTLmn3eOLO79ITBPu4CZ6hPY6lfBgTGXovda4lEH" +
		"W1Ha04-FNmnp1fmKNlUJiUGZOhWUhg-6cf5TDuXCn1jyl4r2iMy3Wlg4o1nBEumOJahYOsja" +
		"wfhh_Vjir7pd5aUuAgkE9bQrwIdONb788-YRloR2jzbgCPBHEhd86-YnYHOB5W6q7hYcFym4" +
		"3lHb3kdNSMxoJJ6icWK4eZPmDITtbMZCPLNnbZ61CyyrWjoEnvExOB1iP6b7y8nbHnzAJeoE" +
		"GLna0sxszU6V-izsJP7spwMYp1Fxa3IT9j7b9lpjM4NX-Dj5TsBxgiwkhRJIiFEHs9HE6SRn" +
		"jHYU6hrwOBBGGfKuNylAvs-mninLtf9sPiCke-Sk90usNMEzwApqcGrMxv_T2OT71pqZcE4S" +
		"g8hQ2MWNHldTzZWHuDxMNGy5pYE3IT7BCDTGat_iu1xQGo7y7K3Rtnej3xpt64br8HIsT1Aw" +
		"4g-QGN1bb8U-6iT9kre1tAJf6umW0-SP1MZQ2C261-r5NmOWmFEvJiU9LvaEfIUY6FZcyaVJ" +
		"XG__V83nMjiCxUp9tHCrLa-P_Sv3lPp8aS2ef71TLuzB14gOLKCzIWEovii0qfHRUfrJeAiw" +
		"vZi3tDphKprIZYEr_qxvR0YCd4QLUqOwh_kWynztwPdo6ivRnqIRVfhLSgTEAArSrgWHFU1W" +
		"C8Ckd6T5MpqJhN0x6x8qBePZGHAdYwz8qa9h7wiNLFWBrLRj5DmQLl1CVxnpVrjW33MFso4P" +
		"8n060N4ghdKSSZsZozkNQ5b7O6yajYy-rSp6QpD8msb8oEX5imFKRaOcviQ2D4TRT45HJxKs" +
		"63Tb9FtT1JoORzfkdv_E1bL3zSR6oYbTt2Stnpz-7kVqc8KR2N45EkFKxDkRw3IXOte0cq81" +
		"xoU87S_ntf4KiVZaszuqb2XN2SgxnXBl4EDnpehPmqkD92SAlLrQcTaxaSe47G28K-8MwoVt" +
		"4eeVkj4UEsSfJN7rbCH2yKl2XJx5huDaS0xn2ODQyNRmgk-5I9hXMUiZDNLvEzx4zuyrcu2d" +
		"0oXFo3ZoUtVFNCB__TQCf2x27ej9GjLXLDAEi7qnl9Xfb94n0IfeVyGte3-j6NP3DWv8OrLi" +
		"UjNTaLv6Fay1yzfUaU6LI86-Jd6ckloiGhg7kE0_hd-ZKakZxU1vh0Vzc6DW7MFAPky75iCZ" +
		"lDXoBpZjTNGo5HR-mCW_ozblu60U9zZA8bn-voANuu_hYwxh-uY1sHTFZOqp2xicnnMChz_G" +
		"Tm1Je8XCkICYegeiHUryEHA6T6B_L9gW8S_R4ptMD0Sv6b1KHqqKeubwKltCWPUsr2En9iYy" +
		"pnz06DEL5Wp8KMhrLid2AMPpLI0j1CWGJExXHpBWjfIC8vbYH4YKVl-euRo8eDcuKosb5hxU" +
		"GM9Jvy1siVXUpIKpkZt2YLP5pEBP_EVOoHPh5LJomrLMpORr1wBKbEkfom7npX1g817bK4Ie" +
		"YmZELI8zXUUtUkx3LgNTckwjx90Vt6oVXpFEICIUDF_LAVMUftzz6JUvbwOZo8iAZqcnVslA" +
		"mRXeY_ZPp5eEHFfHlsb8VQ73Rd_p8XlFf5R1WuWiUGp2TzJ-VQvj3BTdQfOwSxR9RUk4xjqN" +
		"abLqTFcQ7As246bHJXH6XVnd4DbEIDPfNa8FaWb_DNEgQAiXGqa6n7l7aFq5_6Kp0XeBBM0s" +
		"OzJt4fy8JC6U0DEcMnWxKFDtMM7q06LubQYFCEEdQ5b1Qh2LbQZ898tegmeF--EZ4F4hvYeb" +
		"ZPV8sM0ZcsKBXyCr585qs00PRxr0S6rReekGRBIvXzMojmid3dxc6DPpdV3x5zxlxaIBxO3i" +
		"_6axknSSdxnS04_bemWqQ3CLf6mpSqfTIQJT1407GB4QINAAC9Ch3AXUR_n1jr64TGWzbIr8" +
		"uDcnoVCJlOgmlXpmOwubigAzJattbWRi7k4QYBnA3_4QMjt73n2Co4-F_Qh4boYLpmwWG2Sw" +
		"cIw2PeXGr2LY2zwkPR4bcSyx1Z6UK5trQpWlpQCxgsvV_RvGzpN22RtHoihPH74K0cBIzCz7" +
		"tK-jqeuWl1A7af7KmQ66fpRBr5ykTLOsa17WblkcIB_jDvqKfEcdxhPWJUwmOo4TIQS-xH8a" +
		"rLOy_NQFG2m14_yxwUemXC-QxLUYi6_FIcqwPBKjCdpQtadRdyftQSKO0SP-GxUvamMZzWI7" +
		"80rXuOBkq5kyYLy9QF9bf_-bL6QLpe1WMCQlOeXZaCPoncgYoT0WZ17jB52Xb2lPWsyXYK54" +
		"npszkbKJ4OIqfvF8xqRXcVe22VwJuqT9Uy4-4KKQgQ7TXla7Gdm2H7mKl8YXQlsGCT2Ypc8O" +
		"4t0Sfw7qYAuaDGf752Hbm3fl1bupcB2huIPlIaDP6IRR9XvTYIW2flbwYfhKLmoVKnG85uUi" +
		"2qtqCjPOIuU3-peT0othfmwKQXaoOqO-V4r6wPL1VHxVFtIYmEdVt0RccUOvpOVR_OAHG9uH" +
		"OzTmueK5557Qxp0ojtZCHyN-hgoMZJLrvdKkTCxPNo2-mZQbHoVh2FnThZ9JbO49dB8lKXP4" +
		"_MU5xAnjXMgKXtbfI8w6ZWATE_XWgf2VQMUpGp4wpy44yWQTxHxh_4T9540BGwG0FU0bkgrw" +
		"A_erseGZnepqdmz5_ScCs84O5Xr5MbYhJLCGGxY6O5GqS-ooB2w0Mt87KbbE4bpYje9CAHH8" +
		"FX3pDrJyLsyasA3zxmk4OmGpG7Z70ofONJtHRe56R5287vFmuazEEutXn81kNzB-3aJT1ga3" +
		"vnWZw4CSvFKoWYSA7auLgrHSHFZdITfOrgtmQmGbFhM9kSBdY1UCnpzf65oos3PZWRa2twfU" +
		"xxLAnPNtrxpRGyvtsapw7ljUagZmuyh3hLCjhAxYmnoE1dbyIWvpCqSlEtVjL1yb_nuLEzgv" +
		"mZuV02fHxGuWgHTOMVGXpf81Rce3eoBK3lapW1wkzezlk3tcA2bZOtA9qbxdsbVR37kemzQ9" +
		"K1e3Y0OWhtSj"
)

// TestMLDSAPublicKeyNonCanonicalLengthsRejected verifies that ML-DSA JWK
// imports enforce exact public key byte lengths per FIPS 204 / RFC 9964.
func TestMLDSAPublicKeyNonCanonicalLengthsRejected(t *testing.T) {
	b64Enc := base64.URLEncoding.WithPadding(base64.NoPadding)
	makeJWKSet := func(alg, pub string) []byte {
		return []byte(fmt.Sprintf(`{
			"keys":[{
				"kty":"AKP",
				"alg":%q,
				"pub":%q,
				"use":"sig",
				"key_ops":["verify"]
			}]
		}`, alg, pub))
	}

	for _, c := range []struct {
		alg      string
		keySize  int
		validPub string
	}{
		{alg: "ML-DSA-44", keySize: 1312, validPub: mlDSA44PublicKeyB64},
		{alg: "ML-DSA-65", keySize: 1952, validPub: mlDSA65PublicKeyB64},
		{alg: "ML-DSA-87", keySize: 2592, validPub: mlDSA87PublicKeyB64},
	} {
		t.Run(c.alg, func(t *testing.T) {
			rawPub, err := b64Enc.DecodeString(c.validPub)
			if err != nil {
				t.Fatalf("b64Enc.DecodeString(%s) err = %v, want nil", c.alg, err)
			}
			if len(rawPub) != c.keySize {
				t.Fatalf("len(rawPub) for %s = %d, want %d", c.alg, len(rawPub), c.keySize)
			}

			// Baseline: canonical public key length must be accepted.
			if _, err := jwk.ToPublicKeysetHandle(makeJWKSet(c.alg, c.validPub), jwk.Ed25519SupportNone); err != nil {
				t.Fatalf("jwk.ToPublicKeysetHandle(%s canonical) err = %v, want nil", c.alg, err)
			}

			// Extra leading zero byte.
			paddedPub := b64Enc.EncodeToString(slices.Concat([]byte{0x00}, rawPub))
			if _, err := jwk.ToPublicKeysetHandle(makeJWKSet(c.alg, paddedPub), jwk.Ed25519SupportNone); err == nil {
				t.Errorf("jwk.ToPublicKeysetHandle(%s oversized pub) err = nil, want error", c.alg)
			}

			// Truncated by one byte.
			truncatedPub := b64Enc.EncodeToString(rawPub[:len(rawPub)-1])
			if _, err := jwk.ToPublicKeysetHandle(makeJWKSet(c.alg, truncatedPub), jwk.Ed25519SupportNone); err == nil {
				t.Errorf("jwk.ToPublicKeysetHandle(%s truncated pub) err = nil, want error", c.alg)
			}

			// Empty public key.
			if _, err := jwk.ToPublicKeysetHandle(makeJWKSet(c.alg, ""), jwk.Ed25519SupportNone); err == nil {
				t.Errorf("jwk.ToPublicKeysetHandle(%s empty pub) err = nil, want error", c.alg)
			}
		})
	}
}

func TestEd25519PrivateKeyRejected(t *testing.T) {
	jwkSet := `{
		"keys":[
			{
				"kty":"OKP",
				"crv":"Ed25519",
				"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPmd1Xo",
				"d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
				"use":"sig",
				"alg":"EdDSA",
				"key_ops":["verify"]
			}
		]
	}`
	if _, err := jwk.ToPublicKeysetHandle([]byte(jwkSet), jwk.Ed25519SupportTink); err == nil {
		t.Errorf("ToPublicKeysetHandle() err = nil, want error for Ed25519 private key")
	}
}

func TestEd25519InvalidAlgRejected(t *testing.T) {
	for _, alg := range []string{"Ed", "Ed25519", "Ed448", "EdInvalid"} {
		t.Run(alg, func(t *testing.T) {
			jwkSet := fmt.Sprintf(`{
				"keys":[
					{
						"kty":"OKP",
						"crv":"Ed25519",
						"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPmd1Xo",
						"use":"sig",
						"alg":%q,
						"key_ops":["verify"]
					}
				]
			}`, alg)
			if _, err := jwk.ToPublicKeysetHandle([]byte(jwkSet), jwk.Ed25519SupportTink); err == nil {
				t.Errorf("ToPublicKeysetHandle(alg=%q) err = nil, want error", alg)
			}
		})
	}
}

func TestRSAMultiPrimePrivateKeyOthRejected(t *testing.T) {
	for _, alg := range []string{"RS256", "PS256"} {
		t.Run(alg, func(t *testing.T) {
			jwkSet := fmt.Sprintf(`{
				"keys":[
					{
						"kty":"RSA",
						"alg":%q,
						"n":"%s",
						"e":"AQAB",
						"oth":[{"r":"AQAB","d":"AQAB","t":"AQAB"}],
						"use":"sig",
						"key_ops":["verify"]
					}
				]
			}`, alg, n2048Base64)
			if _, err := jwk.ToPublicKeysetHandle([]byte(jwkSet), jwk.Ed25519SupportNone); err == nil {
				t.Errorf("ToPublicKeysetHandle(alg=%q with oth) err = nil, want error", alg)
			}
		})
	}
}
