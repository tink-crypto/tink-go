// Copyright 2020 Google LLC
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

package hybrid_test

// [START hybrid-example]

import (
	"bytes"
	"fmt"
	"log"

	"github.com/tink-crypto/tink-go/v2/hybrid"
	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/keyset"
)

func Example() {
	// A private X-Wing HPKE keyset (X_WING_HKDF_SHA256_HKDF_SHA256_AES_256_GCM).
	// Note that this keyset has the secret key information in cleartext.
	privateJSONKeyset := `{
		"key": [{
				"keyData": {
						"keyMaterialType":
								"ASYMMETRIC_PRIVATE",
						"typeUrl":
								"type.googleapis.com/google.crypto.tink.HpkePrivateKey",
						"value":
								"EssJEgYIBRABGAIawAnFqTzdEDQOE6ReYKW1kMe8Ys0gs61F9QxcNYBHWs/uEICnVYGROAbgwTT/wYVtiCvBdBcG6M1wU5c4HFA8xlKRy70MWpAsclwXNHIjeclaB1fIQ1wfYngyUV7AB6tBxpRXIRa9Y8/Pg79Koswbmb/r/Lw8+AUotwxRpUHxEhRJR02bllJomY44V4F50BOIR0BhYHJTsniEGqA4RokvRK73mArJoS6gBLlTcGtAaoYB5TfXy4GltZ83W6H+wcKZs8i5S2DhcCdmCsaVI59BQRIU4kICAood2HZ6Uyyn2jLUsjDJwUqQtxqGyk2dEQb5ORhSa1WYBZCptQY+EwlkykREp3BGsg7ptg3M4TywYJlPeXD05w7jwcTi9Fy6Rzr34XcxZckcscQB8wFO4bQEZjXLaUi74Q6MsAgsdyp0iYZxSx9S0WvXBpptAiK2yS9q4FUXQU/ZJCqiO0Y5Scty6aUUKbOxO0KsZRtHMAAynGf0m0mJVk9Klo9+1n2uwqgI57zzacjZkQAKUS3Qx5cbsbn2FYK2NbZs24xtwilSYhvtQFmwTGcay57sKB7hqRrBEKrVoFTT2KabAB8B4bwCDDTPhqZ6BjslFRaI8kGiggCehHTAY8hkEzmx9F0hxyraWFC3XCEgV0+iY6KXFCVPSWKM8YaDW3DR5CpFEn1Z1FyuJEeP5cjR8IeakbmspWl+oVrfaEbMmTqUvEjCRw27Qnfx0ZiyMz0qAGhjtW/NM82l1DWskXasOL9EgFWYuxBGJG/ObMhMQZRZmIHn4ntbRS4Taj60wQ6mEXOgBV0odkV00QHvl5SyZy9PGguepZxA5ZiS/GcvmmQIWKntKAnx41ZYmVzHuAyV8wQtF47uWHKSYqE9pwd0Cme00ir/ZpnvJoMCNI8z4pBwiWtIArIKFzyMFo9L5E7XxXHmI8UjCQKFXK6Xg161ScUphxMNeMhLIihGuHoGHKzn2QsioQ0Ry4rsIVp1cnzJEREhiM4ArC5SaQq3ZiKD41ST+Bk4Rl6ZF6nDRrRj+mFFuC+3tr2GSH4ls6kVxmpN4l396Vi7LH7CapbAjGXYbAxrJE30NMcai535PH9VYiKExZRctT7VgHc4oYEa1h/hek1E8w14FqiGFEP/ujLA9SQYXD2t2b3YxVVIBJxXtQkAZjYCC6mR80Bsso7szF2PyRPLS1uVM14EuAA3mLhAhMPQ82Bx3Kh5yUWqK5q6tAAiCWGzgkLme5guSoW4twGG4rR8cCZLihSrHFIY8LO68QZ4arTEnLSq6FkLlZL/CQkaTJ1dKpH1wx4ItSV3isS4Qrc/5hIiRQ3MEx/qTIEMC57PWoPKtyU41Yfl9H13ABDs2BwPUnn1A59ylgRPxXiAeXmkZLOv4p8+Z5OsCi8IDG4b8GGu+1+8SoVxE1n8t0ONYE1eqDcjpKVsYFd5jHkU2yWkWnlXSE8UcLUvEEs3uE++xwwX7D4fcyXOWRciN0GbyskJJinZ9sIKKmrl1ajWo3teq1tsmcbfRH43w1U82ln+zMkNqTMRymAPxMS5OkpR547VOmGMdJzRQ3F3S40m1bOXb0y28ZtOl4bpNGhAjW4GtMVLjf4uz/FvBGZif3yCb+Sf7+8TgsshGiA+x5WrqZ6zNy6vPpIH7zGK9VRhwbxKJU0Mx6JFPlxzag=="
				},
				"keyId": 1485967516,
				"outputPrefixType": "TINK",
				"status": "ENABLED"
		}],
		"primaryKeyId": 1485967516
  }`

	// The corresponding public keyset.
	publicJSONKeyset := `{
		"key": [{
				"keyData": {
						"keyMaterialType":
								"ASYMMETRIC_PUBLIC",
						"typeUrl":
								"type.googleapis.com/google.crypto.tink.HpkePublicKey",
						"value":
								"EgYIBRABGAIawAnFqTzdEDQOE6ReYKW1kMe8Ys0gs61F9QxcNYBHWs/uEICnVYGROAbgwTT/wYVtiCvBdBcG6M1wU5c4HFA8xlKRy70MWpAsclwXNHIjeclaB1fIQ1wfYngyUV7AB6tBxpRXIRa9Y8/Pg79Koswbmb/r/Lw8+AUotwxRpUHxEhRJR02bllJomY44V4F50BOIR0BhYHJTsniEGqA4RokvRK73mArJoS6gBLlTcGtAaoYB5TfXy4GltZ83W6H+wcKZs8i5S2DhcCdmCsaVI59BQRIU4kICAood2HZ6Uyyn2jLUsjDJwUqQtxqGyk2dEQb5ORhSa1WYBZCptQY+EwlkykREp3BGsg7ptg3M4TywYJlPeXD05w7jwcTi9Fy6Rzr34XcxZckcscQB8wFO4bQEZjXLaUi74Q6MsAgsdyp0iYZxSx9S0WvXBpptAiK2yS9q4FUXQU/ZJCqiO0Y5Scty6aUUKbOxO0KsZRtHMAAynGf0m0mJVk9Klo9+1n2uwqgI57zzacjZkQAKUS3Qx5cbsbn2FYK2NbZs24xtwilSYhvtQFmwTGcay57sKB7hqRrBEKrVoFTT2KabAB8B4bwCDDTPhqZ6BjslFRaI8kGiggCehHTAY8hkEzmx9F0hxyraWFC3XCEgV0+iY6KXFCVPSWKM8YaDW3DR5CpFEn1Z1FyuJEeP5cjR8IeakbmspWl+oVrfaEbMmTqUvEjCRw27Qnfx0ZiyMz0qAGhjtW/NM82l1DWskXasOL9EgFWYuxBGJG/ObMhMQZRZmIHn4ntbRS4Taj60wQ6mEXOgBV0odkV00QHvl5SyZy9PGguepZxA5ZiS/GcvmmQIWKntKAnx41ZYmVzHuAyV8wQtF47uWHKSYqE9pwd0Cme00ir/ZpnvJoMCNI8z4pBwiWtIArIKFzyMFo9L5E7XxXHmI8UjCQKFXK6Xg161ScUphxMNeMhLIihGuHoGHKzn2QsioQ0Ry4rsIVp1cnzJEREhiM4ArC5SaQq3ZiKD41ST+Bk4Rl6ZF6nDRrRj+mFFuC+3tr2GSH4ls6kVxmpN4l396Vi7LH7CapbAjGXYbAxrJE30NMcai535PH9VYiKExZRctT7VgHc4oYEa1h/hek1E8w14FqiGFEP/ujLA9SQYXD2t2b3YxVVIBJxXtQkAZjYCC6mR80Bsso7szF2PyRPLS1uVM14EuAA3mLhAhMPQ82Bx3Kh5yUWqK5q6tAAiCWGzgkLme5guSoW4twGG4rR8cCZLihSrHFIY8LO68QZ4arTEnLSq6FkLlZL/CQkaTJ1dKpH1wx4ItSV3isS4Qrc/5hIiRQ3MEx/qTIEMC57PWoPKtyU41Yfl9H13ABDs2BwPUnn1A59ylgRPxXiAeXmkZLOv4p8+Z5OsCi8IDG4b8GGu+1+8SoVxE1n8t0ONYE1eqDcjpKVsYFd5jHkU2yWkWnlXSE8UcLUvEEs3uE++xwwX7D4fcyXOWRciN0GbyskJJinZ9sIKKmrl1ajWo3teq1tsmcbfRH43w1U82ln+zMkNqTMRymAPxMS5OkpR547VOmGMdJzRQ3F3S40m1bOXb0y28ZtOl4bpNGhAjW4GtMVLjf4uz/FvBGZif3yCb+Sf7+8Tgssh"
				},
				"keyId": 1485967516,
				"outputPrefixType": "TINK",
				"status": "ENABLED"
		}],
		"primaryKeyId": 1485967516
  }`

	// Create a keyset handle from the keyset containing the public key. Because the
	// public keyset does not contain any secrets, we can use [keyset.ReadWithNoSecrets].
	publicKeysetHandle, err := keyset.ReadWithNoSecrets(
		keyset.NewJSONReader(bytes.NewBufferString(publicJSONKeyset)))
	if err != nil {
		log.Fatal(err)
	}

	// Retrieve the HybridEncrypt primitive from publicKeysetHandle.
	encPrimitive, err := hybrid.NewHybridEncrypt(publicKeysetHandle)
	if err != nil {
		log.Fatal(err)
	}

	plaintext := []byte("message")
	encryptionContext := []byte("encryption context")
	ciphertext, err := encPrimitive.Encrypt(plaintext, encryptionContext)
	if err != nil {
		log.Fatal(err)
	}

	// Create a keyset handle from the cleartext private keyset in the previous
	// step. The keyset handle provides abstract access to the underlying keyset to
	// limit the access of the raw key material.
	//
	// WARNING: In practice, it is unlikely you will want to use a insecurecleartextkeyset,
	// as it implies that your key material is passed in cleartext, which is a security risk.
	// Consider encrypting it with a remote key in Cloud KMS, AWS KMS or HashiCorp Vault.
	// See https://developers.google.com/tink/key-management-overview.
	privateKeysetHandle, err := insecurecleartextkeyset.Read(
		keyset.NewJSONReader(bytes.NewBufferString(privateJSONKeyset)))
	if err != nil {
		log.Fatal(err)
	}

	// Retrieve the HybridDecrypt primitive from privateKeysetHandle.
	decPrimitive, err := hybrid.NewHybridDecrypt(privateKeysetHandle)
	if err != nil {
		log.Fatal(err)
	}

	decrypted, err := decPrimitive.Decrypt(ciphertext, encryptionContext)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(string(decrypted))
	// Output: message
}

// [END hybrid-example]
