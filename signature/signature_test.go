// Copyright 2019 Google LLC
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

package signature_test

// [START signature-example]

import (
	"bytes"
	"fmt"
	"log"

	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/signature"
)

func Example() {
	// A private keyset created with
	// "tinkey create-keyset --key-template=ML_DSA_44 --out private_keyset.cfg".
	// Note that this keyset has the secret key information in cleartext.
	privateJSONKeyset := `{
		"key": [{
			"keyData": {
					"keyMaterialType":
							"ASYMMETRIC_PRIVATE",
					"typeUrl":
							"type.googleapis.com/google.crypto.tink.MlDsaPrivateKey",
					"value":
							"EiDjVG5msU2FDIYEL8Z/sBT/Wa4YGEV2UPCTD67m3IpTFhqnChKgCkqyHt7+3+yrE5hYEoE1hQjhp3+ARIDbzQbLU4E7PBepTx/ALGOyRwMViFw8Ru52wcYZTRJeuRthrqwsjmhuc/vLG/mHwtkcL6RUijPCAqOv2giLCQncM61cS7gYmqMS5KbTiaGXachvyy9LHU+jm6nzmWlA1OT/A7DMrUbjczKe/uIXjVT6xQityPUhRSXIqsh2i3woN+GExZIaMJhB2EijSO5q6BJlwakJ9mSkxT9n31QGzSjwFO7tZKJF5Y+XxwpEUa8zsih3KAi65wB+XGoeH4mFRF7Ib85AGTyPkR6Yu0lzDXVKAhEo8bMt3VFhVTSQk8azYbgVd59MTPcVqtms/4VYsx6yhnO/qD14SCvI4f61KVRaGi6cW10rTrOIbpLpzhGIZVniNkF4jo/8W2+OkopI4La5EipRduy0Z310QJmsVv4C57BcVF75yc/rAhcrl25zKgkdBHh6gQiQuoeBLenJGw64FRqTV28YdBPH7/YVo7EnGW3kw27Oo+qb2VH5cE6BCgXKKyq6Y8Lmxpl5PH67e7HBILrDzW3o58CwkjkQoV+EhD7grw9c/gSveZui+Q0xzekh3CKeLyrLaf0ZzqzKqNlFo2/ik9JIWg8S3hYnsb4fu/8K2SDdY4E+diPiww3z/OCkqfprG0/EY9qIuC2hbWI8N+ABYRrSzDwvuRMI3Ppto/Xl/5//5ZOXsoqNVOgd0tAvjVkakhTA41Jfk4FiwilbOGAXScJz8DpevBCDGh1ewotCdXp/82bhsROD6ySrwRUnmhegGNkqF7NI1Wjyv+X9nRZt9sYegl9FL9Ymcp9YqbBBfSeKFA5+US3myki7/9jOs6d6nzWQBFRHNjolIp23auTYqmyuqaW56Ay+5diOdl/2mqbwT1qJDYrR+b9EpZxBIVNy8LLNpv1wvyuZ8w19x6e2rWgozSnHKnHyksq1oFiArXSLgNn8JHSBHrV4LZgK7lHSbJtdnI34MHas5GbrZX6TqeyKZZaRh0o2HJfelBkIez9r1vinb779WyI39dH/AewpTV2DVXgfjz/6oM82eEDSaXpDLSYH3bXGlPFruUomo2q2OwFNHfma/3gFjuskI+S924uGr98qcjJinkugofrfnpOSlW5tFy5XAiNEGWXGBXMCjjpag+5LEKYG22yg9FojgURxkhnEx/esgLDVAabYehAw+h0P0BkkSUHQ1vV2ykqrWG7qeyTiVOGTcppgUa9bueHvcHDAfkcwYCxdSsw8pr6I3ywM6wiKt+RursXd2ICZkbZ6mSrKGmBGTONgfmsICbA0NpXFaprAvpxNcouzhGaOVN51YiBKlkajzlFwGDvVDc8V2jCgLwXfi/j5+3xXMQLHgL4+M+oNAHmqwsF2KuNInDecPwraZscDXXp2Ms85PvhsiU4VfkQcoJ2PT3Wp3up5dqfNiDw/viF7lSh9vUGHc1Pn33TgKQ7nuBSj3aBzL/w2dn4vVD0HStxP+ooWUk23o2GsO8jZ49z3DgJ8pGimI21LSVg/r2GINq12Omnk4Fsv1wY/Dmhw0wD4zoltj01Y0GV79HxjDEw1JTu9dlxFK283SaM7pFpkyR7jAw2dgMvjOV1K7I6AYJst38Zhl6VCwPepNf8BOT62+6iLyhTquYh2xDRjxjakpqBDr48cpMe1Zt/2verCf0eBdDAp7ZWzPkPKXPeCeP/jyHZ5nXMEhj02GR1q8FjZmdRM9WEmgrXKssKIWtKrBEnS5V0XMrdk95caAggD"
			},
			"keyId": 2130735757,
			"outputPrefixType": "TINK",
			"status": "ENABLED"
		}],
		"primaryKeyId": 2130735757
	}`

	// The corresponding public keyset created with
	// "tinkey create-public-keyset --in private_keyset.cfg"
	publicJSONKeyset := `{
      "key": [{
          "keyData": {
              "keyMaterialType":
                  "ASYMMETRIC_PUBLIC",
              "typeUrl":
                  "type.googleapis.com/google.crypto.tink.MlDsaPublicKey",
              "value":
                  "EqAKSrIe3v7f7KsTmFgSgTWFCOGnf4BEgNvNBstTgTs8F6lPH8AsY7JHAxWIXDxG7nbBxhlNEl65G2GurCyOaG5z+8sb+YfC2RwvpFSKM8ICo6/aCIsJCdwzrVxLuBiaoxLkptOJoZdpyG/LL0sdT6ObqfOZaUDU5P8DsMytRuNzMp7+4heNVPrFCK3I9SFFJciqyHaLfCg34YTFkhowmEHYSKNI7mroEmXBqQn2ZKTFP2ffVAbNKPAU7u1kokXlj5fHCkRRrzOyKHcoCLrnAH5cah4fiYVEXshvzkAZPI+RHpi7SXMNdUoCESjxsy3dUWFVNJCTxrNhuBV3n0xM9xWq2az/hVizHrKGc7+oPXhIK8jh/rUpVFoaLpxbXStOs4hukunOEYhlWeI2QXiOj/xbb46SikjgtrkSKlF27LRnfXRAmaxW/gLnsFxUXvnJz+sCFyuXbnMqCR0EeHqBCJC6h4Et6ckbDrgVGpNXbxh0E8fv9hWjsScZbeTDbs6j6pvZUflwToEKBcorKrpjwubGmXk8frt7scEgusPNbejnwLCSORChX4SEPuCvD1z+BK95m6L5DTHN6SHcIp4vKstp/RnOrMqo2UWjb+KT0khaDxLeFiexvh+7/wrZIN1jgT52I+LDDfP84KSp+msbT8Rj2oi4LaFtYjw34AFhGtLMPC+5Ewjc+m2j9eX/n//lk5eyio1U6B3S0C+NWRqSFMDjUl+TgWLCKVs4YBdJwnPwOl68EIMaHV7Ci0J1en/zZuGxE4PrJKvBFSeaF6AY2SoXs0jVaPK/5f2dFm32xh6CX0Uv1iZyn1ipsEF9J4oUDn5RLebKSLv/2M6zp3qfNZAEVEc2OiUinbdq5NiqbK6ppbnoDL7l2I52X/aapvBPWokNitH5v0SlnEEhU3Lwss2m/XC/K5nzDX3Hp7ataCjNKccqcfKSyrWgWICtdIuA2fwkdIEetXgtmAruUdJsm12cjfgwdqzkZutlfpOp7IpllpGHSjYcl96UGQh7P2vW+Kdvvv1bIjf10f8B7ClNXYNVeB+PP/qgzzZ4QNJpekMtJgfdtcaU8Wu5SiajarY7AU0d+Zr/eAWO6yQj5L3bi4av3ypyMmKeS6Ch+t+ek5KVbm0XLlcCI0QZZcYFcwKOOlqD7ksQpgbbbKD0WiOBRHGSGcTH96yAsNUBpth6EDD6HQ/QGSRJQdDW9XbKSqtYbup7JOJU4ZNymmBRr1u54e9wcMB+RzBgLF1KzDymvojfLAzrCIq35G6uxd3YgJmRtnqZKsoaYEZM42B+awgJsDQ2lcVqmsC+nE1yi7OEZo5U3nViIEqWRqPOUXAYO9UNzxXaMKAvBd+L+Pn7fFcxAseAvj4z6g0AearCwXYq40icN5w/CtpmxwNdenYyzzk++GyJThV+RBygnY9Pdane6nl2p82IPD++IXuVKH29QYdzU+ffdOApDue4FKPdoHMv/DZ2fi9UPQdK3E/6ihZSTbejYaw7yNnj3PcOAnykaKYjbUtJWD+vYYg2rXY6aeTgWy/XBj8OaHDTAPjOiW2PTVjQZXv0fGMMTDUlO712XEUrbzdJozukWmTJHuMDDZ2Ay+M5XUrsjoBgmy3fxmGXpULA96k1/wE5Prb7qIvKFOq5iHbENGPGNqSmoEOvjxykx7Vm3/a96sJ/R4F0MCntlbM+Q8pc94J4/+PIdnmdcwSGPTYZHWrwWNmZ1Ez1YSaCtcqywoha0qsESdLlXRcyt2T3lxoCCAM="
          },
          "keyId": 2130735757,
          "outputPrefixType": "TINK",
          "status": "ENABLED"
      }],
      "primaryKeyId": 2130735757
  }`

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

	// Retrieve the Signer primitive from privateKeysetHandle.
	signer, err := signature.NewSigner(privateKeysetHandle)
	if err != nil {
		log.Fatal(err)
	}

	// Use the primitive to sign a message. In this case, the primary key of the
	// keyset will be used (which is also the only key in this example).
	data := []byte("data")
	sig, err := signer.Sign(data)
	if err != nil {
		log.Fatal(err)
	}

	// Create a keyset handle from the keyset containing the public key. Because the
	// public keyset does not contain any secrets, we can use [keyset.ReadWithNoSecrets].
	publicKeysetHandle, err := keyset.ReadWithNoSecrets(
		keyset.NewJSONReader(bytes.NewBufferString(publicJSONKeyset)))
	if err != nil {
		log.Fatal(err)
	}

	// Retrieve the Verifier primitive from publicKeysetHandle.
	verifier, err := signature.NewVerifier(publicKeysetHandle)
	if err != nil {
		log.Fatal(err)
	}

	if err = verifier.Verify(sig, data); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("sig is valid")
	// Output: sig is valid
}

// [END signature-example]
