/***************************************************************
 *
 * Copyright (C) 2026, Pelican Project, Morgridge Institute for Research
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you
 * may not use this file except in compliance with the License.  You may
 * obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ***************************************************************/

package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// issuerKey returns a signing key and the key set an issuer would publish
// for it.  When publishAlg is false the published key carries no "alg", as
// RFC 7517 permits and some issuers (IceCube's, for one) do.
func issuerKey(t *testing.T, raw crypto.Signer, alg jwa.SignatureAlgorithm, publishAlg bool) (jwk.Key, jwk.Set) {
	t.Helper()
	priv, err := jwk.FromRaw(raw)
	require.NoError(t, err)
	require.NoError(t, priv.Set(jwk.KeyIDKey, "issuer-key"))
	pub, err := priv.PublicKey()
	require.NoError(t, err)
	if publishAlg {
		require.NoError(t, pub.Set(jwk.AlgorithmKey, alg))
	} else {
		_, has := pub.Get(jwk.AlgorithmKey)
		require.False(t, has, "fixture must publish a key without alg")
	}
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))
	return priv, set
}

func signedToken(t *testing.T, alg jwa.SignatureAlgorithm, key interface{}) string {
	t.Helper()
	now := time.Now()
	tok, err := jwt.NewBuilder().Issuer("https://issuer.example.com").IssuedAt(now).Expiration(now.Add(time.Hour)).Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(tok, jwt.WithKey(alg, key))
	require.NoError(t, err)
	return string(signed)
}

// TestVerifyAcceptsKeysWithoutAlg is the regression test for issuers whose
// JWKS omits "alg": every token they signed used to fail verification.
func TestVerifyAcceptsKeysWithoutAlg(t *testing.T) {
	rsaRaw, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecRaw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		raw  crypto.Signer
		alg  jwa.SignatureAlgorithm
	}{
		{"RSA/RS256", rsaRaw, jwa.RS256},
		{"RSA/PS256", rsaRaw, jwa.PS256},
		{"EC/ES256", ecRaw, jwa.ES256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, set := issuerKey(t, tc.raw, tc.alg, false)
			tok := signedToken(t, tc.alg, priv)

			_, err := VerifyWithKeyset(tok, set)
			assert.NoError(t, err)
			_, err = VerifyWithKeysetStrict(tok, set)
			assert.NoError(t, err)
		})
	}
}

// TestVerifyInferenceDoesNotWidenAlgorithms checks that inferring a key's
// algorithm admits only what the key type can do.
func TestVerifyInferenceDoesNotWidenAlgorithms(t *testing.T) {
	rsaRaw, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	t.Run("HMAC keyed with the published RSA key is refused", func(t *testing.T) {
		// The classic algorithm-confusion forgery: sign HS256 using the
		// issuer's public key as the shared secret.
		priv, set := issuerKey(t, rsaRaw, jwa.RS256, false)
		pub, err := priv.PublicKey()
		require.NoError(t, err)
		var rawPub rsa.PublicKey
		require.NoError(t, pub.Raw(&rawPub))
		der, err := x509.MarshalPKIXPublicKey(&rawPub)
		require.NoError(t, err)
		secret := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

		hmacKey, err := jwk.FromRaw(secret)
		require.NoError(t, err)
		require.NoError(t, hmacKey.Set(jwk.KeyIDKey, "issuer-key"))
		forged := signedToken(t, jwa.HS256, hmacKey)

		_, err = VerifyWithKeyset(forged, set)
		// The refusal must come from inference declining HS256 for an RSA
		// key, not from some unrelated failure.
		assert.ErrorContains(t, err, "does not match any of the inferred algorithms")
	})

	t.Run("a key that names its algorithm is held to it", func(t *testing.T) {
		priv, set := issuerKey(t, rsaRaw, jwa.RS256, true)

		// Control: the same key and set accept the algorithm the key names,
		// so the refusal below can only be the algorithm mismatch.
		_, err := VerifyWithKeyset(signedToken(t, jwa.RS256, priv), set)
		require.NoError(t, err)

		_, err = VerifyWithKeyset(signedToken(t, jwa.PS256, priv), set)
		assert.Error(t, err)
	})
}
