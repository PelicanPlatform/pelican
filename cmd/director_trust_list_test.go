//go:build server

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

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestTrustListSignDelegations(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []struct {
		name string
		data []byte
	}{{"EC PRIVATE KEY", sec1}, {"PRIVATE KEY", pkcs8}} {
		t.Run(format.name, func(t *testing.T) {
			encoded := pem.EncodeToMemory(&pem.Block{Type: format.name, Bytes: format.data})
			input := []byte(`{"iss":"https://federation.example.org","delegations":[],"metadata":"preserved"}`)
			signed, err := signTrustListDelegations(input, encoded, trustListSigningOptions{issuedAt: 100, expires: 3700, version: 5})
			if err != nil {
				t.Fatal(err)
			}
			msg, err := jws.Parse(signed)
			if err != nil {
				t.Fatal(err)
			}
			// Pelican config.LoadSinglePEM uses AssignKeyID; this must agree exactly.
			parsed, err := jwk.ParseKey(encoded, jwk.WithPEM(true))
			if err != nil {
				t.Fatal(err)
			}
			if err = jwk.AssignKeyID(parsed); err != nil {
				t.Fatal(err)
			}
			header := msg.Signatures()[0].ProtectedHeaders()
			if header.KeyID() != parsed.KeyID() || header.Type() != "pelican-trust+jwt" || header.Algorithm() != jwa.ES256 {
				t.Fatal("incorrect protected header")
			}
			public, err := parsed.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			payload, err := jws.Verify(signed, jws.WithKey(jwa.ES256, public))
			if err != nil {
				t.Fatal(err)
			}
			var claims map[string]any
			if err = json.Unmarshal(payload, &claims); err != nil {
				t.Fatal(err)
			}
			if claims["iat"] != float64(100) || claims["exp"] != float64(3700) || claims["version"] != float64(5) || claims["metadata"] != "preserved" {
				t.Fatal("incorrect payload")
			}
			if _, err = signTrustListDelegations(input, encoded, trustListSigningOptions{issuedAt: 100, expires: 100, version: 5}); err == nil {
				t.Fatal("accepted invalid lifetime")
			}
			if _, err = signTrustListDelegations([]byte(`{"delegations":null}`), encoded, trustListSigningOptions{issuer: "x", issuedAt: 100, expires: 200, version: 1}); err == nil {
				t.Fatal("accepted null delegations")
			}
		})
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(p384)
	if err != nil {
		t.Fatal(err)
	}
	_, err = signTrustListDelegations([]byte(`{"delegations":[]}`), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), trustListSigningOptions{"https://federation.example.org", 100, 200, 1})
	if err == nil {
		t.Fatal("accepted P-384 key")
	}
}

func TestTrustListWriteAtomic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trust.jws")
	if err := writeTrustListAtomic(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writeTrustListAtomic(path, []byte("second")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "second" {
		t.Fatal("output not replaced")
	}
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatal("temporary files left behind")
	}
}

func TestTrustListCommand(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	dir := t.TempDir()
	keyPath, inputPath := filepath.Join(dir, "key.pem"), filepath.Join(dir, "delegations.json")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(inputPath, []byte(`{"iss":"https://federation.example.org","delegations":[]}`), 0600))
	public, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	for _, output := range []string{"-", filepath.Join(dir, "trust.jws")} {
		t.Run(output, func(t *testing.T) {
			command := newTrustListCommand()
			var stdout bytes.Buffer
			command.SetOut(&stdout)
			command.SetErr(&stdout)
			command.SetArgs([]string{"sign", "--input", inputPath, "--key", keyPath, "--version", "7", "--output", output})
			before := time.Now().Unix()
			require.NoError(t, command.Execute())
			signed := stdout.Bytes()
			if output != "-" {
				require.Empty(t, signed)
				signed, err = os.ReadFile(output)
				require.NoError(t, err)
			}
			payload, err := jws.Verify(bytes.TrimSpace(signed), jws.WithKey(jwa.ES256, public))
			require.NoError(t, err)
			var claims struct {
				Issuer   string `json:"iss"`
				IssuedAt int64  `json:"iat"`
				Expires  int64  `json:"exp"`
				Version  int64  `json:"version"`
			}
			require.NoError(t, json.Unmarshal(payload, &claims))
			require.Equal(t, "https://federation.example.org", claims.Issuer)
			require.EqualValues(t, 7, claims.Version)
			require.GreaterOrEqual(t, claims.IssuedAt, before)
			require.EqualValues(t, 3600, claims.Expires-claims.IssuedAt)
		})
	}
	for _, args := range [][]string{
		{"sign", "--input", inputPath, "--version", "1"},
		{"sign", "--input", inputPath, "--key", keyPath},
		{"sign", "--input", inputPath, "--key", keyPath, "--version", "0"},
		{"sign", "--input", inputPath, "--key", keyPath, "--version", "1", "--iat", "0"},
		{"sign", "--input", inputPath, "--key", keyPath, "--version", "1", "--iat", "100", "--exp", "99"},
		{"sign", "--input", inputPath, "--key", keyPath, "--version", "1", "extra"},
	} {
		command := newTrustListCommand()
		var stdout bytes.Buffer
		command.SetOut(&stdout)
		command.SetErr(&stdout)
		command.SetArgs(args)
		require.Error(t, command.Execute())
	}

	// The local version flag must shadow the inherited binary-version flag.
	root := &cobra.Command{Use: "pelican-server"}
	root.PersistentFlags().Bool("version", false, "binary version")
	director := &cobra.Command{Use: "director"}
	director.AddCommand(newTrustListCommand())
	root.AddCommand(director)
	var stdout bytes.Buffer
	root.SetOut(&stdout)
	root.SetArgs([]string{"director", "trust-list", "sign", "--input", inputPath, "--key", keyPath,
		"--version", "2", "--issuer", "https://other.example.org", "--iat", "100", "--exp", "200"})
	require.NoError(t, root.Execute())
	payload, err := jws.Verify(bytes.TrimSpace(stdout.Bytes()), jws.WithKey(jwa.ES256, public))
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	require.Equal(t, "https://other.example.org", claims["iss"])
	require.EqualValues(t, 100, claims["iat"])
	require.EqualValues(t, 200, claims["exp"])
	require.EqualValues(t, 2, claims["version"])
}
