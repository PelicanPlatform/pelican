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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/spf13/cobra"
)

type trustListSigningOptions struct {
	issuer                     string
	issuedAt, expires, version int64
}

func signTrustListDelegations(input, pem []byte, options trustListSigningOptions) ([]byte, error) {
	var payload map[string]json.RawMessage
	if json.Unmarshal(input, &payload) != nil || payload == nil {
		return nil, errors.New("input must be a JSON object")
	}
	var delegations []json.RawMessage
	if json.Unmarshal(payload["delegations"], &delegations) != nil || delegations == nil {
		return nil, errors.New("input must contain a delegations array")
	}
	issuer := options.issuer
	if issuer == "" {
		_ = json.Unmarshal(payload["iss"], &issuer)
	}
	if issuer == "" || options.issuedAt <= 0 || options.expires <= options.issuedAt || options.version < 1 {
		return nil, errors.New("issuer, positive iat/version and exp greater than iat are required")
	}
	for name, value := range map[string]any{"iss": issuer, "iat": options.issuedAt, "exp": options.expires, "version": options.version} {
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		payload[name] = encoded
	}
	key, err := jwk.ParseKey(pem, jwk.WithPEM(true))
	if err != nil {
		return nil, errors.New("cannot parse PEM private key")
	}
	var raw any
	if err := key.Raw(&raw); err != nil {
		return nil, errors.New("cannot decode private key")
	}
	ec, ok := raw.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("key must be an EC P-256 private key")
	}
	thumbprint, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	if err := key.Set(jwk.KeyIDKey, base64.RawURLEncoding.EncodeToString(thumbprint)); err != nil {
		return nil, err
	}
	headers := jws.NewHeaders()
	if err := headers.Set(jws.TypeKey, "pelican-trust+jwt"); err != nil {
		return nil, err
	}
	if err := headers.Set(jws.KeyIDKey, key.KeyID()); err != nil {
		return nil, err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return jws.Sign(body, jws.WithKey(jwa.ES256, key, jws.WithProtectedHeaders(headers)))
}

// newTrustListCommand constructs an offline admin command; it does not start a Director.
func newTrustListCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "trust-list",
		Short: "Manage signed federation delegation lists",
	}
	var inputPath, keyPath, outputPath string
	var options trustListSigningOptions
	sign := &cobra.Command{
		Use:          "sign",
		Short:        "Sign a federation delegation list with an EC P-256 key",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts := options
			if !cmd.Flags().Changed("iat") {
				opts.issuedAt = time.Now().Unix()
			}
			if !cmd.Flags().Changed("exp") {
				opts.expires = opts.issuedAt + 3600
			}
			input, err := os.ReadFile(inputPath)
			if err != nil {
				return fmt.Errorf("read input: %w", err)
			}
			pem, err := os.ReadFile(keyPath)
			if err != nil {
				return fmt.Errorf("read key: %w", err)
			}
			signed, err := signTrustListDelegations(input, pem, opts)
			if err != nil {
				return err
			}
			signed = append(signed, '\n')
			if outputPath == "-" {
				_, err = cmd.OutOrStdout().Write(signed)
				return err
			}
			return writeTrustListAtomic(outputPath, signed)
		},
	}
	sign.Flags().StringVar(&inputPath, "input", "delegations.json", "Delegation JSON object")
	sign.Flags().StringVar(&keyPath, "key", "", "EC P-256 PEM private key")
	sign.Flags().StringVar(&outputPath, "output", "-", "Compact JWS output path, or - for stdout")
	sign.Flags().StringVar(&options.issuer, "issuer", "", "Federation discovery URL; defaults to input iss")
	sign.Flags().Int64Var(&options.issuedAt, "iat", 0, "Issued-at Unix seconds; defaults to current time")
	sign.Flags().Int64Var(&options.expires, "exp", 0, "Expiry Unix seconds; defaults to iat + 3600")
	sign.Flags().Int64Var(&options.version, "version", 0, "Positive delegation version; increase when rules change")
	if err := sign.MarkFlagRequired("key"); err != nil {
		panic(err)
	}
	if err := sign.MarkFlagRequired("version"); err != nil {
		panic(err)
	}
	command.AddCommand(sign)
	return command
}

// Rename within the destination directory so readers cannot see partial output.
func writeTrustListAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".fedsign-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Chmod(0644); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
