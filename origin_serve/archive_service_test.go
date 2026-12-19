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

package origin_serve

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// newTestIssuer serves the public half of key as an OIDC issuer.
func newTestIssuer(t *testing.T, key jwk.Key) string {
	t.Helper()
	pub, err := key.PublicKey()
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.AlgorithmKey, jwa.ES256))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))

	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   "http://" + r.Host,
			"jwks_uri": "http://" + r.Host + "/jwks",
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestArchiveAuthorizer checks the archive service's view of tokens: who a
// token names, and that storage.stage comes only from a token that grants it.
func TestArchiveAuthorizer(t *testing.T) {
	key := generateTestKey(t)
	issuer := newTestIssuer(t, key)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, InitAuthConfig(ctx, &errgroup.Group{}, []server_utils.OriginExport{
		{
			FederationPrefix: "/public",
			IssuerUrls:       []string{issuer},
			Capabilities:     server_structs.Capabilities{Reads: true, PublicReads: true},
		},
		{
			FederationPrefix: "/private",
			IssuerUrls:       []string{issuer},
			Capabilities:     server_structs.Capabilities{Reads: true},
		},
	}))

	const aud = "https://wlcg.cern.ch/jwt/v1/any"
	stager := createTestToken(t, key, issuer, "alice", nil, "storage.stage:/ storage.read:/", aud)
	reader := createTestToken(t, key, issuer, "bob", nil, "storage.read:/", aud)
	forged := createTestToken(t, generateTestKey(t), issuer, "mallory", nil, "storage.stage:/ storage.read:/", aud)

	var a archiveAuthorizer
	iss, sub, ok := a.Identity(stager)
	assert.True(t, ok)
	assert.Equal(t, issuer, iss)
	assert.Equal(t, "alice", sub)
	_, _, ok = a.Identity(forged)
	assert.False(t, ok, "a token whose signature does not verify names no one")
	_, _, ok = a.Identity("")
	assert.False(t, ok)

	for _, tc := range []struct {
		name  string
		token string
		scope token_scopes.TokenScope
		path  string
		want  bool
	}{
		{"anyone reads a public export", "", token_scopes.Wlcg_Storage_Read, "/public/x", true},
		{"a public export grants no staging", "", token_scopes.Wlcg_Storage_Stage, "/public/x", false},
		{"reading grants no staging", reader, token_scopes.Wlcg_Storage_Stage, "/public/x", false},
		{"a stage scope stages a public export", stager, token_scopes.Wlcg_Storage_Stage, "/public/x", true},
		{"a stage scope stages a private export", stager, token_scopes.Wlcg_Storage_Stage, "/private/x", true},
		{"a private export needs a token to read", "", token_scopes.Wlcg_Storage_Read, "/private/x", false},
		{"a read scope reads a private export", reader, token_scopes.Wlcg_Storage_Read, "/private/x", true},
		{"a forged token stages nothing", forged, token_scopes.Wlcg_Storage_Stage, "/private/x", false},
		{"no export, no staging", stager, token_scopes.Wlcg_Storage_Stage, "/elsewhere/x", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, a.Allowed(tc.token, tc.scope, tc.path))
		})
	}
}

func TestArchiveExportNeedsS3(t *testing.T) {
	export := server_utils.OriginExport{
		FederationPrefix: "/tape",
		Archive:          &server_utils.OriginExportArchive{},
	}

	mem, err := newBlobBackend(BlobBackendOptions{BlobURL: "mem://"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = mem.Close() })
	_, err = newArchiveExport(export, mem)
	assert.ErrorContains(t, err, "needs an S3 bucket")

	_, srv := newFakeGlacier(t, "tapes")
	s3be, err := newBlobBackend(BlobBackendOptions{
		ServiceURL: srv.URL, Region: "us-east-1", Bucket: "tapes",
		AccessKey: "AKID", SecretKey: "SECRET", StoragePrefix: "/inner",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s3be.Close() })
	assert.Equal(t, "tapes", s3be.s3Bucket)
	assert.Equal(t, "inner/", s3be.keyPrefix)
	ae, err := newArchiveExport(export, s3be)
	require.NoError(t, err)
	assert.Equal(t, "/tape", ae.FederationPrefix)

	export.Archive.S3.RestoreTier = "Glacial"
	_, err = newArchiveExport(export, s3be)
	assert.Error(t, err)
}
