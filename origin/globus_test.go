//go:build !windows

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

package origin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

// A mock of Globus Auth.  Like an authorization server that rotates refresh
// tokens, each refresh token works once and is replaced by a new one.
type mockGlobusAuth struct {
	requests  atomic.Int64 // token requests served
	expiresIn atomic.Int64 // lifetime, in seconds, of the access tokens it issues
	revoked   atomic.Bool  // reject every refresh token
}

// Point the Globus OAuth client at a new mock of Globus Auth.
func setupMockGlobusAuth(t *testing.T) *mockGlobusAuth {
	auth := &mockGlobusAuth{}
	auth.expiresIn.Store(3600)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	respond := func(w http.ResponseWriter, status int, body map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, map[string]any{
			"issuer":                        srv.URL,
			"authorization_endpoint":        srv.URL + "/authorize",
			"token_endpoint":                srv.URL + "/token",
			"device_authorization_endpoint": srv.URL + "/device",
		})
	})
	var mu sync.Mutex
	redeemed := map[string]bool{}
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		n := auth.requests.Add(1)
		old := r.FormValue("refresh_token")
		mu.Lock()
		reused := redeemed[old]
		redeemed[old] = true
		mu.Unlock()
		if reused || auth.revoked.Load() {
			respond(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
			return
		}
		respond(w, http.StatusOK, map[string]any{
			"access_token":  fmt.Sprintf("refreshed-%d", n),
			"refresh_token": fmt.Sprintf("rotated-%d", n),
			"expires_in":    auth.expiresIn.Load(),
			"token_type":    "Bearer",
		})
	})

	dir := t.TempDir()
	idFile := filepath.Join(dir, "client-id")
	secretFile := filepath.Join(dir, "client-secret")
	require.NoError(t, os.WriteFile(idFile, []byte("id"), 0600))
	require.NoError(t, os.WriteFile(secretFile, []byte("secret"), 0600))
	require.NoError(t, param.Origin_GlobusIssuerURL.Set(srv.URL+"/"))
	require.NoError(t, param.Origin_GlobusClientIDFile.Set(idFile))
	require.NoError(t, param.Origin_GlobusClientSecretFile.Set(secretFile))
	require.NoError(t, param.Origin_GlobusConfigLocation.Set(filepath.Join(dir, "globus")))
	require.NoError(t, param.Origin_StorageType.Set(string(server_structs.OriginStorageGlobus)))

	ResetGlobusOAuthCfg()
	t.Cleanup(ResetGlobusOAuthCfg)
	return auth
}

// A token as the Globus OAuth callback hands it over at activation
func activationToken(access string) *oauth2.Token {
	return &oauth2.Token{AccessToken: access, RefreshToken: "refresh-" + access, Expiry: time.Now().Add(time.Hour)}
}

// Every export of a collection must follow the collection through activation, restart,
// token refresh and loss of its credentials.
func TestGlobusExportsShareCollection(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	setupMockOriginDB(t)
	t.Cleanup(func() { teardownMockOriginDB(t) })
	auth := setupMockGlobusAuth(t)
	t.Cleanup(func() { globusCollections = nil })

	const cid = "3b7e8f2a-collection"
	const server = "https://g-1.data.globus.org"
	exports := []server_utils.OriginExport{
		{FederationPrefix: "/first", StoragePrefix: "/a", GlobusCollectionID: cid, GlobusCollectionName: "First"},
		{FederationPrefix: "/second", StoragePrefix: "/b", GlobusCollectionID: cid},
	}
	requireStatus := func(status globusExportStatus) []globusExport {
		t.Helper()
		got := GetGlobusExportsValues(false)
		require.Len(t, got, 2)
		for i, exp := range got {
			assert.Equal(t, cid, exp.CollectionID)
			assert.Equal(t, exports[i].FederationPrefix, exp.FederationPrefix)
			assert.Equal(t, exports[i].StoragePrefix, exp.StoragePrefix)
			assert.Equal(t, status, exp.Status)
			assert.Equal(t, status == GlobusActivated, isExportActivated(exp.FederationPrefix))
		}
		return got
	}
	// The source the globusv2 backends are handed
	backendTokens := globusCollectionTokens{cid: cid}

	require.NoError(t, InitGlobusBackend(exports))
	requireStatus(GlobusInactive)
	assert.Empty(t, GetGlobusExportsValues(true))
	assert.Empty(t, GetActivatedGlobusCollections())
	require.NoError(t, doGlobusTokenRefresh())
	_, err := backendTokens.Token()
	assert.Error(t, err, "a collection that was never activated has no token")
	assert.Zero(t, auth.requests.Load())

	// Activate
	require.NoError(t, activateGlobusCollection(cid, "Globus Name", server, activationToken("data"), activationToken("transfer")))
	got := requireStatus(GlobusActivated)
	assert.Equal(t, "First", got[0].DisplayName)
	assert.Equal(t, "Globus Name", got[1].DisplayName, "an unnamed export takes the collection's name")
	for _, exp := range got {
		assert.Equal(t, server, exp.HttpsServer)
		contents, err := os.ReadFile(exp.TokenFile)
		require.NoError(t, err)
		assert.Equal(t, "data\n", string(contents))
		contents, err = os.ReadFile(exp.TransferTokenFile)
		require.NoError(t, err)
		assert.Equal(t, "transfer\n", string(contents))
	}
	tok, err := backendTokens.Token()
	require.NoError(t, err)
	assert.Equal(t, "data", tok.AccessToken)
	assert.Error(t, activateGlobusCollection("other", "Other", server, activationToken("data"), activationToken("transfer")))

	// Restart
	require.NoError(t, InitGlobusBackend(exports))
	for _, exp := range requireStatus(GlobusActivated) {
		assert.Equal(t, server, exp.HttpsServer)
		assert.NotEmpty(t, exp.TokenFile)
		assert.NotEmpty(t, exp.TransferTokenFile)
	}
	assert.EqualValues(t, 2, auth.requests.Load(), "each of the collection's two tokens is fetched once")
	collections := GetActivatedGlobusCollections()
	require.Len(t, collections, 1)
	assert.Equal(t, cid, collections[0].CollectionID)
	assert.Equal(t, server, collections[0].HTTPSServer)
	tok, err = collections[0].CollectionTokens.Token()
	require.NoError(t, err)
	assert.Equal(t, "refreshed-1", tok.AccessToken)

	// Fresh tokens are not refreshed
	require.NoError(t, doGlobusTokenRefresh())
	assert.EqualValues(t, 2, auth.requests.Load())

	// Tokens that expire within minutes are refreshed, and the new access token
	// lands in the token file
	auth.expiresIn.Store(120)
	require.NoError(t, InitGlobusBackend(exports))
	assert.EqualValues(t, 4, auth.requests.Load())
	require.NoError(t, doGlobusTokenRefresh())
	assert.EqualValues(t, 6, auth.requests.Load(), "each of the collection's two tokens is refreshed once")
	got = requireStatus(GlobusActivated)
	contents, err := os.ReadFile(got[0].TokenFile)
	require.NoError(t, err)
	assert.Regexp(t, `^refreshed-[56]\n$`, string(contents))

	// The backends and the periodic refresh share one source per token, so
	// however they interleave, no refresh token is redeemed twice.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := backendTokens.Token()
			assert.NoError(t, err)
		}()
	}
	assert.NoError(t, doGlobusTokenRefresh())
	wg.Wait()
	assert.EqualValues(t, 6+8+2, auth.requests.Load())
	requireStatus(GlobusActivated)

	// Lose the credentials: the backends get no token
	auth.revoked.Store(true)
	require.Error(t, doGlobusTokenRefresh())
	requireStatus(GlobusInactive)
	_, err = backendTokens.Token()
	assert.Error(t, err)

	// Once inactive, the refresher leaves the collection alone
	requests := auth.requests.Load()
	require.NoError(t, doGlobusTokenRefresh())
	assert.Equal(t, requests, auth.requests.Load())
}

// Each start redeems the collection's saved refresh tokens.  When the server
// rotates them, the new ones must be saved, or the next start presents used
// tokens and the collection loses its activation.
func TestGlobusCollectionSurvivesRestartsWithRotatingRefreshTokens(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	setupMockOriginDB(t)
	t.Cleanup(func() { teardownMockOriginDB(t) })
	auth := setupMockGlobusAuth(t)
	t.Cleanup(func() { globusCollections = nil })

	const cid = "5c1d-collection"
	exports := []server_utils.OriginExport{{FederationPrefix: "/data", StoragePrefix: "/a", GlobusCollectionID: cid}}
	require.NoError(t, InitGlobusBackend(exports))
	require.NoError(t, activateGlobusCollection(cid, "Name", "https://g-1.data.globus.org", activationToken("data"), activationToken("transfer")))

	// Short-lived tokens, so the periodic refresh below redeems the latest
	// refresh tokens too.
	auth.expiresIn.Store(120)
	for restart := 1; restart <= 3; restart++ {
		require.NoError(t, InitGlobusBackend(exports))
		assert.True(t, isExportActivated("/data"), "restart %d", restart)
	}
	assert.EqualValues(t, 6, auth.requests.Load(), "each start redeems each of the two refresh tokens once")

	require.NoError(t, doGlobusTokenRefresh())
	assert.EqualValues(t, 8, auth.requests.Load())
	assert.True(t, isExportActivated("/data"))
}
