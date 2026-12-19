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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// Point the Globus OAuth client at a mock of Globus Auth. Returns the number of
// token requests it has served.
func setupMockGlobusAuth(t *testing.T) *atomic.Int64 {
	tokenRequests := &atomic.Int64{}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	respond := func(w http.ResponseWriter, body map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, map[string]any{
			"issuer":                        srv.URL,
			"authorization_endpoint":        srv.URL + "/authorize",
			"token_endpoint":                srv.URL + "/token",
			"device_authorization_endpoint": srv.URL + "/device",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		tokenRequests.Add(1)
		respond(w, map[string]any{
			"access_token":  "refreshed-token",
			"refresh_token": "refresh-token",
			"expires_in":    3600,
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
	return tokenRequests
}

// Every export of a collection must follow the collection through activation, restart,
// token refresh and loss of its credentials.
func TestGlobusExportsShareCollection(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	setupMockOriginDB(t)
	t.Cleanup(func() { teardownMockOriginDB(t) })
	tokenRequests := setupMockGlobusAuth(t)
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

	require.NoError(t, InitGlobusBackend(exports))
	requireStatus(GlobusInactive)
	assert.Empty(t, GetGlobusExportsValues(true))

	// Activate
	tok := func(access string) *oauth2.Token {
		return &oauth2.Token{AccessToken: access, RefreshToken: "refresh-token", Expiry: time.Now().Add(time.Hour)}
	}
	require.NoError(t, activateGlobusCollection(cid, "Globus Name", server, tok("data"), tok("transfer")))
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
	assert.Error(t, activateGlobusCollection("other", "Other", server, tok("data"), tok("transfer")))

	// Restart
	require.NoError(t, InitGlobusBackend(exports))
	for _, exp := range requireStatus(GlobusActivated) {
		assert.Equal(t, server, exp.HttpsServer)
		assert.NotEmpty(t, exp.TokenFile)
		assert.NotEmpty(t, exp.TransferTokenFile)
	}
	assert.EqualValues(t, 2, tokenRequests.Load(), "each of the collection's two tokens is fetched once")
	collections, err := GetActivatedGlobusCollections()
	require.NoError(t, err)
	require.Len(t, collections, 1)
	assert.Equal(t, cid, collections[0].CollectionID)

	// Refresh
	globusCollections[cid].Token.Expiry = time.Now()
	globusCollections[cid].TransferToken.Expiry = time.Now()
	require.NoError(t, doGlobusTokenRefresh())
	assert.EqualValues(t, 4, tokenRequests.Load(), "each of the collection's two tokens is refreshed once")
	requireStatus(GlobusActivated)

	// Lose the credentials
	globusCollections[cid].Token = nil
	require.Error(t, doGlobusTokenRefresh())
	requireStatus(GlobusInactive)
}
