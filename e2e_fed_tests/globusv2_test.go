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

package fed_tests

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/origin"
	"github.com/pelicanplatform/pelican/origin_serve"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

const testCollectionID = "e2e-test-collection-00000001"

// ---------------------------------------------------------------------------
// Mock Globus servers
// ---------------------------------------------------------------------------

// mockGlobusOIDC serves the OIDC discovery document.
// GET /.well-known/openid-configuration → returns token_endpoint, etc.
func mockGlobusOIDC(tokenEndpointURL string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		resp := map[string]interface{}{
			"issuer":                        "https://mock-globus-auth.test/",
			"authorization_endpoint":        "https://mock-globus-auth.test/v2/oauth2/authorize",
			"token_endpoint":                tokenEndpointURL,
			"device_authorization_endpoint": "https://mock-globus-auth.test/v2/oauth2/device/authorize",
			"scopes_supported":              []string{"openid", "email", "profile"},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
}

// mockGlobusAuth stands in for Globus Auth and for the collection's HTTPS
// server, enforcing what the real services enforce:
//   - the collection accepts only access tokens issued for it -- a transfer
//     token, or no token, is refused;
//   - each refresh token works once and is replaced by a new one, so two
//     refreshers redeeming the same token get invalid_grant.
type mockGlobusAuth struct {
	mu               sync.Mutex
	collectionTokens []string // collection access tokens issued, oldest first
	accepted         map[string]bool
	redeemed         map[string]bool
	lastAuth         string // Authorization header of the latest accepted request
	refreshCount     atomic.Int64
	rejectedRefresh  atomic.Int64
	issued           int
}

func newMockGlobusAuth() *mockGlobusAuth {
	return &mockGlobusAuth{accepted: map[string]bool{}, redeemed: map[string]bool{}}
}

func (m *mockGlobusAuth) lastUsed() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastAuth
}

func (m *mockGlobusAuth) issuedCollectionTokens() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.collectionTokens...)
}

// requireCollectionToken wraps the collection's HTTPS server so that it serves
// only requests that carry an access token issued for the collection.
func (m *mockGlobusAuth) requireCollectionToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		m.mu.Lock()
		ok := strings.HasPrefix(auth, "Bearer ") && m.accepted[strings.TrimPrefix(auth, "Bearer ")]
		if ok {
			m.lastAuth = auth
		}
		m.mu.Unlock()
		if !ok {
			http.Error(w, "a collection access token is required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// tokenEndpoint serves POST /v2/oauth2/token for refresh_token grants.  A
// collection refresh token yields a collection access token, which the
// collection then accepts; a transfer refresh token yields a transfer token.
// The access tokens expire within the origin's 10-minute refresh window, so
// every periodic refresh redeems the refresh tokens again.
func (m *mockGlobusAuth) tokenEndpoint() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v2/oauth2/token" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.FormValue("grant_type") != "refresh_token" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unsupported_grant_type"})
			return
		}
		m.refreshCount.Add(1)
		old := r.FormValue("refresh_token")
		kind := "transfer"
		if strings.HasPrefix(old, "mock-collection-") {
			kind = "collection"
		}

		m.mu.Lock()
		if m.redeemed[old] {
			m.mu.Unlock()
			m.rejectedRefresh.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		m.redeemed[old] = true
		m.issued++
		access := fmt.Sprintf("mock-%s-access-token-%d", kind, m.issued)
		if kind == "collection" {
			m.accepted[access] = true
			m.collectionTokens = append(m.collectionTokens, access)
		}
		m.mu.Unlock()

		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"access_token":  access,
			"refresh_token": fmt.Sprintf("mock-%s-refresh-token-%d", kind, m.issued),
			"expires_in":    300,
			"token_type":    "Bearer",
		})
	})
}

// mockGlobusTransferAPI serves the Globus Transfer API.
// GET /v0.10/endpoint/{cid} → returns collection HTTPS URL.
func mockGlobusTransferAPI(httpsServerURL string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := "/v0.10/endpoint/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		resp := map[string]interface{}{
			"DATA_TYPE":    "endpoint",
			"id":           strings.TrimPrefix(r.URL.Path, prefix),
			"display_name": "Mock Test Collection",
			"https_server": httpsServerURL,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
}

// startMockGlobusServers starts all mock Globus services and returns:
//   - oidcURL: the base URL for OIDC discovery
//   - transferAPIBaseURL: the Transfer API base URL (with trailing slash)
func startMockGlobusServers(t *testing.T, webdavURL string, auth *mockGlobusAuth) (oidcURL, transferAPIBaseURL string) {
	t.Helper()

	// Token server
	tokenSrv := httptest.NewServer(auth.tokenEndpoint())
	t.Cleanup(tokenSrv.Close)
	tokenURL := tokenSrv.URL + "/v2/oauth2/token"

	// OIDC discovery server
	oidcSrv := httptest.NewServer(mockGlobusOIDC(tokenURL))
	t.Cleanup(oidcSrv.Close)
	oidcURL = oidcSrv.URL + "/"

	// Transfer API server
	transferSrv := httptest.NewServer(mockGlobusTransferAPI(webdavURL))
	t.Cleanup(transferSrv.Close)
	transferAPIBaseURL = transferSrv.URL + "/v0.10/"

	return
}

// seedActivatedGlobusCollection stores a collection in the origin's database
// the way activating it in the web UI does, so the origin starts with the
// collection activated: it redeems the stored refresh tokens, activates the
// collection's exports and keeps the tokens refreshed, as in production.
func seedActivatedGlobusCollection(t *testing.T, collectionID, name, httpsServer string) {
	t.Helper()
	require.NoError(t, database.InitServerDatabase(server_structs.OriginType))
	collectionRefresh, err := config.EncryptString("mock-collection-refresh-token-0")
	require.NoError(t, err)
	transferRefresh, err := config.EncryptString("mock-transfer-refresh-token-0")
	require.NoError(t, err)
	require.NoError(t, database.ServerDatabase.Create(&origin.GlobusCollection{
		UUID:                 collectionID,
		Name:                 name,
		ServerURL:            httpsServer,
		RefreshToken:         collectionRefresh,
		TransferRefreshToken: transferRefresh,
	}).Error)
}

// globusv2OriginConfig returns a YAML origin config for the Globus v2 E2E test.
func globusv2OriginConfig(collectionID, collectionName string) string {
	return fmt.Sprintf(`
Origin:
  StorageType: globusv2
  Exports:
    - FederationPrefix: /test
      StoragePrefix: "/"
      GlobusCollectionID: "%s"
      GlobusCollectionName: "%s"
      Capabilities: ["PublicReads", "Writes", "Listings"]
Director:
  MinStatResponse: 1
  MaxStatResponse: 1
`, collectionID, collectionName)
}

// getGlobusv2Token creates a federation token for the test.
func getGlobusv2Token(t *testing.T) string {
	t.Helper()
	issuer, err := config.GetServerIssuerURL()
	require.NoError(t, err)

	tokenConfig := token.NewWLCGToken()
	tokenConfig.Lifetime = time.Minute
	tokenConfig.Issuer = issuer
	tokenConfig.Subject = "origin"
	tokenConfig.AddAudienceAny()

	readScope, err := token_scopes.Wlcg_Storage_Read.Path("/")
	require.NoError(t, err)
	createScope, err := token_scopes.Wlcg_Storage_Create.Path("/")
	require.NoError(t, err)
	modScope, err := token_scopes.Wlcg_Storage_Modify.Path("/")
	require.NoError(t, err)
	tokenConfig.AddScopes(readScope, createScope, modScope)

	tkn, err := tokenConfig.CreateToken()
	require.NoError(t, err)
	return tkn
}

// ---------------------------------------------------------------------------
// TestGlobusv2Origin — E2E test with mocked Globus API
// ---------------------------------------------------------------------------

func TestGlobusv2Origin(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	// Reset the Globus OAuth config singleton so it can pick up our mock endpoints
	origin.ResetGlobusOAuthCfg()
	t.Cleanup(origin.ResetGlobusOAuthCfg)

	// Start a WebDAV server as the "Globus collection HTTPS endpoint".
	// This is what the real Globus HTTPS endpoint exposes: a WebDAV-capable
	// HTTP server that accepts GET, PUT, MKCOL, PROPFIND, etc.
	// Like a real collection, it refuses requests without a collection token.
	webdavRoot := t.TempDir()
	auth := newMockGlobusAuth()
	webdavSrv := httptest.NewServer(auth.requireCollectionToken(&webdav.Handler{
		FileSystem: webdav.Dir(webdavRoot),
		LockSystem: webdav.NewMemLS(),
	}))
	t.Cleanup(webdavSrv.Close)
	webdavURL := webdavSrv.URL

	// Start mock Globus API servers
	oidcURL, transferAPIBaseURL := startMockGlobusServers(t, webdavURL, auth)

	// Create Globus client credential files
	tmpDir := t.TempDir()
	clientIDFile := filepath.Join(tmpDir, "globus-client-id")
	clientSecretFile := filepath.Join(tmpDir, "globus-client-secret")
	require.NoError(t, os.WriteFile(clientIDFile, []byte("test-globus-client-id"), 0600))
	require.NoError(t, os.WriteFile(clientSecretFile, []byte("test-globus-client-secret"), 0600))

	// Configure Globus hidden params to point at mock servers
	require.NoError(t, param.Set(param.Origin_GlobusIssuerURL, oidcURL))
	require.NoError(t, param.Set(param.Origin_GlobusTransferAPIBaseUrl, transferAPIBaseURL))
	require.NoError(t, param.Set(param.Origin_GlobusClientIDFile, clientIDFile))
	require.NoError(t, param.Set(param.Origin_GlobusClientSecretFile, clientSecretFile))
	// Set a short refresh interval so we can verify token refresh in the test
	require.NoError(t, param.Set(param.Origin_Globusv2TokenRefreshInterval, "2s"))

	originConfig := globusv2OriginConfig(testCollectionID, "Mock Test Collection")

	// The collection was activated before this start; the origin restores it
	// from the database.
	ft := fed_test_utils.NewFedTest(t, originConfig, func(string) {
		seedActivatedGlobusCollection(t, testCollectionID, "Mock Test Collection", webdavURL)
	})
	require.NotNil(t, ft)
	require.Greater(t, len(ft.Exports), 0)

	gb, ok := origin_serve.GetGlobusBackends()[testCollectionID]
	require.True(t, ok, "Globus backend for %s should exist", testCollectionID)
	require.True(t, gb.IsActivated(), "the origin should activate the collection it restored")
	startupTokens := auth.issuedCollectionTokens()
	require.NotEmpty(t, startupTokens, "the origin should redeem the stored refresh token at startup")

	// NewFedTest overrides StoragePrefix to a random temp path.
	storagePrefix := ft.Exports[0].StoragePrefix

	// Create the directory structure that the WebDAV server needs.
	// The origin will send requests to <webdavURL>/<storagePrefix>/...; the
	// WebDAV server maps that to <webdavRoot>/<storagePrefix>/...
	webdavDataDir := filepath.Join(webdavRoot, storagePrefix)
	require.NoError(t, os.MkdirAll(webdavDataDir, 0755))

	// Copy the hello_world.txt that NewFedTest created
	hwSrc := filepath.Join(storagePrefix, "hello_world.txt")
	hwDst := filepath.Join(webdavDataDir, "hello_world.txt")
	if data, err := os.ReadFile(hwSrc); err == nil {
		require.NoError(t, os.WriteFile(hwDst, data, 0644))
	}

	testToken := getGlobusv2Token(t)
	localTmpDir := t.TempDir()

	t.Run("UploadAndDownload", func(t *testing.T) {
		testContent := "Hello from the Globus v2 E2E federation test!"
		localFile := filepath.Join(localTmpDir, "globus_test.txt")
		require.NoError(t, os.WriteFile(localFile, []byte(testContent), 0644))

		uploadURL := fmt.Sprintf("pelican://%s:%d/test/globus_test.txt",
			param.Server_Hostname.GetString(), param.Server_WebPort.GetInt())

		uploadResults, err := client.DoPut(ft.Ctx, localFile, uploadURL, false, client.WithToken(testToken))
		require.NoError(t, err)
		require.NotEmpty(t, uploadResults)
		assert.Greater(t, uploadResults[0].TransferredBytes, int64(0))

		downloadFile := filepath.Join(localTmpDir, "downloaded.txt")
		downloadResults, err := client.DoGet(ft.Ctx, uploadURL, downloadFile, false, client.WithToken(testToken))
		require.NoError(t, err)
		require.NotEmpty(t, downloadResults)

		got, err := os.ReadFile(downloadFile)
		require.NoError(t, err)
		assert.Equal(t, testContent, string(got))
	})

	t.Run("RecursiveUploadDownload", func(t *testing.T) {
		sourceDir := t.TempDir()
		sourceSubdir := filepath.Join(sourceDir, "subdir")
		sourceDeepdir := filepath.Join(sourceSubdir, "deepdir")
		require.NoError(t, os.MkdirAll(sourceDeepdir, 0755))

		require.NoError(t, os.WriteFile(filepath.Join(sourceDir, "file1.txt"), []byte("globus-content1"), 0644))
		require.NoError(t, os.WriteFile(filepath.Join(sourceDir, "file2.txt"), []byte("globus-content2"), 0644))
		require.NoError(t, os.WriteFile(filepath.Join(sourceSubdir, "file3.txt"), []byte("globus-content3"), 0644))
		require.NoError(t, os.WriteFile(filepath.Join(sourceDeepdir, "file4.txt"), []byte("globus-content4"), 0644))

		uploadURL := fmt.Sprintf("pelican://%s:%d/test/recursive/",
			param.Server_Hostname.GetString(), param.Server_WebPort.GetInt())

		_, err := client.DoPut(ft.Ctx, sourceDir, uploadURL, true, client.WithToken(testToken))
		require.NoError(t, err, "recursive upload should succeed")

		downloadDir := t.TempDir()
		_, err = client.DoGet(ft.Ctx, uploadURL, downloadDir, true, client.WithToken(testToken))
		require.NoError(t, err, "recursive download should succeed")

		testCases := []struct {
			relativePath    string
			expectedContent string
		}{
			{"file1.txt", "globus-content1"},
			{"file2.txt", "globus-content2"},
			{filepath.Join("subdir", "file3.txt"), "globus-content3"},
			{filepath.Join("subdir", "deepdir", "file4.txt"), "globus-content4"},
		}
		for _, tc := range testCases {
			downloadedPath := filepath.Join(downloadDir, tc.relativePath)
			content, err := os.ReadFile(downloadedPath)
			require.NoError(t, err, "should be able to read %s", tc.relativePath)
			assert.Equal(t, tc.expectedContent, string(content), "content of %s should match", tc.relativePath)
		}
	})

	t.Run("Listing", func(t *testing.T) {
		files := []string{"list_a.txt", "list_b.txt", "list_c.txt"}
		for _, name := range files {
			localFile := filepath.Join(localTmpDir, name)
			require.NoError(t, os.WriteFile(localFile, []byte("globus-list-"+name), 0644))

			uploadURL := fmt.Sprintf("pelican://%s:%d/test/%s",
				param.Server_Hostname.GetString(), param.Server_WebPort.GetInt(), name)
			_, err := client.DoPut(ft.Ctx, localFile, uploadURL, false, client.WithToken(testToken))
			require.NoError(t, err, "failed to upload %s", name)
		}

		listURL := fmt.Sprintf("pelican://%s:%d/test/",
			param.Server_Hostname.GetString(), param.Server_WebPort.GetInt())
		entries, err := client.DoList(ft.Ctx, listURL, client.WithToken(testToken))
		require.NoError(t, err)
		require.NotEmpty(t, entries)

		nameSet := make(map[string]bool)
		for _, e := range entries {
			nameSet[e.Name] = true
		}
		for _, name := range files {
			found := false
			for key := range nameSet {
				if strings.Contains(key, name) {
					found = true
					break
				}
			}
			assert.True(t, found, "listing should contain %s", name)
		}
	})

	t.Run("TokenRefresh", func(t *testing.T) {
		// The tokens expire within the refresh window, so they are redeemed
		// again: by the periodic refresh (every 2s), and by the backend's
		// token source whenever a request needs a token.
		require.Eventually(t, func() bool {
			return len(auth.issuedCollectionTokens()) > len(startupTokens)
		}, 10*time.Second, 100*time.Millisecond, "expected the origin to refresh the collection token")
		t.Logf("Globus token requests so far: %d", auth.refreshCount.Load())

		// One component owns the collection's tokens: no refresh token was
		// redeemed twice, so the collection is still activated.
		assert.Zero(t, auth.rejectedRefresh.Load(), "a refresh token was redeemed more than once")
		assert.True(t, gb.IsActivated(), "backend should remain activated after token refresh")

		// Verify file operations still work after token refresh
		testContent := "post-refresh content"
		localFile := filepath.Join(localTmpDir, "post_refresh.txt")
		require.NoError(t, os.WriteFile(localFile, []byte(testContent), 0644))

		uploadURL := fmt.Sprintf("pelican://%s:%d/test/post_refresh.txt",
			param.Server_Hostname.GetString(), param.Server_WebPort.GetInt())
		_, err := client.DoPut(ft.Ctx, localFile, uploadURL, false, client.WithToken(testToken))
		require.NoError(t, err, "upload should succeed after token refresh")
		// The upload used a refreshed collection token, not the one the
		// collection was activated with at startup.
		used := strings.TrimPrefix(auth.lastUsed(), "Bearer ")
		assert.Contains(t, auth.issuedCollectionTokens(), used)
		assert.NotContains(t, startupTokens, used, "the collection should have seen a refreshed token")

		downloadFile := filepath.Join(localTmpDir, "post_refresh_download.txt")
		_, err = client.DoGet(ft.Ctx, uploadURL, downloadFile, false, client.WithToken(testToken))
		require.NoError(t, err, "download should succeed after token refresh")

		got, err := os.ReadFile(downloadFile)
		require.NoError(t, err)
		assert.Equal(t, testContent, string(got))
	})
}
