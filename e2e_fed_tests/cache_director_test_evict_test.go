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
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

// TestV2CacheEvictsDirectorTestFile drives the request the director makes of a
// cache after each successful health test: evict the test file it no longer
// needs.  The V2 cache answered every one with a 500, because the handler
// still called the XRootD cache's evict plugin.
func TestV2CacheEvictsDirectorTestFile(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	require.NoError(t, param.Cache_EnableV2.Set(true))
	ft := fed_test_utils.NewFedTest(t, persistentCacheConfig)

	cacheURL := param.Server_ExternalWebUrl.GetString()
	httpClient := config.GetClient()

	now := time.Now().UTC()
	testFile := path.Join(server_utils.MonitoringBaseNs, server_utils.DirectorTestDir,
		"director.example.com", now.Format("2006-01-02"),
		server_utils.DirectorTest.String()+"-"+now.Format(time.RFC3339)+".txt")

	// Have the cache fetch the test file from the director, as a health test does.
	getURL, err := url.JoinPath(param.Cache_Url.GetString(), testFile)
	require.NoError(t, err)
	getReq, err := http.NewRequestWithContext(ft.Ctx, http.MethodGet, getURL, nil)
	require.NoError(t, err)
	getResp, err := httpClient.Do(getReq)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, getResp.Body)
	getResp.Body.Close()
	require.Equal(t, http.StatusOK, getResp.StatusCode, "the cache should serve the director's test file")

	// cachedStatus asks the cache whether it holds the test file, without
	// letting it go to the origin: 200 if it does, 504 if it does not.
	cachedStatus := func(t *testing.T) int {
		req, err := http.NewRequestWithContext(ft.Ctx, http.MethodHead, getURL, nil)
		require.NoError(t, err)
		req.Header.Set("Cache-Control", "only-if-cached")
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	require.Equal(t, http.StatusOK, cachedStatus(t), "the cache should hold the test file after serving it")

	// The director's credential, minted as director/cache_monitor.go does.
	fedInfo, err := config.GetFederation(ft.Ctx)
	require.NoError(t, err)
	tokCfg := token.NewWLCGToken()
	tokCfg.Lifetime = time.Minute
	tokCfg.Issuer = fedInfo.DiscoveryEndpoint
	tokCfg.AddAudiences(cacheURL)
	tokCfg.Subject = "director"
	tokCfg.AddScopes(token_scopes.Pelican_DirectorTestReport)
	tok, err := tokCfg.CreateToken()
	require.NoError(t, err)

	evict := func(t *testing.T, filePath string) int {
		body, err := json.Marshal(map[string]string{"path": filePath})
		require.NoError(t, err)
		evictURL, err := url.JoinPath(cacheURL, "/api/v1.0/cache/evictTestFile")
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(ft.Ctx, http.MethodPost, evictURL, bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(resp.Body)
		t.Logf("evictTestFile(%s) -> %d %s", filePath, resp.StatusCode, respBody)
		return resp.StatusCode
	}

	require.Equal(t, http.StatusOK, evict(t, testFile), "the director's eviction request should succeed")
	assert.Equal(t, http.StatusGatewayTimeout, cachedStatus(t), "the test file should be gone from the cache")
	// A second request finds nothing left to evict, which is not an error.
	assert.Equal(t, http.StatusOK, evict(t, testFile))
}
