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

package director

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

// Tests in this file check that director handlers send exactly one response,
// the first one they start, on paths that used to write a second.

// requireSimpleResp asserts that w holds exactly one SimpleApiResp body with
// the given status code and contents.
func requireSimpleResp(t *testing.T, w *httptest.ResponseRecorder, code int, status server_structs.SimpleRespStatus, msg string) {
	t.Helper()
	assert.Equal(t, code, w.Code)
	want, err := json.Marshal(server_structs.SimpleApiResp{Status: status, Msg: msg})
	require.NoError(t, err)
	assert.Equal(t, string(want), w.Body.String())
}

func TestBuildServerAd(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		ad := server_structs.OriginAdvertise{
			ServerBaseAd: server_structs.ServerBaseAd{Name: "good-server"},
			DataURL:      "https://good-server.example.com:8443",
			WebURL:       "https://good-server.example.com:8444",
			BrokerURL:    "https://broker.example.com",
			StorageType:  server_structs.OriginStorageS3,
		}
		sAd, err := buildServerAd(&ad, server_structs.OriginType)
		require.NoError(t, err)
		assert.Equal(t, "good-server", sAd.Name)
		assert.Equal(t, "good-server.example.com:8443", sAd.URL.Host)
		assert.Equal(t, "good-server.example.com:8444", sAd.WebURL.Host)
		assert.Equal(t, "broker.example.com", sAd.BrokerURL.Host)
		assert.Equal(t, server_structs.OriginType.String(), sAd.Type)
		assert.True(t, sAd.DisableDirectorTest, "a non-POSIX origin cannot run the director test")
		assert.False(t, ad.DisableDirectorTest, "buildServerAd must not modify the advertisement")
	})

	invalid := []struct {
		name string
		ad   server_structs.OriginAdvertise
		msg  string
	}{
		{"data URL", server_structs.OriginAdvertise{DataURL: "://no-scheme"},
			"Invalid Cache registration. Cache.URL ://no-scheme is not a valid URL"},
		{"web URL", server_structs.OriginAdvertise{DataURL: "https://a.example.com", WebURL: "://no-scheme"},
			"Invalid Server.ExternalWebUrl registration. Cache ://no-scheme is not a valid URL"},
		// The handlers used to carry on past this error and dereference the
		// nil broker URL.
		{"broker URL", server_structs.OriginAdvertise{DataURL: "https://a.example.com", BrokerURL: "https://[::1"},
			"Invalid Cache registration. BrokerURL https://[::1 is not a valid URL"},
	}
	for _, tc := range invalid {
		t.Run("invalid "+tc.name, func(t *testing.T) {
			_, err := buildServerAd(&tc.ad, server_structs.CacheType)
			require.Error(t, err)
			assert.Equal(t, tc.msg, err.Error())
		})
	}
}

// A forwarded origin/cache ad gets one answer: "Ad OK" when it is recorded,
// or a 400 when it is invalid, in which case it is not recorded.
func TestForwardedServiceAdSendsOneResponse(t *testing.T) {
	setGinTestMode()
	t.Cleanup(test_utils.SetupTestLogging(t))
	serverAds.DeleteAll()
	t.Cleanup(serverAds.DeleteAll)
	// A recorded ad is forwarded to peer directors, which needs this
	// director's name. ResetState clears the peers, so nothing is sent.
	ResetState()
	t.Cleanup(ResetState)
	setupForwardingState(t)
	directorName = "test-director"

	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		require.NoError(t, egrp.Wait())
	})

	router := gin.New()
	// Recovery, as on the real engine, turns a panic into a 500.
	router.Use(test_utils.FailOnSecondResponse(t), gin.Recovery())
	router.POST("/registerDirector", func(gctx *gin.Context) { handleForwardedAd(ctx, egrp, gctx) })

	post := func(t *testing.T, ad server_structs.OriginAdvertise) *httptest.ResponseRecorder {
		body, err := json.Marshal(forwardAd{AdType: server_structs.OriginType.String(), ServiceAd: &ad})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/registerDirector", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	t.Run("invalid-data-url", func(t *testing.T) {
		w := post(t, server_structs.OriginAdvertise{
			ServerBaseAd: server_structs.ServerBaseAd{Name: "forwarded-origin"},
			DataURL:      "://no-scheme",
		})
		requireSimpleResp(t, w, http.StatusBadRequest, server_structs.RespFailed,
			"Invalid Origin registration. Origin.URL ://no-scheme is not a valid URL")
		assert.Empty(t, getServerAdsSnapshot())
	})

	t.Run("invalid-broker-url", func(t *testing.T) {
		w := post(t, server_structs.OriginAdvertise{
			ServerBaseAd: server_structs.ServerBaseAd{Name: "forwarded-origin"},
			DataURL:      "https://forwarded-origin.example.com:8443",
			BrokerURL:    "https://[::1",
		})
		requireSimpleResp(t, w, http.StatusBadRequest, server_structs.RespFailed,
			"Invalid Origin registration. BrokerURL https://[::1 is not a valid URL")
		assert.Empty(t, getServerAdsSnapshot())
	})

	t.Run("valid-ad", func(t *testing.T) {
		w := post(t, server_structs.OriginAdvertise{
			ServerBaseAd: server_structs.ServerBaseAd{Name: "forwarded-origin"},
			DataURL:      "https://forwarded-origin.example.com:8443",
			WebURL:       "https://forwarded-origin.example.com:8444",
		})
		requireSimpleResp(t, w, http.StatusOK, server_structs.RespOK, "Ad OK")
		assert.Len(t, getServerAdsSnapshot(), 1)
	})
}

// A request for a configured origin/cache response hostname is answered by
// checkHostnameRedirects; ShortcutMiddleware must not go on to answer it again,
// as it did for a directread request by redirecting to an origin a second time.
func TestShortcutMiddlewareHostnameRedirectSendsOneResponse(t *testing.T) {
	setGinTestMode()
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	serverAds.DeleteAll()
	t.Cleanup(serverAds.DeleteAll)

	origStartup := startupTime
	t.Cleanup(func() { SetStartupTime(origStartup) })
	SetStartupTime(time.Now().Add(-time.Hour))

	require.NoError(t, param.Director_OriginResponseHostnames.Set([]string{"origin-hostname.com"}))
	require.NoError(t, param.Director_CacheResponseHostnames.Set([]string{"cache-hostname.com"}))

	const requestId = "11111111-2222-3333-4444-555555555555"
	for _, host := range []string{"origin-hostname.com", "cache-hostname.com"} {
		t.Run(host, func(t *testing.T) {
			router := gin.New()
			router.Use(test_utils.FailOnSecondResponse(t), ShortcutMiddleware("cache"))

			req := httptest.NewRequest(http.MethodGet, "/foo/bar?"+pelican_url.QueryDirectRead, nil)
			req.Header.Set("X-Forwarded-Host", host)
			req.Header.Set("X-Pelican-JobId", requestId)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			requireSimpleResp(t, w, http.StatusNotFound, server_structs.RespFailed,
				"No sources found for the requested path: no origins found for the requested namespace '/foo/bar': Request ID: "+requestId)
		})
	}
}
