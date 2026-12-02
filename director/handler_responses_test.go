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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/server_structs"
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

// An ad whose broker URL does not parse must be rejected with 400 alone. The
// handler used to carry on past the error and dereference the nil URL; the
// panic unwound through the handler chain and Gin's recovery tried to send a
// 500 on top of the 400 already sent.
func TestFinishRegisterServeAdRejectsBadBrokerURL(t *testing.T) {
	setGinTestMode()
	t.Cleanup(test_utils.SetupTestLogging(t))
	serverAds.DeleteAll()
	t.Cleanup(serverAds.DeleteAll)

	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		cancel()
		require.NoError(t, egrp.Wait())
	})

	for _, sType := range []server_structs.ServerType{server_structs.OriginType, server_structs.CacheType} {
		t.Run(sType.String(), func(t *testing.T) {
			ad := server_structs.OriginAdvertise{
				ServerBaseAd: server_structs.ServerBaseAd{Name: "bad-broker-server"},
				DataURL:      "https://bad-broker-server.example.com:8443",
				BrokerURL:    "https://[::1",
			}
			router := gin.New()
			// Recovery, as on the real engine, turns a panic into a 500.
			router.Use(test_utils.FailOnSecondResponse(t), gin.Recovery())
			router.POST("/register", func(gctx *gin.Context) {
				finishRegisterServeAd(ctx, gctx, &ad, sType)
			})

			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/register", nil))

			requireSimpleResp(t, w, http.StatusBadRequest, server_structs.RespFailed,
				"Invalid "+sType.String()+" registration. BrokerURL https://[::1 is not a valid URL")
			assert.Empty(t, getServerAdsSnapshot(), "an ad with an invalid broker URL must not be recorded")
		})
	}
}
