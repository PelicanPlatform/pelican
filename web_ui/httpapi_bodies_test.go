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

package web_ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/server_structs"
)

// The structs below replaced gin.H maps. encoding/json sorts map keys, so
// each struct must declare its fields in that order to keep the response
// bytes unchanged.
func TestResponseStructsMatchReplacedMaps(t *testing.T) {
	marshal := func(v any) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		return string(b)
	}

	t.Run("login without nextUrl", func(t *testing.T) {
		want := marshal(gin.H{"status": server_structs.RespOK, "msg": "success"})
		assert.Equal(t, `{"msg":"success","status":"success"}`, want)
		assert.Equal(t, want, marshal(LoginResponse{Status: server_structs.RespOK, Msg: "success"}))
	})

	t.Run("login with nextUrl", func(t *testing.T) {
		want := marshal(gin.H{"status": server_structs.RespOK, "msg": "success", "nextUrl": "/view/<x>?a=1&b=2"})
		assert.Equal(t, want, marshal(LoginResponse{Status: server_structs.RespOK, Msg: "success", NextURL: "/view/<x>?a=1&b=2"}))
	})

	t.Run("loginInitialized", func(t *testing.T) {
		for _, initialized := range []bool{false, true} {
			assert.Equal(t, marshal(gin.H{"initialized": initialized}), marshal(LoginInitializedResponse{Initialized: initialized}))
		}
	})

	t.Run("createApiToken", func(t *testing.T) {
		assert.Equal(t, marshal(gin.H{"token": "abc.def"}), marshal(CreateApiTokenResponse{Token: "abc.def"}))
	})
}

func TestLoginInitializedResponseBytes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prev := authDB.Load()
	authDB.Store(nil)
	t.Cleanup(func() { authDB.Store(prev) })

	engine := gin.New()
	loginInitializedRoute.Mount(engine, loginInitializedHandler)

	w := httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1.0/auth/loginInitialized", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "application/json; charset=utf-8", w.Header().Get("Content-Type"))
	assert.Equal(t, `{"initialized":false}`, w.Body.String())
}
