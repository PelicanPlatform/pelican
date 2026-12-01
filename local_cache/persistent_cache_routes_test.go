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

package local_cache

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPurgeToTargetResponseBytes checks that the struct that replaced the
// purge_to_target gin.H response serializes to the same bytes.
func TestPurgeToTargetResponseBytes(t *testing.T) {
	var freedBytes uint64 = 12345
	var freedObjects int64 = 7
	want, err := json.Marshal(gin.H{
		"status":          "ok",
		"freed_bytes":     freedBytes,
		"evicted_objects": freedObjects,
	})
	require.NoError(t, err)
	got, err := json.Marshal(PurgeToTargetResponse{Status: "ok", FreedBytes: freedBytes, EvictedObjects: freedObjects})
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got))
	assert.Equal(t, `{"evicted_objects":7,"freed_bytes":12345,"status":"ok"}`, string(got))
}

// TestIntrospectErrorBody checks the introspection API's {"error": ...}
// error body through a mounted route.
func TestIntrospectErrorBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	pc := &PersistentCache{}
	localCacheIntrospectEtagsRoute.Mount(engine, pc.introspectEtagsHandler)
	localCacheIntrospectChaosRoute.Mount(engine, pc.introspectChaosHandler)

	w := httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1.0/cache/introspect/etags", nil))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, "application/json; charset=utf-8", w.Header().Get("Content-Type"))
	assert.Equal(t, `{"error":"url query parameter is required"}`, w.Body.String())

	w = httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1.0/cache/introspect/chaos?url=pelican://example.com/x&op=bogus", nil))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, `{"error":"op must be 'corrupt' or 'truncate'"}`, w.Body.String())
}
