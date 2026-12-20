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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/origin_archive"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
)

// The archive's administrative API sits in the origin web UI's API group, so
// Server.WebReadOnly stops administrators from changing stage requests, as it
// stops every other change made through the web UI.
func TestOriginWebUIReadOnlyCoversArchiveAdmin(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	require.NoError(t, RegisterOriginWebAPI(WebUIRouterGroup(engine.Group("/api/v1.0")), nil))

	adminAPI := "/api/v1.0/origin_ui" + origin_archive.AdminPath
	changes := []struct{ method, path string }{
		{http.MethodPost, adminAPI + "/requests/some-id/cancel"},
		{http.MethodPost, adminAPI + "/requests/some-id/release"},
		{http.MethodDelete, adminAPI + "/requests/some-id"},
	}
	serve := func(method, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}

	// Without archival storage the routes are there, and answer 404.
	for _, c := range changes {
		assert.Equal(t, http.StatusNotFound, serve(c.method, c.path).Code, "%s %s", c.method, c.path)
	}

	require.NoError(t, param.Server_WebReadOnly.Set(true))
	for _, c := range changes {
		rec := serve(c.method, c.path)
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code, "%s %s in read-only mode", c.method, c.path)
		assert.NotEmpty(t, rec.Header().Get("Server"), "%s %s carries the server header", c.method, c.path)
	}
	assert.Equal(t, http.StatusNotFound, serve(http.MethodGet, adminAPI+"/usage").Code,
		"read-only mode leaves reading alone")
}
