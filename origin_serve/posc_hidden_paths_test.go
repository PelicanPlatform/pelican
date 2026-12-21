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

package origin_serve

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

// TestPoscStagingInvisibleThroughEveryPath boots the real POSIXv2 handler
// wiring with POSC on and two exports, one nested inside the other, and checks
// that neither export's in-progress uploads can be seen through any request
// path: not through the WebDAV stack, and not through the handlers that read
// the host filesystem directly (HTML listings, conditional GETs, HEAD digests).
func TestPoscStagingInvisibleThroughEveryPath(t *testing.T) {
	setBoolParamForTest(t, param.Origin_Posc_Enabled, true)

	outerDir := t.TempDir()
	innerDir := filepath.Join(outerDir, "nested")
	caps := server_structs.Capabilities{PublicReads: true, Reads: true, Listings: true}
	exports := []server_utils.OriginExport{
		{FederationPrefix: "/outer", StoragePrefix: outerDir, Capabilities: caps},
		{FederationPrefix: "/inner", StoragePrefix: innerDir, Capabilities: caps},
	}

	// Simulate an upload in progress in each export's staging directory,
	// next to an ordinary object.
	write := func(p, body string) {
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0755))
		require.NoError(t, os.WriteFile(p, []byte(body), 0644))
	}
	write(filepath.Join(outerDir, ".pelican-posc", "bob", "in_progress.1.1"), "outer partial")
	write(filepath.Join(innerDir, ".pelican-posc", "alice", "in_progress.2.2"), "inner partial")
	write(filepath.Join(innerDir, "visible.txt"), "visible")

	ResetHandlers()
	t.Cleanup(func() {
		ResetHandlers()
		globalAuthConfig = nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	require.NoError(t, InitializeHandlers(ctx, nil, exports))

	ac := &authConfig{}
	ac.exports.Store(&exports)
	globalAuthConfig = ac

	gin.SetMode(gin.TestMode)
	engine := gin.New()
	require.NoError(t, RegisterHandlers(engine, false))

	do := func(method, target string, header map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		for k, v := range header {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w
	}
	html := map[string]string{"Accept": "text/html"}

	// Sanity: ordinary objects are served through both exports.
	require.Equal(t, http.StatusOK, do(http.MethodGet, "/outer/nested/visible.txt", nil).Code)
	require.Equal(t, http.StatusOK, do(http.MethodGet, "/inner/visible.txt", nil).Code)

	hiddenPaths := []string{
		"/outer/.pelican-posc/",
		"/outer/.pelican-posc/bob/in_progress.1.1",
		// The inner export's staging directory, reached through the outer export.
		"/outer/nested/.pelican-posc/",
		"/outer/nested/.pelican-posc/alice/in_progress.2.2",
		"/inner/.pelican-posc/alice/in_progress.2.2",
	}
	for _, p := range hiddenPaths {
		t.Run("hidden"+strings.ReplaceAll(p, "/", "_"), func(t *testing.T) {
			assert.Equal(t, http.StatusNotFound, do(http.MethodGet, p, nil).Code, "GET")
			assert.Equal(t, http.StatusNotFound, do(http.MethodGet, p, html).Code, "browser GET")
			assert.Equal(t, http.StatusNotFound, do(http.MethodGet, p, map[string]string{"If-None-Match": "*"}).Code,
				"conditional GET must not confirm existence")
			head := do(http.MethodHead, p, map[string]string{"Want-Digest": "md5"})
			assert.Equal(t, http.StatusNotFound, head.Code, "HEAD")
			assert.Empty(t, head.Header().Get("Digest"), "HEAD must not checksum a partial upload")
			assert.Equal(t, http.StatusNotFound, do("PROPFIND", p, map[string]string{"Depth": "0"}).Code, "PROPFIND")
		})
	}

	// A hidden path answers exactly as a missing one does, body and all, so
	// the response does not reveal that something is there.
	for _, method := range []string{http.MethodGet, "PROPFIND"} {
		for _, header := range []map[string]string{nil, html} {
			missing := do(method, "/inner/no-such-object", header)
			hidden := do(method, "/inner/.pelican-posc/alice/in_progress.2.2", header)
			assert.Equal(t, missing.Code, hidden.Code, "%s %v status", method, header)
			assert.Equal(t, missing.Body.String(), hidden.Body.String(), "%s %v body", method, header)
			assert.Equal(t, missing.Header().Get("Content-Type"), hidden.Header().Get("Content-Type"),
				"%s %v Content-Type", method, header)
		}
	}

	// Listings of the directories holding staging directories omit them.
	for _, dir := range []string{"/outer/", "/outer/nested/", "/inner/"} {
		t.Run("listing"+strings.ReplaceAll(dir, "/", "_"), func(t *testing.T) {
			w := do(http.MethodGet, dir, html)
			require.Equal(t, http.StatusOK, w.Code)
			assert.NotContains(t, w.Body.String(), ".pelican-posc", "browser listing")

			w = do("PROPFIND", dir, map[string]string{"Depth": "1"})
			require.Equal(t, http.StatusMultiStatus, w.Code)
			body, err := io.ReadAll(w.Body)
			require.NoError(t, err)
			assert.NotContains(t, string(body), ".pelican-posc", "PROPFIND listing")
		})
	}
}
