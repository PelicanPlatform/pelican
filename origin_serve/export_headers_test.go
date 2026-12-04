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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
)

// TestExportResponsesAreSandboxed checks that what an export serves cannot run
// as the web UI, which shares its host and port: an uploaded page is still
// typed as HTML, but the browser is told to render it without script and in
// an origin of its own.
func TestExportResponsesAreSandboxed(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "page.html"),
		[]byte("<html><script>alert(document.cookie)</script></html>"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "data"),
		[]byte("<!DOCTYPE html><p>no extension, HTML-shaped</p>"), 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "sub"), 0o755))

	// The HTML directory listing reads the export's storage directly, which
	// it finds in this package-level map.
	saved := exportPrefixMap
	exportPrefixMap = map[string]string{"/test": dir}
	t.Cleanup(func() { exportPrefixMap = saved })

	backend := newLocalBackend(webdav.Dir(dir), dir)
	handler := &webdav.Handler{
		FileSystem: backend.FileSystem(),
		LockSystem: webdav.NewMemLS(),
		Prefix:     "/test",
	}
	engine := gin.New()
	engine.Any("/test/*path", exportRequestHandler(backend, handler, "/test", "/test", nil))

	for _, tc := range []struct {
		name, method, path, accept string
		status                     int
	}{
		{"html object", http.MethodGet, "/test/page.html", "", http.StatusOK},
		{"sniffed object", http.MethodGet, "/test/data", "", http.StatusOK},
		{"head", http.MethodHead, "/test/page.html", "", http.StatusOK},
		{"directory listing", http.MethodGet, "/test/sub/", "text/html", http.StatusOK},
		{"missing object", http.MethodGet, "/test/absent.html", "", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Equal(t, "sandbox", rec.Header().Get("Content-Security-Policy"))
			assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
		})
	}
}
