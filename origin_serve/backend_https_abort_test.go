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
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
)

// committingUpstream is an HTTP server that, like any careful store,
// installs a PUT only when its whole body arrived.
type committingUpstream struct {
	mu      sync.Mutex
	objects map[string]string
	puts    int
}

func (u *committingUpstream) object(name string) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.objects[name]
}

func (u *committingUpstream) putCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.puts
}

func (u *committingUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("Allow", "GET, PUT, HEAD, OPTIONS")
	case http.MethodPut:
		u.mu.Lock()
		u.puts++
		u.mu.Unlock()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		u.mu.Lock()
		u.objects[r.URL.Path] = string(body)
		u.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// TestHTTPSAbortedUploadKeepsObject checks that a client upload that breaks
// off never replaces the object behind an httpsv2 export.
//
// WebDAV's PUT handler closes the file even when the request body failed.
// Without a Content-Length the origin streams the upload to the upstream as a
// chunked body, so closing it cleanly would end that body early but
// well-formed, and the upstream would install the partial object while the
// client is told the upload failed.
func TestHTTPSAbortedUploadKeepsObject(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const original = "the original, complete object"

	for _, tc := range []struct {
		name string
		body io.Reader
		// upstream reports whether the upload reaches the upstream at all.
		upstream bool
	}{
		{"after some bytes", io.MultiReader(&oneShotReader{data: "PART"}, iotest.ErrReader(io.ErrUnexpectedEOF)), true},
		{"before any byte", iotest.ErrReader(io.ErrUnexpectedEOF), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := &committingUpstream{objects: map[string]string{"/data/obj": original}}
			server := httptest.NewServer(up)
			t.Cleanup(server.Close)

			backend := newHTTPSBackend(HTTPSBackendOptions{ServiceURL: server.URL, TokenMode: HTTPSTokenNone})
			require.NoError(t, backend.CheckAvailability())
			handler := &webdav.Handler{FileSystem: backend.FileSystem(), LockSystem: webdav.NewMemLS(), Prefix: "/x"}
			engine := gin.New()
			engine.Group("/x").Any("/*path", exportRequestHandler(backend, handler, "/x", "/x", nil))

			req := httptest.NewRequest(http.MethodPut, "/x/data/obj", tc.body)
			req.ContentLength = -1
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)

			assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
			assert.Equal(t, original, up.object("/data/obj"), "a broken upload replaced the object")
			if !tc.upstream {
				assert.Zero(t, up.putCount(), "an upload that failed before any byte must not reach the upstream")
			}

			// A complete upload still goes through.
			req = httptest.NewRequest(http.MethodPut, "/x/data/obj", &oneShotReader{data: "new"})
			req.ContentLength = -1
			rec = httptest.NewRecorder()
			engine.ServeHTTP(rec, req)
			assert.Less(t, rec.Code, 300, "body: %s", rec.Body.String())
			assert.Equal(t, "new", up.object("/data/obj"))
		})
	}
}

// oneShotReader yields data once and then reports EOF.
type oneShotReader struct {
	data string
	done bool
}

func (r *oneShotReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	return copy(p, r.data), nil
}
