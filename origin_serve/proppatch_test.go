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
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
)

// webdav opens a file with a bare O_RDWR to change its properties.  Backends
// that cannot update an object in place used to take that open as a write and,
// when the handle closed, install an empty object over the one being patched.
// These tests send a real PROPPATCH through webdav.Handler to each of them.

const propPatchBody = `<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example"><D:set><D:prop><X:color>blue</X:color></D:prop></D:set></D:propertyupdate>`

func sendPropPatch(t *testing.T, fs webdav.FileSystem, name string) *httptest.ResponseRecorder {
	t.Helper()
	h := &webdav.Handler{FileSystem: fs, LockSystem: webdav.NewMemLS()}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("PROPPATCH", name, strings.NewReader(propPatchBody)))
	return rec
}

func TestPropPatchLeavesBlobObjectIntact(t *testing.T) {
	fs, bucket := newMemBlobFS(t)
	require.NoError(t, bucket.WriteAll(context.Background(), "obj", []byte("precious"), nil))

	rec := sendPropPatch(t, fs, "/obj")
	assert.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "403", "the property must be refused")

	got, err := bucket.ReadAll(context.Background(), "obj")
	require.NoError(t, err)
	assert.Equal(t, "precious", string(got))
}

func TestPropPatchLeavesHTTPSObjectIntact(t *testing.T) {
	var puts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead, http.MethodGet:
			w.Header().Set("Content-Length", "8")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte("precious"))
			}
		case http.MethodPut:
			puts.Add(1)
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{ServiceURL: server.URL, TokenMode: HTTPSTokenNone})
	rec := sendPropPatch(t, backend.FileSystem(), "/obj")
	assert.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	assert.Zero(t, puts.Load(), "a PROPPATCH must not upload anything")
}

// TestPropPatchDoesNotCommit checks the close-notify layer, which reports a
// committed object to the metadata pipeline: a PROPPATCH commits nothing.
func TestPropPatchDoesNotCommit(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/obj", []byte("precious"), 0644))
	var commits atomic.Int32
	fs := newCloseNotifyFs(newAferoFileSystem(mem, "", nil), func(context.Context, string, os.FileInfo) error {
		commits.Add(1)
		return nil
	})

	rec := sendPropPatch(t, fs, "/obj")
	assert.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	assert.Zero(t, commits.Load(), "a PROPPATCH must not be reported as a commit")

	got, err := afero.ReadFile(mem, "/obj")
	require.NoError(t, err)
	assert.Equal(t, "precious", string(got))
}

// TestPropPatchKeepsStorageCacheCopy checks the storage cache: a PROPPATCH
// changes no data, so the cached copy stays.
func TestPropPatchKeepsStorageCacheCopy(t *testing.T) {
	upstream := newFakeUpstream()
	upstream.put("/obj", "precious", `"e-1"`)
	_, layer := newTestCacheLayer(t, upstream, time.Hour)
	require.Equal(t, "precious", readAllViaLayer(t, layer, "/obj"))
	require.True(t, isCached(t, layer, "/obj"))

	rec := sendPropPatch(t, layer, "/obj")
	assert.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	assert.True(t, isCached(t, layer, "/obj"), "a PROPPATCH must not drop the cached copy")
	assert.Equal(t, "precious", readAllViaLayer(t, layer, "/obj"))
}
