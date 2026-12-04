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
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/server_utils"
)

// failingS3 is one bucket, "b", holding one object, "obj", whose metadata
// is always readable but whose bytes are refused while fail is set, as S3
// refuses an archived object or a request whose credential has expired.
type failingS3 struct {
	body    []byte
	modTime time.Time
	fail    atomic.Bool
}

func (f *failingS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/b", "/b/":
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprint(w, "<ListBucketResult><Name>b</Name><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>")
		return
	case "/b/obj":
	default:
		s3Error(w, http.StatusNotFound, "NoSuchKey", "no such key")
		return
	}
	if r.Method == http.MethodGet {
		if f.fail.Load() {
			s3Error(w, http.StatusForbidden, "AccessDenied", "access denied")
			return
		}
	}
	w.Header().Set("ETag", `"obj-v1"`)
	http.ServeContent(w, r, "", f.modTime, bytes.NewReader(f.body))
}

// newFailingS3Engine serves the fake's bucket at /test, through the storage
// cache when cached is set.
func newFailingS3Engine(t *testing.T, fake *failingS3, cached bool) *gin.Engine {
	t.Helper()
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	be, err := newBlobBackend(BlobBackendOptions{
		ServiceURL: srv.URL,
		Region:     "us-east-1",
		Bucket:     "b",
		AccessKey:  "access",
		SecretKey:  "secret",
		URLStyle:   "path",
	})
	require.NoError(t, err)
	t.Cleanup(func() { be.Close() })

	var backend server_utils.OriginBackend = be
	if cached {
		cache := newTestStorageCache(t, time.Hour)
		layer, err := cache.newLayer("/test", "failing", be.FileSystem())
		require.NoError(t, err)
		backend = newCachedBackend(be, layer)
	}
	handler := &webdav.Handler{
		FileSystem: backend.FileSystem(),
		LockSystem: webdav.NewMemLS(),
		Prefix:     "/test",
	}
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Any("/test/*path", exportRequestHandler(backend, handler, "/test", "/test", nil))
	return engine
}

func serveFailingS3(engine *gin.Engine, method, rangeHeader string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/test/obj", nil)
	if rangeHeader != "" {
		req.Header.Set("Range", rangeHeader)
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

// TestStorageCacheReportsFailedFills checks that when the backend answers
// for an object's metadata but then fails to send its bytes, a read through
// the storage cache fails as it would without the cache, rather than
// promising the whole object with a 200 and sending none of it.
func TestStorageCacheReportsFailedFills(t *testing.T) {
	body := []byte(strings.Repeat("0123456789", 10))

	for _, tc := range []struct{ name, rangeHeader string }{
		{"whole object", ""},
		{"range", "bytes=20-29"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uncachedFake := &failingS3{body: body, modTime: time.Now()}
			uncachedFake.fail.Store(true)
			want := serveFailingS3(newFailingS3Engine(t, uncachedFake, false), http.MethodGet, tc.rangeHeader)
			require.NotEqual(t, http.StatusOK, want.Code)
			require.NotEqual(t, http.StatusPartialContent, want.Code)

			fake := &failingS3{body: body, modTime: time.Now()}
			fake.fail.Store(true)
			engine := newFailingS3Engine(t, fake, true)

			rec := serveFailingS3(engine, http.MethodGet, tc.rangeHeader)
			assert.Equal(t, want.Code, rec.Code,
				"a failed fill must be answered as the backend's failure is without the cache, not with %q (Content-Length %s)",
				rec.Body.String(), rec.Header().Get("Content-Length"))

			// A HEAD sends no body, so the metadata is enough to answer it.
			rec = serveFailingS3(engine, http.MethodHead, "")
			assert.Equal(t, http.StatusOK, rec.Code)

			// The failure leaves nothing behind: once the backend sends the
			// bytes, the object is served, and then served from the copy.
			fake.fail.Store(false)
			wantStatus, wantBody := http.StatusOK, body
			if tc.rangeHeader != "" {
				wantStatus, wantBody = http.StatusPartialContent, body[20:30]
			}
			for range 2 {
				rec = serveFailingS3(engine, http.MethodGet, tc.rangeHeader)
				require.Equal(t, wantStatus, rec.Code, rec.Body.String())
				assert.Equal(t, string(wantBody), rec.Body.String())
			}
		})
	}
}
