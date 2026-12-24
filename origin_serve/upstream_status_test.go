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
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/storage_plugin"
)

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"":                              0,
		"7":                             7 * time.Second,
		"0":                             0,
		"-3":                            0,
		"soon":                          0,
		"Sun, 20 Dec 2026 12:00:30 GMT": 30 * time.Second,
		"Sun, 20 Dec 2026 11:59:00 GMT": 0, // in the past
		"99999999999":                   0, // absurd
	} {
		assert.Equal(t, want, parseRetryAfter(v, now), "Retry-After: %q", v)
	}
}

func TestClientStatusForUpstream(t *testing.T) {
	for code, want := range map[int]int{
		http.StatusUnauthorized:        http.StatusForbidden,
		http.StatusForbidden:           http.StatusForbidden,
		http.StatusTooManyRequests:     http.StatusTooManyRequests,
		http.StatusServiceUnavailable:  http.StatusServiceUnavailable,
		http.StatusInternalServerError: http.StatusBadGateway,
		http.StatusGatewayTimeout:      http.StatusBadGateway,
		http.StatusNotFound:            0, // the backends' os.ErrNotExist
		http.StatusBadRequest:          0,
		http.StatusConflict:            0,
	} {
		assert.Equal(t, want, clientStatusForUpstream(code), "upstream %d", code)
	}
}

// upstreamFailure is how flakyStore answers for one name.
type upstreamFailure struct {
	status     int
	retryAfter string
}

// flakyStore is an upstream server that fails chosen names with chosen
// statuses on every method, and otherwise serves a memory filesystem: as
// WebDAV, or as a plain HTTP server that knows only GET and HEAD.
type flakyStore struct {
	mem  webdav.FileSystem
	dav  *webdav.Handler
	only bool // plain HTTP

	mu       sync.Mutex
	failures map[string]upstreamFailure
}

func newFlakyStore(t *testing.T, plainHTTP bool) (*flakyStore, *httptest.Server) {
	t.Helper()
	mem := webdav.NewMemFS()
	s := &flakyStore{
		mem:      mem,
		dav:      &webdav.Handler{FileSystem: mem, LockSystem: webdav.NewMemLS()},
		only:     plainHTTP,
		failures: map[string]upstreamFailure{},
	}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, srv
}

func (s *flakyStore) fail(name string, f upstreamFailure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures[name] = f
}

func (s *flakyStore) recover(t *testing.T, name, content string) {
	t.Helper()
	s.mu.Lock()
	delete(s.failures, name)
	s.mu.Unlock()
	writeMemFile(t, s.mem, name, content)
}

func (s *flakyStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions && s.only {
		w.Header().Set("Allow", "OPTIONS, GET, HEAD")
		return
	}
	s.mu.Lock()
	f, failing := s.failures[r.URL.Path]
	s.mu.Unlock()
	if failing {
		if f.retryAfter != "" {
			w.Header().Set("Retry-After", f.retryAfter)
		}
		http.Error(w, http.StatusText(f.status), f.status)
		return
	}
	s.dav.ServeHTTP(w, r)
}

// newStatusEngine serves backend under /test through the origin's export
// handler.
func newStatusEngine(backend server_utils.OriginBackend) *gin.Engine {
	gin.SetMode(gin.TestMode)
	handler := &webdav.Handler{
		FileSystem: backend.FileSystem(),
		LockSystem: webdav.NewMemLS(),
		Prefix:     "/test",
	}
	engine := gin.New()
	handle := exportRequestHandler(backend, handler, "/test", "/test")
	engine.Any("/test/*path", handle)
	engine.Handle("PROPFIND", "/test/*path", handle)
	return engine
}

func serveRequest(engine http.Handler, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	if method == "PROPFIND" {
		req.Header.Set("Depth", "0")
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

// cacheLayered puts the origin's storage cache over backend.
func cacheLayered(t *testing.T, backend server_utils.OriginBackend) server_utils.OriginBackend {
	_, layer := newTestCacheLayer(t, backend.FileSystem(), time.Hour)
	return newCachedBackend(backend, layer)
}

// TestUpstreamStatusReachesClient checks that a client of an httpsv2 export
// (and so of a Globus one, which is the same filesystem) is told what the
// storage answered, rather than the 404 the WebDAV handler gives any failed
// open: a cache would remember that 404 as "no such object".  It does so
// with the storage cache in front, too, which must not remember the failure
// either.
func TestUpstreamStatusReachesClient(t *testing.T) {
	retryDate := time.Now().Add(time.Minute).UTC().Format(http.TimeFormat)
	failures := map[string]struct {
		upstream   upstreamFailure
		want       int
		retryAfter bool
	}{
		"/limited":      {upstreamFailure{http.StatusServiceUnavailable, "7"}, http.StatusServiceUnavailable, true},
		"/throttled":    {upstreamFailure{http.StatusTooManyRequests, retryDate}, http.StatusTooManyRequests, true},
		"/denied":       {upstreamFailure{http.StatusForbidden, ""}, http.StatusForbidden, false},
		"/unauthorized": {upstreamFailure{http.StatusUnauthorized, ""}, http.StatusForbidden, false},
		"/broken":       {upstreamFailure{http.StatusInternalServerError, ""}, http.StatusBadGateway, false},
	}

	for _, mode := range []string{"plain", "webdav"} {
		for _, cached := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cached=%t", mode, cached), func(t *testing.T) {
				store, srv := newFlakyStore(t, mode == "plain")
				for name, tc := range failures {
					store.fail(name, tc.upstream)
				}
				var backend server_utils.OriginBackend = newHTTPSBackend(HTTPSBackendOptions{ServiceURL: srv.URL, TokenMode: HTTPSTokenNone})
				require.NoError(t, backend.CheckAvailability())
				if cached {
					backend = cacheLayered(t, backend)
				}
				engine := newStatusEngine(backend)

				for name, tc := range failures {
					for _, method := range []string{http.MethodGet, http.MethodHead, "PROPFIND"} {
						rec := serveRequest(engine, method, "/test"+name)
						assert.Equal(t, tc.want, rec.Code, "%s %s: %s", method, name, rec.Body.String())
						if !tc.retryAfter {
							assert.Empty(t, rec.Header().Get("Retry-After"), "%s %s", method, name)
							continue
						}
						secs, err := strconv.Atoi(rec.Header().Get("Retry-After"))
						if assert.NoError(t, err, "%s %s carries Retry-After", method, name) {
							if name == "/limited" {
								assert.Equal(t, 7, secs)
							} else {
								assert.InDelta(t, 60, secs, 5)
							}
						}
					}
				}

				// A name the storage does not have is still a 404.
				assert.Equal(t, http.StatusNotFound, serveRequest(engine, http.MethodGet, "/test/missing").Code)
				assert.Equal(t, http.StatusNotFound, serveRequest(engine, "PROPFIND", "/test/missing").Code)

				// Once the storage recovers, the object is served: nothing
				// remembered the failure.
				store.recover(t, "/limited", "back again")
				rec := serveRequest(engine, http.MethodGet, "/test/limited")
				assert.Equal(t, http.StatusOK, rec.Code)
				assert.Equal(t, "back again", rec.Body.String())
				assert.Empty(t, rec.Header().Get("Retry-After"))
			})
		}
	}
}

// TestUpstreamUnreachable checks that storage that does not answer at all is
// a 502, not a 404.
func TestUpstreamUnreachable(t *testing.T) {
	_, srv := newFlakyStore(t, true)
	backend := newHTTPSBackend(HTTPSBackendOptions{ServiceURL: srv.URL, TokenMode: HTTPSTokenNone})
	require.NoError(t, backend.CheckAvailability())
	srv.Close()

	engine := newStatusEngine(backend)
	for _, method := range []string{http.MethodGet, http.MethodHead, "PROPFIND"} {
		assert.Equal(t, http.StatusBadGateway, serveRequest(engine, method, "/test/obj").Code, method)
	}
}

// statusPluginFS is a plugin filesystem that fails chosen names with chosen
// errors.
type statusPluginFS struct {
	webdav.FileSystem
	failures map[string]error
}

func (f *statusPluginFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if err := f.failures[name]; err != nil {
		return nil, err
	}
	return f.FileSystem.OpenFile(ctx, name, flag, perm)
}

func (f *statusPluginFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	if err := f.failures[name]; err != nil {
		return nil, err
	}
	return f.FileSystem.Stat(ctx, name)
}

// TestPluginStatusReachesClient checks a plugin's StatusError end to end:
// the SDK answers with its status and the origin passes it on.  A plugin
// that stops answering is a 503, as one that has not started is.
func TestPluginStatusReachesClient(t *testing.T) {
	skipPluginTestsOnWindows(t)
	socket := shortSocketPath(t)
	mem := webdav.NewMemFS()
	writeMemFile(t, mem, "/obj", "plugin bytes")
	fs := &statusPluginFS{FileSystem: mem, failures: map[string]error{
		"/limited": &storage_plugin.StatusError{Code: http.StatusServiceUnavailable, RetryAfter: 9 * time.Second,
			Err: errors.New("the storage is rate-limiting the plugin")},
		"/gated": &storage_plugin.StatusError{Code: http.StatusForbidden, Err: errors.New("gated")},
		"/perm":  os.ErrPermission,
	}}

	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	pluginCtx, stopPlugin := context.WithCancel(context.Background())
	pluginDone := make(chan error, 1)
	go func() { pluginDone <- storage_plugin.ServeListener(pluginCtx, l, fs) }()
	t.Cleanup(stopPlugin)

	backend := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/"})
	require.NoError(t, backend.CheckAvailability())
	engine := newStatusEngine(backend)

	for _, method := range []string{http.MethodGet, http.MethodHead, "PROPFIND"} {
		rec := serveRequest(engine, method, "/test/limited")
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, method)
		assert.Equal(t, "9", rec.Header().Get("Retry-After"), method)
		assert.Equal(t, http.StatusForbidden, serveRequest(engine, method, "/test/gated").Code, method)
		assert.Equal(t, http.StatusForbidden, serveRequest(engine, method, "/test/perm").Code, method)
		assert.Equal(t, http.StatusNotFound, serveRequest(engine, method, "/test/missing").Code, method)
	}
	rec := serveRequest(engine, http.MethodGet, "/test/obj")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, bytes.Equal([]byte("plugin bytes"), rec.Body.Bytes()))

	stopPlugin()
	require.NoError(t, <-pluginDone)
	for _, method := range []string{http.MethodGet, "PROPFIND"} {
		assert.Equal(t, http.StatusServiceUnavailable, serveRequest(engine, method, "/test/obj").Code,
			"%s once the plugin has stopped", method)
	}
}

// TestBlobReadStatusReachesClient checks the s3v2 backend: a read the store
// refuses is a 403, not a 404.  (A write it refuses stays a 500; see
// TestBlobBackend_S3PutFailureStatus.)
func TestBlobReadStatusReachesClient(t *testing.T) {
	_, backend := newFakeS3Backend(t)
	engine := newStatusEngine(backend)
	for _, method := range []string{http.MethodGet, http.MethodHead, "PROPFIND"} {
		rec := serveRequest(engine, method, "/test/denied/obj.bin")
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", method, rec.Body.String())
	}
}

// TestPOSIXPermissionStatus checks that a file the origin may not read is a
// 403, not the 404 the WebDAV handler gives any failed open.
func TestPOSIXPermissionStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not deny reads on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("secret"), 0o000))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "open.txt"), []byte("open"), 0o644))
	saved := exportPrefixMap
	exportPrefixMap = map[string]string{"/test": dir}
	t.Cleanup(func() { exportPrefixMap = saved })

	root := afero.NewBasePathFs(afero.NewOsFs(), dir)
	engine := newStatusEngine(newLocalBackend(newAferoFileSystem(root, "", nil), dir))
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		assert.Equal(t, http.StatusForbidden, serveRequest(engine, method, "/test/secret.txt").Code, method)
		assert.Equal(t, http.StatusOK, serveRequest(engine, method, "/test/open.txt").Code, method)
		assert.Equal(t, http.StatusNotFound, serveRequest(engine, method, "/test/missing.txt").Code, method)
	}
}

// TestStreamingStatusCorrection checks errorStatusWriter on its own: an error
// status is held and replaced, a success streams, and an error body too
// large to hold goes out as it was.
func TestStreamingStatusCorrection(t *testing.T) {
	rec := httptest.NewRecorder()
	w := &errorStatusWriter{ResponseWriter: rec}
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("Not Found"))
	assert.Zero(t, rec.Body.Len(), "nothing is sent yet")
	w.finish(http.StatusServiceUnavailable, 1500*time.Millisecond)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, "2", rec.Header().Get("Retry-After"))
	assert.Equal(t, http.StatusText(http.StatusServiceUnavailable), rec.Body.String())

	rec = httptest.NewRecorder()
	w = &errorStatusWriter{ResponseWriter: rec}
	_, _ = w.Write([]byte("object bytes"))
	w.finish(http.StatusServiceUnavailable, 0)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "object bytes", rec.Body.String())

	rec = httptest.NewRecorder()
	w = &errorStatusWriter{ResponseWriter: rec}
	w.WriteHeader(http.StatusNotFound)
	big := bytes.Repeat([]byte("x"), maxHeldErrorBody+1)
	_, _ = w.Write(big)
	w.finish(http.StatusServiceUnavailable, 0)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Equal(t, big, rec.Body.Bytes())
}
