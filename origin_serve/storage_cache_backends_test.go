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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/server_utils"
)

// The objects every backend below holds.  One name has no extension, so its
// content type is sniffed.
var parityObjects = []string{"/dir/a.txt", "/dir/b.json", "/dir/noext"}

func parityContent(name string) []byte {
	return []byte(strings.Repeat("{\"object\": \""+name+"\"}\n", 200))
}

// newPlainHTTPSParityFS serves the parity objects from a plain HTTP server,
// which the HTTPS backend reads with GET and HEAD.
func newPlainHTTPSParityFS(t *testing.T) webdav.FileSystem {
	t.Helper()
	modTime := time.Now().Add(-time.Hour).Truncate(time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "OPTIONS, GET, HEAD")
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/dir/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", `"plain-`+path.Base(r.URL.Path)+`"`)
		http.ServeContent(w, r, path.Base(r.URL.Path), modTime, bytes.NewReader(parityContent(r.URL.Path)))
	}))
	t.Cleanup(srv.Close)
	b := newHTTPSBackend(HTTPSBackendOptions{ServiceURL: srv.URL, TokenMode: HTTPSTokenNone})
	require.NoError(t, b.CheckAvailability())
	require.Equal(t, BackendModeHTTP, b.BackendMode())
	return b.FileSystem()
}

// newWebDAVHTTPSParityFS serves the parity objects from a WebDAV server whose
// entity tags are its own, not the size-and-time tag both it and the origin's
// WebDAV handler would otherwise derive.  The Globus backend is this
// filesystem too.
func newWebDAVHTTPSParityFS(t *testing.T) webdav.FileSystem {
	t.Helper()
	mem := webdav.NewMemFS()
	require.NoError(t, mem.Mkdir(t.Context(), "/dir", 0755))
	for _, name := range parityObjects {
		f, err := mem.OpenFile(t.Context(), name, os.O_CREATE|os.O_WRONLY, 0644)
		require.NoError(t, err)
		_, err = f.Write(parityContent(name))
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}
	srv := httptest.NewServer(&webdav.Handler{FileSystem: ownTagFS{mem}, LockSystem: webdav.NewMemLS()})
	t.Cleanup(srv.Close)
	b := newHTTPSBackend(HTTPSBackendOptions{ServiceURL: srv.URL, TokenMode: HTTPSTokenNone})
	require.NoError(t, b.CheckAvailability())
	require.Equal(t, BackendModeWebDAV, b.BackendMode())
	return b.FileSystem()
}

// newBlobParityFS holds the parity objects in an in-memory bucket, as the
// S3 backend does in a remote one.
func newBlobParityFS(t *testing.T) webdav.FileSystem {
	t.Helper()
	fs, bucket := newMemBlobFS(t)
	for _, name := range parityObjects {
		require.NoError(t, bucket.WriteAll(t.Context(), strings.TrimPrefix(name, "/"), parityContent(name), nil))
	}
	return fs
}

// ownTagFS gives each file of a WebDAV server an entity tag of its own.
type ownTagFS struct{ webdav.FileSystem }

type ownTagInfo struct{ os.FileInfo }

func (fi ownTagInfo) ETag(context.Context) (string, error) { return `"dav-` + fi.Name() + `"`, nil }

func ownTag(fi os.FileInfo, err error) (os.FileInfo, error) {
	if err != nil || fi.IsDir() {
		return fi, err
	}
	return ownTagInfo{fi}, nil
}

func (fs ownTagFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	return ownTag(fs.FileSystem.Stat(ctx, name))
}

func (fs ownTagFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	f, err := fs.FileSystem.OpenFile(ctx, name, flag, perm)
	if err != nil {
		return nil, err
	}
	return ownTagFile{f}, nil
}

type ownTagFile struct{ webdav.File }

func (f ownTagFile) Stat() (os.FileInfo, error) { return ownTag(f.File.Stat()) }

var propfindProps = regexp.MustCompile(`<D:(getetag|getlastmodified|getcontentlength|getcontenttype)>([^<]*)</D:`)

// clientView is what a client learns of an object from one response.
func clientView(t *testing.T, rec *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	view := map[string]string{"status": http.StatusText(rec.Code)}
	if rec.Code == http.StatusMultiStatus {
		for _, m := range propfindProps.FindAllStringSubmatch(rec.Body.String(), -1) {
			view[m[1]] = m[2]
		}
		return view
	}
	for _, h := range []string{"ETag", "Last-Modified", "Content-Length", "Content-Type", "Content-Range"} {
		view[h] = rec.Header().Get(h)
	}
	view["body"] = rec.Body.String()
	return view
}

// A client sees an object the same through the cache as straight from the
// backend -- entity tag, modification time, length and type -- before the
// object is cached and while a fresh copy is served without asking the
// backend.  Otherwise a client's If-None-Match or If-Range would stop
// matching once the cache warmed up.
func TestStorageCacheLooksLikeEachBackend(t *testing.T) {
	requests := map[string]func(name string) *http.Request{
		"GET":  func(name string) *http.Request { return httptest.NewRequest(http.MethodGet, name, nil) },
		"HEAD": func(name string) *http.Request { return httptest.NewRequest(http.MethodHead, name, nil) },
		"range": func(name string) *http.Request {
			req := httptest.NewRequest(http.MethodGet, name, nil)
			req.Header.Set("Range", "bytes=10-99")
			return req
		},
		"PROPFIND": func(name string) *http.Request {
			req := httptest.NewRequest("PROPFIND", name, nil)
			req.Header.Set("Depth", "0")
			return req
		},
	}
	for backend, newFS := range map[string]func(*testing.T) webdav.FileSystem{
		"https-plain":  newPlainHTTPSParityFS,
		"https-webdav": newWebDAVHTTPSParityFS,
		"blob":         newBlobParityFS,
	} {
		t.Run(backend, func(t *testing.T) {
			upstream := newFS(t)
			_, layer := newTestCacheLayer(t, upstream, time.Hour)
			for method, newRequest := range requests {
				for _, name := range parityObjects {
					want := clientView(t, serveViaHandler(t, upstream, newRequest(name)))
					require.NotEqual(t, http.StatusText(http.StatusNotFound), want["status"], "%s %s", method, name)

					// Each request is the first of its object, so this one
					// finds no copy.
					require.NoError(t, layer.cache.store.Forget(layer.key(name)))
					assert.Equal(t, want, clientView(t, serveViaHandler(t, layer, newRequest(name))), "cold %s %s", method, name)
					if method == http.MethodHead || method == "PROPFIND" {
						assert.False(t, isCached(t, layer, name), "a %s of %s reads no body, so makes no copy", method, name)
					}

					readAllViaLayer(t, layer, name)
					_, meta := layer.lookupFresh(name)
					require.NotNil(t, meta, "%s is cached and fresh", name)
					assert.Equal(t, want, clientView(t, serveViaHandler(t, layer, newRequest(name))), "warm %s %s", method, name)
				}
			}
		})
	}
}

// writablePlainStore is an object store that speaks only GET, HEAD and PUT,
// giving each version an entity tag of its own.
type writablePlainStore struct {
	mu       sync.Mutex
	objects  map[string][]byte
	versions map[string]int
	modTime  time.Time
}

func (s *writablePlainStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("Allow", "OPTIONS, GET, HEAD, PUT")
	case http.MethodPut:
		data, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.objects[r.URL.Path] = data
		s.versions[r.URL.Path]++
		w.WriteHeader(http.StatusCreated)
	case http.MethodGet, http.MethodHead:
		data, ok := s.objects[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", fmt.Sprintf(`"plain-%d"`, s.versions[r.URL.Path]))
		http.ServeContent(w, r, path.Base(r.URL.Path), s.modTime, bytes.NewReader(data))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// A write's If-Match and If-None-Match are checked against the entity tag a
// client is given for the object, on every backend and with or without the
// cache: a client that read an object can make a write conditional on it.
func TestPutPreconditionsUseTheTagClientsSee(t *testing.T) {
	type origin struct {
		backend       server_utils.OriginBackend
		storagePrefix string // for POSIXv2, whose GET reads the host filesystem
	}
	backends := map[string]func(t *testing.T) origin{
		"https-plain": func(t *testing.T) origin {
			store := &writablePlainStore{objects: map[string][]byte{}, versions: map[string]int{}, modTime: time.Now().Add(-time.Hour).Truncate(time.Second)}
			srv := httptest.NewServer(store)
			t.Cleanup(srv.Close)
			b := newHTTPSBackend(HTTPSBackendOptions{ServiceURL: srv.URL, TokenMode: HTTPSTokenNone})
			require.NoError(t, b.CheckAvailability())
			require.Equal(t, BackendModeHTTP, b.BackendMode())
			return origin{backend: b}
		},
		"https-webdav": func(t *testing.T) origin {
			srv := httptest.NewServer(&webdav.Handler{FileSystem: ownTagFS{webdav.NewMemFS()}, LockSystem: webdav.NewMemLS()})
			t.Cleanup(srv.Close)
			b := newHTTPSBackend(HTTPSBackendOptions{ServiceURL: srv.URL, TokenMode: HTTPSTokenNone})
			require.NoError(t, b.CheckAvailability())
			require.Equal(t, BackendModeWebDAV, b.BackendMode())
			return origin{backend: b}
		},
		"blob": func(t *testing.T) origin {
			fs, _ := newMemBlobFS(t)
			return origin{backend: &stubBackend{fs: fs}}
		},
		"posixv2": func(t *testing.T) origin {
			// The origin roots its storage with server_utils.OsRootFs, which
			// holds the directory open for the life of the process: on
			// Windows the test's directory could then not be removed.  The
			// entity tag comes from the layers above it.
			dir := t.TempDir()
			root := afero.NewBasePathFs(afero.NewOsFs(), dir)
			return origin{backend: newLocalBackend(newAferoFileSystem(newAutoCreateDirFs(root), "", nil), dir), storagePrefix: dir}
		},
	}
	for name, newOrigin := range backends {
		for _, cached := range []bool{false, true} {
			if cached && name == "posixv2" {
				continue // a POSIXv2 origin's storage is local; it is not cached
			}
			t.Run(fmt.Sprintf("%s/cached=%t", name, cached), func(t *testing.T) {
				o := newOrigin(t)
				backend := o.backend
				if cached {
					_, layer := newTestCacheLayer(t, backend.FileSystem(), time.Hour)
					backend = newCachedBackend(o.backend, layer)
				}
				handler := &webdav.Handler{FileSystem: backend.FileSystem(), LockSystem: webdav.NewMemLS()}
				const object = "/obj.txt"
				serve := func(method string, header map[string]string, body string) *httptest.ResponseRecorder {
					rec := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(rec)
					c.Request = httptest.NewRequest(method, object, strings.NewReader(body))
					for k, v := range header {
						c.Request.Header.Set(k, v)
					}
					req := withReadHint(c.Request.WithContext(t.Context()))
					c.Request = req
					if method == http.MethodGet {
						handleGetWithETag(c, handler, req, object, backend, o.storagePrefix, nil)
						return rec
					}
					cond, ok := checkPutPreconditions(c, backend, object)
					if ok {
						if cond.isSet() {
							req = req.WithContext(contextWithWriteCondition(req.Context(), cond))
						}
						handlePutWithETag(c, handler, req, object, backend, o.storagePrefix, cond.isSet())
					}
					return rec
				}
				read := func() string {
					rec := serve(http.MethodGet, nil, "")
					require.Equal(t, http.StatusOK, rec.Code)
					require.NotEmpty(t, rec.Header().Get("ETag"))
					return rec.Header().Get("ETag")
				}
				written := func(rec *httptest.ResponseRecorder) bool {
					return rec.Code == http.StatusCreated || rec.Code == http.StatusNoContent
				}

				require.True(t, written(serve(http.MethodPut, nil, "version one")))
				tag := read()
				assert.Equal(t, http.StatusPreconditionFailed, serve(http.MethodPut, map[string]string{"If-None-Match": tag}, "x").Code,
					"If-None-Match with the tag just read fails")
				assert.Equal(t, http.StatusPreconditionFailed, serve(http.MethodPut, map[string]string{"If-Match": `"stale"`}, "x").Code,
					"If-Match with another tag fails")
				rec := serve(http.MethodPut, map[string]string{"If-Match": tag}, "version two")
				assert.True(t, written(rec), "If-Match with the tag just read succeeds: %d %s", rec.Code, rec.Body.String())
				rec = serve(http.MethodPut, map[string]string{"If-None-Match": `"stale"`}, "version three")
				assert.True(t, written(rec), "If-None-Match with another tag succeeds: %d %s", rec.Code, rec.Body.String())
			})
		}
	}
}
