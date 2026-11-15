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
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"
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
