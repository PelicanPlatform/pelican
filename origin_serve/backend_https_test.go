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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/pelicanplatform/pelican/local_cache"
)

// ---------------------------------------------------------------------------
// HTTPSTokenMode / BackendMode constants
// ---------------------------------------------------------------------------

func TestHTTPSTokenModeConstants(t *testing.T) {
	assert.Equal(t, HTTPSTokenMode(0), HTTPSTokenNone)
	assert.Equal(t, HTTPSTokenMode(1), HTTPSTokenStatic)
	assert.Equal(t, HTTPSTokenMode(2), HTTPSTokenPassthrough)
	assert.Equal(t, HTTPSTokenMode(3), HTTPSTokenOAuth2)
}

func TestBackendModeConstants(t *testing.T) {
	assert.Equal(t, BackendMode(0), BackendModeUnknown)
	assert.Equal(t, BackendMode(1), BackendModeWebDAV)
	assert.Equal(t, BackendMode(2), BackendModeHTTP)
}

// ---------------------------------------------------------------------------
// Token passthrough context
// ---------------------------------------------------------------------------

func TestWithClientToken(t *testing.T) {
	ctx := context.Background()
	assert.Empty(t, tokenFromContext(ctx))

	ctx = WithClientToken(ctx, "my-token-123")
	assert.Equal(t, "my-token-123", tokenFromContext(ctx))
}

// ---------------------------------------------------------------------------
// simpleBearerAuth
// ---------------------------------------------------------------------------

func TestSimpleBearerAuth(t *testing.T) {
	auth := &simpleBearerAuth{tokenFunc: func() (string, error) { return "tok123", nil }}
	authenticator, body := auth.NewAuthenticator(nil)
	assert.Nil(t, body)
	assert.NotNil(t, authenticator)

	sba := authenticator.(*simpleBearerAuthenticator)

	// Authorize should set the header
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	err := sba.Authorize(nil, req, "")
	require.NoError(t, err)
	assert.Equal(t, "Bearer tok123", req.Header.Get("Authorization"))

	// Clone should return an equivalent authenticator
	cloned := sba.Clone()
	assert.IsType(t, &simpleBearerAuthenticator{}, cloned)

	// Close should succeed
	assert.NoError(t, sba.Close())

	// Verify always returns false
	ok, err := sba.Verify(nil, nil, "")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestSimpleBearerAuth_EmptyToken(t *testing.T) {
	auth := &simpleBearerAuth{tokenFunc: func() (string, error) { return "", nil }}
	authenticator, _ := auth.NewAuthenticator(nil)
	sba := authenticator.(*simpleBearerAuthenticator)

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	err := sba.Authorize(nil, req, "")
	require.NoError(t, err)
	// Should not set Authorization header with empty token
	assert.Empty(t, req.Header.Get("Authorization"))
}

func TestSimpleBearerAuth_TokenRefresh(t *testing.T) {
	// Verify that the tokenFunc is called on each Authorize, so
	// a refreshed token is used for subsequent requests.
	callCount := 0
	auth := &simpleBearerAuth{tokenFunc: func() (string, error) {
		callCount++
		return fmt.Sprintf("tok-%d", callCount), nil
	}}
	authenticator, _ := auth.NewAuthenticator(nil)
	sba := authenticator.(*simpleBearerAuthenticator)

	req1 := httptest.NewRequest(http.MethodGet, "/a", nil)
	require.NoError(t, sba.Authorize(nil, req1, ""))
	assert.Equal(t, "Bearer tok-1", req1.Header.Get("Authorization"))

	req2 := httptest.NewRequest(http.MethodGet, "/b", nil)
	require.NoError(t, sba.Authorize(nil, req2, ""))
	assert.Equal(t, "Bearer tok-2", req2.Header.Get("Authorization"))
}

// ---------------------------------------------------------------------------
// httpsFileInfo
// ---------------------------------------------------------------------------

func TestHTTPSFileInfo(t *testing.T) {
	fi := &httpsFileInfo{name: "test.txt", size: 100, isDir: false}
	assert.Equal(t, "test.txt", fi.Name())
	assert.Equal(t, int64(100), fi.Size())
	assert.Equal(t, os.FileMode(0644), fi.Mode())
	assert.False(t, fi.IsDir())
	assert.Nil(t, fi.Sys())
	assert.False(t, fi.ModTime().IsZero()) // zero modtime gets replaced

	fiDir := &httpsFileInfo{name: "dir", isDir: true}
	assert.True(t, fiDir.IsDir())

	fiEtag := &httpsFileInfo{name: "e.txt", etag: `"abc123"`}
	sys := fiEtag.Sys()
	require.NotNil(t, sys)
	info, ok := sys.(*HTTPSFileSysInfo)
	require.True(t, ok)
	assert.Equal(t, `"abc123"`, info.ETag)
}

// ---------------------------------------------------------------------------
// httpsReadDirFile
// ---------------------------------------------------------------------------

func TestHTTPSReadDirFile(t *testing.T) {
	entries := []os.FileInfo{
		&httpsFileInfo{name: "a.txt"},
		&httpsFileInfo{name: "b.txt"},
	}
	df := &httpsReadDirFile{name: "/listing", entries: entries}

	// Stat
	info, err := df.Stat()
	require.NoError(t, err)
	assert.True(t, info.IsDir())
	assert.Equal(t, "listing", info.Name())

	// Readdir
	result, err := df.Readdir(-1)
	require.NoError(t, err)
	assert.Len(t, result, 2)

	// Unsupported operations
	_, err = df.Read(nil)
	assert.Error(t, err)
	_, err = df.Seek(0, 0)
	assert.Error(t, err)
	_, err = df.Write(nil)
	assert.Error(t, err)
	require.NoError(t, df.Close())
}

func TestHTTPSReadDirFile_Partial(t *testing.T) {
	entries := []os.FileInfo{
		&httpsFileInfo{name: "a.txt"},
		&httpsFileInfo{name: "b.txt"},
		&httpsFileInfo{name: "c.txt"},
	}
	df := &httpsReadDirFile{name: "/dir", entries: entries}

	result, err := df.Readdir(2)
	require.NoError(t, err)
	assert.Len(t, result, 2)

	result2, err := df.Readdir(-1)
	require.NoError(t, err)
	assert.Len(t, result2, 1)
}

// ---------------------------------------------------------------------------
// httpsWriteFile — unit tests
// ---------------------------------------------------------------------------

func TestHTTPSWriteFile_UnsupportedOps(t *testing.T) {
	wf := &httpsWriteFile{name: "/test"}
	_, err := wf.Read(nil)
	assert.Error(t, err)
	_, err = wf.Readdir(-1)
	assert.Error(t, err)
}

func TestHTTPSWriteFile_NoOpSeek(t *testing.T) {
	wf := &httpsWriteFile{name: "/test"}

	// Seek to current offset (0) should succeed
	pos, err := wf.Seek(0, io.SeekStart)
	require.NoError(t, err)
	assert.Equal(t, int64(0), pos)

	pos, err = wf.Seek(0, io.SeekCurrent)
	require.NoError(t, err)
	assert.Equal(t, int64(0), pos)

	// Pretend 5 bytes were streamed through. We bypass Write here because
	// the streaming impl needs a real upstream + fs to start the PUT
	// goroutine; this test only exercises Seek's no-op semantics.
	wf.offset = 5

	// Seeking to current offset (5) should succeed
	pos, err = wf.Seek(5, io.SeekStart)
	require.NoError(t, err)
	assert.Equal(t, int64(5), pos)

	pos, err = wf.Seek(0, io.SeekCurrent)
	require.NoError(t, err)
	assert.Equal(t, int64(5), pos)

	pos, err = wf.Seek(0, io.SeekEnd)
	require.NoError(t, err)
	assert.Equal(t, int64(5), pos)

	// Non-current seek should fail
	_, err = wf.Seek(0, io.SeekStart)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "non-sequential")
}

func TestHTTPSWriteFile_Stat(t *testing.T) {
	wf := &httpsWriteFile{name: "/test.txt"}
	// Stat reports the cumulative bytes accepted by the pipe; the
	// streaming impl no longer keeps a buffer field, but it tracks the
	// offset so size reporting still works.
	wf.offset = 5
	info, err := wf.Stat()
	require.NoError(t, err)
	assert.Equal(t, "test.txt", info.Name())
	assert.Equal(t, int64(5), info.Size())
}

// TestHTTPSWriteFile_Streams asserts the streaming behavior of Write/Close:
// bytes flow to the wire as Write is called, not buffered until Close, so a
// multi-GB upload no longer requires multi-GB of RSS. We run with a body
// large enough that any in-memory buffering would be obvious, and we use
// a server that records each chunk and unblocks the test once it has
// observed bytes BEFORE Close was called.
func TestHTTPSWriteFile_Streams(t *testing.T) {
	const chunkSize = 64 * 1024
	const numChunks = 16

	receivedFirstChunk := make(chan struct{}, 1)
	var totalBytes int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodOptions:
			w.Header().Set("Allow", "GET, PUT, OPTIONS")
			w.WriteHeader(http.StatusOK)
		case http.MethodPut:
			defer r.Body.Close()
			buf := make([]byte, chunkSize)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					if totalBytes == 0 {
						// Signal the test that the upstream has actually
						// received bytes -- proving Write is flushing,
						// not buffering until Close.
						select {
						case receivedFirstChunk <- struct{}{}:
						default:
						}
					}
					totalBytes += int64(n)
				}
				if err == io.EOF {
					break
				}
				require.NoError(t, err)
			}
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL: server.URL,
		TokenMode:  HTTPSTokenNone,
	})
	require.NoError(t, backend.CheckAvailability())

	wf, err := backend.FileSystem().OpenFile(context.Background(), "/big.bin", os.O_CREATE|os.O_WRONLY, 0644)
	require.NoError(t, err)

	// Stream the body chunk-by-chunk. We deliberately wait between
	// chunks long enough that the upstream-side handler has time to
	// observe the first chunk; if the implementation regressed to
	// buffering until Close, that would never happen.
	chunk := bytes.Repeat([]byte{'A'}, chunkSize)
	for i := 0; i < numChunks; i++ {
		n, werr := wf.Write(chunk)
		require.NoError(t, werr)
		require.Equal(t, chunkSize, n)
		if i == 0 {
			// Allow the upstream goroutine time to read the first chunk
			// before we issue the rest. With the streaming impl the
			// channel fires; if not, the select below times out.
			select {
			case <-receivedFirstChunk:
			case <-time.After(5 * time.Second):
				t.Fatal("upstream never saw bytes before Close; Write is buffering instead of streaming")
			}
		}
	}
	require.NoError(t, wf.Close())
	assert.Equal(t, int64(chunkSize*numChunks), totalBytes)
}

// TestHTTPSWriteFile_EmptyPUT verifies that Close() with no preceding
// Write still issues a zero-byte PUT (correct webdav.FileSystem semantics
// for creating an empty file).
func TestHTTPSWriteFile_EmptyPUT(t *testing.T) {
	var sawPUT bool
	var receivedBytes int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodOptions:
			w.Header().Set("Allow", "GET, PUT, OPTIONS")
			w.WriteHeader(http.StatusOK)
		case http.MethodPut:
			sawPUT = true
			body, _ := io.ReadAll(r.Body)
			receivedBytes = len(body)
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL: server.URL,
		TokenMode:  HTTPSTokenNone,
	})
	require.NoError(t, backend.CheckAvailability())

	wf, err := backend.FileSystem().OpenFile(context.Background(), "/empty.bin", os.O_CREATE|os.O_WRONLY, 0644)
	require.NoError(t, err)
	require.NoError(t, wf.Close())
	assert.True(t, sawPUT, "Close on a never-written file must still issue a zero-byte PUT")
	assert.Equal(t, 0, receivedBytes)
}

// TestHTTPSWriteFile_PreflightMkdirOn409 verifies that with auto-mkdir
// enabled, the parent directory is created via MKCOL before the streamed
// PUT runs (so a 409-on-PUT is never seen even though we cannot retry
// the streamed body).
func TestHTTPSWriteFile_PreflightMkdirOn409(t *testing.T) {
	server, files := mockWebDAVServer()
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL:      server.URL,
		TokenMode:       HTTPSTokenNone,
		EnableAutoMkdir: true,
	})
	require.NoError(t, backend.CheckAvailability())

	// /deep/dir does not exist; without pre-flight MKCOL the streamed
	// PUT would receive 409 with no way to retry.
	wf, err := backend.FileSystem().OpenFile(context.Background(), "/deep/dir/file.txt", os.O_CREATE|os.O_WRONLY, 0644)
	require.NoError(t, err)
	_, err = wf.Write([]byte("streamed"))
	require.NoError(t, err)
	require.NoError(t, wf.Close())
	assert.Equal(t, []byte("streamed"), files["/deep/dir/file.txt"])
}

// ---------------------------------------------------------------------------
// httpsReadFile — unit tests
// ---------------------------------------------------------------------------

func TestHTTPSReadFile_Seek(t *testing.T) {
	body := io.NopCloser(strings.NewReader("0123456789"))
	rf := &httpsReadFile{
		name:          "/test.bin",
		body:          body,
		contentLength: 10,
	}
	defer rf.Close()

	// SeekStart
	pos, err := rf.Seek(5, io.SeekStart)
	require.NoError(t, err)
	assert.Equal(t, int64(5), pos)

	// SeekCurrent
	pos, err = rf.Seek(2, io.SeekCurrent)
	require.NoError(t, err)
	assert.Equal(t, int64(7), pos)

	// SeekEnd
	pos, err = rf.Seek(-3, io.SeekEnd)
	require.NoError(t, err)
	assert.Equal(t, int64(7), pos)
}

func TestHTTPSReadFile_Stat(t *testing.T) {
	body := io.NopCloser(strings.NewReader("content"))
	rf := &httpsReadFile{
		name:          "/data/file.txt",
		body:          body,
		contentLength: 7,
	}
	defer rf.Close()

	info, err := rf.Stat()
	require.NoError(t, err)
	assert.Equal(t, "file.txt", info.Name())
	assert.Equal(t, int64(7), info.Size())
	assert.False(t, info.IsDir())
}

func TestHTTPSReadFile_UnsupportedOps(t *testing.T) {
	body := io.NopCloser(strings.NewReader("x"))
	rf := &httpsReadFile{name: "/x", body: body}
	defer rf.Close()

	_, err := rf.Write(nil)
	assert.Error(t, err)
	_, err = rf.Readdir(-1)
	assert.Error(t, err)
}

// ---------------------------------------------------------------------------
// Static token reading
// ---------------------------------------------------------------------------

func TestHTTPSFileSystem_ReadStaticToken(t *testing.T) {
	t.Run("FromFile", func(t *testing.T) {
		dir := t.TempDir()
		tokFile := dir + "/token"
		require.NoError(t, os.WriteFile(tokFile, []byte("  mytoken  \n"), 0600))

		fs := &httpsFileSystem{staticTokenFile: tokFile, tokenMode: HTTPSTokenStatic}
		tok, err := fs.readStaticToken()
		require.NoError(t, err)
		assert.Equal(t, "mytoken", tok)
	})

	// A configured token that cannot be read must stop the request, not
	// let it go out without a token.
	t.Run("MissingFile", func(t *testing.T) {
		fs := &httpsFileSystem{staticTokenFile: "/nonexistent", tokenMode: HTTPSTokenStatic}
		_, err := fs.readStaticToken()
		var noTok *errNoUpstreamToken
		assert.ErrorAs(t, err, &noTok)
	})

	t.Run("EmptyFile", func(t *testing.T) {
		tokFile := filepath.Join(t.TempDir(), "token")
		require.NoError(t, os.WriteFile(tokFile, []byte(" \n"), 0600))
		fs := &httpsFileSystem{staticTokenFile: tokFile, tokenMode: HTTPSTokenStatic}
		_, err := fs.readStaticToken()
		var noTok *errNoUpstreamToken
		assert.ErrorAs(t, err, &noTok)
	})
}

// ---------------------------------------------------------------------------
// Integration test: HTTPS backend w/ a mock HTTP server
// ---------------------------------------------------------------------------

func TestHTTPSBackend_PlainHTTP_Integration(t *testing.T) {
	// Set up a simple in-memory file store served over HTTP
	store := map[string][]byte{
		"/data/hello.txt": []byte("Hello, World!"),
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodOptions:
			w.Header().Set("Allow", "GET, PUT, DELETE, HEAD, OPTIONS")
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			data, ok := store[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := store[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
			_, _ = w.Write(data)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			store[r.URL.Path] = body
			w.WriteHeader(http.StatusCreated)
		case http.MethodDelete:
			delete(store, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL: server.URL,
		TokenMode:  HTTPSTokenNone,
	})

	// Probe → should detect plain HTTP (no PROPFIND in Allow)
	require.NoError(t, backend.CheckAvailability())
	assert.Equal(t, BackendModeHTTP, backend.BackendMode())

	ctx := context.Background()
	fs := backend.FileSystem()

	// Stat existing file
	info, err := fs.Stat(ctx, "/data/hello.txt")
	require.NoError(t, err)
	assert.Equal(t, int64(13), info.Size())

	// Stat non-existent file
	_, err = fs.Stat(ctx, "/nope.txt")
	assert.ErrorIs(t, err, os.ErrNotExist)

	// Read existing file
	rf, err := fs.OpenFile(ctx, "/data/hello.txt", os.O_RDONLY, 0)
	require.NoError(t, err)
	data, err := io.ReadAll(rf)
	require.NoError(t, err)
	assert.Equal(t, "Hello, World!", string(data))
	rf.Close()

	// Write a new file
	wf, err := fs.OpenFile(ctx, "/data/new.txt", os.O_CREATE|os.O_WRONLY, 0644)
	require.NoError(t, err)
	_, err = wf.Write([]byte("new content"))
	require.NoError(t, err)
	require.NoError(t, wf.Close())

	// Verify it was stored
	assert.Equal(t, []byte("new content"), store["/data/new.txt"])

	// Delete
	require.NoError(t, fs.RemoveAll(ctx, "/data/new.txt"))
	_, exists := store["/data/new.txt"]
	assert.False(t, exists)

	// Read non-existent should return ErrNotExist
	_, err = fs.OpenFile(ctx, "/gone.txt", os.O_RDONLY, 0)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestHTTPSBackend_TokenPassthrough(t *testing.T) {
	var receivedAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Length", "5")
		_, _ = w.Write([]byte("hello"))
	}))
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL: server.URL,
		TokenMode:  HTTPSTokenPassthrough,
	})
	require.NoError(t, backend.CheckAvailability())

	ctx := WithClientToken(context.Background(), "client-bearer-xyz")
	rf, err := backend.FileSystem().OpenFile(ctx, "/test.txt", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer rf.Close()

	assert.Equal(t, "Bearer client-bearer-xyz", receivedAuth)
}

func TestHTTPSBackend_StaticToken(t *testing.T) {
	dir := t.TempDir()
	tokFile := dir + "/token"
	require.NoError(t, os.WriteFile(tokFile, []byte("static-tok"), 0600))

	var receivedAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL:      server.URL,
		TokenMode:       HTTPSTokenStatic,
		StaticTokenFile: tokFile,
	})
	require.NoError(t, backend.CheckAvailability())

	rf, err := backend.FileSystem().OpenFile(context.Background(), "/file.txt", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer rf.Close()

	assert.Equal(t, "Bearer static-tok", receivedAuth)
}

func TestHTTPSBackend_WebDAVProbe(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, PUT, DELETE, HEAD, OPTIONS, PROPFIND, MKCOL, MOVE, COPY")
			w.Header().Set("DAV", "1, 2")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL: server.URL,
		TokenMode:  HTTPSTokenNone,
	})
	require.NoError(t, backend.CheckAvailability())
	assert.Equal(t, BackendModeWebDAV, backend.BackendMode())
}

func TestHTTPSBackend_OPTIONSFails(t *testing.T) {
	// server that immediately closes so OPTIONS fails
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			// Force a connection close to trigger an error
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL: server.URL,
		TokenMode:  HTTPSTokenNone,
	})
	// Should not error — just defaults to HTTP mode
	require.NoError(t, backend.CheckAvailability())
	assert.Equal(t, BackendModeHTTP, backend.BackendMode())
}

func TestHTTPSBackend_NoChecksummer(t *testing.T) {
	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL: "https://example.com",
	})
	assert.Nil(t, backend.Checksummer())
}

func TestHTTPSBackend_StatETag(t *testing.T) {
	// Verify that ETag from HEAD responses is surfaced through Sys().
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodHead {
			w.Header().Set("ETag", `"abc-etag"`)
			w.Header().Set("Content-Length", "42")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL: server.URL,
		TokenMode:  HTTPSTokenNone,
	})
	require.NoError(t, backend.CheckAvailability())

	info, err := backend.FileSystem().Stat(context.Background(), "/file.txt")
	require.NoError(t, err)
	assert.Equal(t, int64(42), info.Size())

	sys := info.Sys()
	require.NotNil(t, sys)
	hsi, ok := sys.(*HTTPSFileSysInfo)
	require.True(t, ok)
	assert.Equal(t, `"abc-etag"`, hsi.ETag)
}

// ---------------------------------------------------------------------------
// davPath and upstreamURL tests
// ---------------------------------------------------------------------------

func TestHTTPSFileSystem_DavPath(t *testing.T) {
	fs := &httpsFileSystem{serviceURL: "https://example.com", storagePrefix: ""}
	assert.Equal(t, "/foo.txt", fs.davPath("/foo.txt"))
	assert.Equal(t, "/foo.txt", fs.davPath("foo.txt"))

	fs2 := &httpsFileSystem{serviceURL: "https://example.com", storagePrefix: "/prefix"}
	assert.Equal(t, "/prefix/bar.txt", fs2.davPath("/bar.txt"))
}

func TestHTTPSFileSystem_UpstreamURL(t *testing.T) {
	fs := &httpsFileSystem{serviceURL: "https://example.com", storagePrefix: ""}
	assert.Equal(t, "https://example.com/foo.txt", fs.upstreamURL("/foo.txt"))

	fs2 := &httpsFileSystem{serviceURL: "https://example.com", storagePrefix: "/pfx"}
	assert.Equal(t, "https://example.com/pfx/bar.txt", fs2.upstreamURL("/bar.txt"))
}

// ---------------------------------------------------------------------------
// getToken dispatch tests
// ---------------------------------------------------------------------------

func TestHTTPSFileSystem_GetToken(t *testing.T) {
	t.Run("None", func(t *testing.T) {
		fs := &httpsFileSystem{tokenMode: HTTPSTokenNone}
		tok, err := fs.getToken(context.Background())
		require.NoError(t, err)
		assert.Empty(t, tok)
	})

	t.Run("Passthrough", func(t *testing.T) {
		fs := &httpsFileSystem{tokenMode: HTTPSTokenPassthrough}
		ctx := WithClientToken(context.Background(), "pass-tok")
		tok, err := fs.getToken(ctx)
		require.NoError(t, err)
		assert.Equal(t, "pass-tok", tok)
	})

	// A client without a token makes an anonymous request upstream.
	t.Run("PassthroughEmpty", func(t *testing.T) {
		fs := &httpsFileSystem{tokenMode: HTTPSTokenPassthrough}
		tok, err := fs.getToken(context.Background())
		require.NoError(t, err)
		assert.Empty(t, tok)
	})

	t.Run("OAuth", func(t *testing.T) {
		fs := &httpsFileSystem{tokenMode: HTTPSTokenOAuth2, oauth2Source: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "oauth-tok"})}
		tok, err := fs.getToken(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "oauth-tok", tok)
	})

	// A backend that is meant to send a token and has none must fail.
	t.Run("OAuthNoSource", func(t *testing.T) {
		fs := &httpsFileSystem{tokenMode: HTTPSTokenOAuth2}
		_, err := fs.getToken(context.Background())
		var noTok *errNoUpstreamToken
		assert.ErrorAs(t, err, &noTok)
	})

	t.Run("OAuthSourceFails", func(t *testing.T) {
		fs := &httpsFileSystem{tokenMode: HTTPSTokenOAuth2, oauth2Source: failingTokenSource{}}
		_, err := fs.getToken(context.Background())
		var noTok *errNoUpstreamToken
		assert.ErrorAs(t, err, &noTok)
	})

	t.Run("OAuthEmptyToken", func(t *testing.T) {
		fs := &httpsFileSystem{tokenMode: HTTPSTokenOAuth2, oauth2Source: oauth2.StaticTokenSource(&oauth2.Token{})}
		_, err := fs.getToken(context.Background())
		var noTok *errNoUpstreamToken
		assert.ErrorAs(t, err, &noTok)
	})
}

type failingTokenSource struct{}

func (failingTokenSource) Token() (*oauth2.Token, error) {
	return nil, errors.New("token endpoint unreachable")
}

// ---------------------------------------------------------------------------
// HTTP-only backend: Mkdir and Rename should return errors
// ---------------------------------------------------------------------------

func TestHTTPSBackend_HTTPOnly_UnsupportedOps(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, PUT, DELETE, HEAD, OPTIONS")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL: server.URL,
		TokenMode:  HTTPSTokenNone,
	})
	require.NoError(t, backend.CheckAvailability())

	ctx := context.Background()
	err := backend.FileSystem().Mkdir(ctx, "/newdir", 0755)
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrNotSupported))

	err = backend.FileSystem().Rename(ctx, "/a", "/b")
	assert.Error(t, err)
	assert.True(t, errors.Is(err, ErrNotSupported))
}

// ---------------------------------------------------------------------------
// Auto-mkdir tests
// ---------------------------------------------------------------------------

// mockWebDAVServer creates an httptest.Server that simulates a WebDAV-capable
// server with in-memory storage.  It supports MKCOL, PUT, PROPFIND (stat), and
// OPTIONS.  PUT to paths whose parent directory hasn't been created via MKCOL
// returns 409 Conflict, matching standard WebDAV semantics.
func mockWebDAVServer() (*httptest.Server, map[string][]byte) {
	files := map[string][]byte{}
	dirs := map[string]bool{"/": true}

	// normalize strips trailing slashes (except for root "/")
	normalize := func(p string) string {
		for len(p) > 1 && p[len(p)-1] == '/' {
			p = p[:len(p)-1]
		}
		return p
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := normalize(r.URL.Path)
		switch r.Method {
		case http.MethodOptions:
			w.Header().Set("Allow", "GET, PUT, DELETE, HEAD, OPTIONS, PROPFIND, MKCOL, MOVE, COPY")
			w.Header().Set("DAV", "1, 2")
			w.WriteHeader(http.StatusOK)

		case "MKCOL":
			if dirs[p] {
				// Already exists
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			// Check parent exists
			parent := p
			if idx := strings.LastIndex(parent, "/"); idx >= 0 {
				parent = parent[:idx]
				if parent == "" {
					parent = "/"
				}
			}
			if !dirs[parent] {
				w.WriteHeader(http.StatusConflict)
				return
			}
			dirs[p] = true
			w.WriteHeader(http.StatusCreated)

		case http.MethodPut:
			// Check that parent directory exists
			parent := p
			if idx := strings.LastIndex(parent, "/"); idx >= 0 {
				parent = parent[:idx]
				if parent == "" {
					parent = "/"
				}
			}
			if !dirs[parent] {
				w.WriteHeader(http.StatusConflict)
				return
			}
			body, _ := io.ReadAll(r.Body)
			files[p] = body
			w.WriteHeader(http.StatusCreated)

		case "PROPFIND":
			if dirs[p] {
				// Return a minimal multistatus response indicating a directory
				w.Header().Set("Content-Type", "application/xml; charset=utf-8")
				w.WriteHeader(207) // Multi-Status
				fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>%s</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/></D:resourcetype>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>`, p)
				return
			}
			if _, ok := files[p]; ok {
				w.Header().Set("Content-Type", "application/xml; charset=utf-8")
				w.WriteHeader(207)
				fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>%s</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype />
        <D:getcontentlength>%d</D:getcontentlength>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>`, p, len(files[p]))
				return
			}
			w.WriteHeader(http.StatusNotFound)

		case http.MethodHead:
			if _, ok := files[p]; ok {
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(files[p])))
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)

		case http.MethodGet:
			if data, ok := files[p]; ok {
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
				_, _ = w.Write(data)
				return
			}
			w.WriteHeader(http.StatusNotFound)

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})), files
}

func TestHTTPSBackend_AutoMkdir_CreatesParentDirs(t *testing.T) {
	server, files := mockWebDAVServer()
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL:      server.URL,
		TokenMode:       HTTPSTokenNone,
		EnableAutoMkdir: true,
	})
	require.NoError(t, backend.CheckAvailability())
	assert.Equal(t, BackendModeWebDAV, backend.BackendMode())

	ctx := context.Background()
	fs := backend.FileSystem()

	// PUT a file into a deeply nested path that doesn't exist yet.
	// Without auto-mkdir this would fail with 409 Conflict.
	wf, err := fs.OpenFile(ctx, "/a/b/c/file.txt", os.O_CREATE|os.O_WRONLY, 0644)
	require.NoError(t, err)
	_, err = wf.Write([]byte("deep content"))
	require.NoError(t, err)
	require.NoError(t, wf.Close())

	// Verify the file was stored
	assert.Equal(t, []byte("deep content"), files["/a/b/c/file.txt"])
}

func TestHTTPSBackend_AutoMkdir_Disabled(t *testing.T) {
	server, _ := mockWebDAVServer()
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL:      server.URL,
		TokenMode:       HTTPSTokenNone,
		EnableAutoMkdir: false,
	})
	require.NoError(t, backend.CheckAvailability())

	ctx := context.Background()
	fs := backend.FileSystem()

	// Without auto-mkdir, PUT into a missing directory should fail.
	wf, err := fs.OpenFile(ctx, "/x/y/file.txt", os.O_CREATE|os.O_WRONLY, 0644)
	require.NoError(t, err)
	_, err = wf.Write([]byte("data"))
	require.NoError(t, err)
	err = wf.Close()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "409")
}

func TestHTTPSBackend_AutoMkdir_ExistingParent(t *testing.T) {
	server, files := mockWebDAVServer()
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL:      server.URL,
		TokenMode:       HTTPSTokenNone,
		EnableAutoMkdir: true,
	})
	require.NoError(t, backend.CheckAvailability())

	ctx := context.Background()
	fs := backend.FileSystem()

	// First create /existing via MKCOL
	require.NoError(t, fs.Mkdir(ctx, "/existing", 0755))

	// Now PUT under /existing/sub/file.txt — only "sub" needs to be created
	wf, err := fs.OpenFile(ctx, "/existing/sub/file.txt", os.O_CREATE|os.O_WRONLY, 0644)
	require.NoError(t, err)
	_, err = wf.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, wf.Close())

	assert.Equal(t, []byte("hello"), files["/existing/sub/file.txt"])
}

func TestHTTPSBackend_AutoMkdir_TopLevelFile(t *testing.T) {
	server, files := mockWebDAVServer()
	defer server.Close()

	backend := newHTTPSBackend(HTTPSBackendOptions{
		ServiceURL:      server.URL,
		TokenMode:       HTTPSTokenNone,
		EnableAutoMkdir: true,
	})
	require.NoError(t, backend.CheckAvailability())

	ctx := context.Background()
	fs := backend.FileSystem()

	// PUT at root level should work directly without needing auto-mkdir
	wf, err := fs.OpenFile(ctx, "/root-file.txt", os.O_CREATE|os.O_WRONLY, 0644)
	require.NoError(t, err)
	_, err = wf.Write([]byte("top level"))
	require.NoError(t, err)
	require.NoError(t, wf.Close())

	assert.Equal(t, []byte("top level"), files["/root-file.txt"])
}

func TestEnsureParentDirs_NoParent(t *testing.T) {
	// When the file is at the root, ensureParentDirs should be a no-op.
	fs := &httpsFileSystem{
		backendMode:     BackendModeWebDAV,
		enableAutoMkdir: true,
	}

	ctx := context.Background()
	assert.NoError(t, fs.ensureParentDirs(ctx, "/file.txt"))
	assert.NoError(t, fs.ensureParentDirs(ctx, "file.txt"))
}

func TestEnsureParentDirs_RequiresWebDAV(t *testing.T) {
	fs := &httpsFileSystem{
		backendMode:     BackendModeHTTP,
		enableAutoMkdir: true,
	}

	ctx := context.Background()
	err := fs.ensureParentDirs(ctx, "/a/b/file.txt")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "auto-mkdir requires WebDAV")
}

// A ranged read delivers bytes of the version asked for or none at all,
// whatever the server makes of the condition and the range.
func TestHTTPSReadVersionRange(t *testing.T) {
	const content = "0123456789"
	partial := func(etag string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if etag != "" {
				w.Header().Set("ETag", etag)
			}
			w.Header().Set("Content-Range", "bytes 2-5/10")
			w.WriteHeader(http.StatusPartialContent)
			fmt.Fprint(w, content[2:6])
		}
	}
	// conditional evaluates If-Match, but names no version in its answer.
	conditional := func(current string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if match := r.Header.Get("If-Match"); match != "" && match != current {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			partial("")(w, r)
		}
	}
	whole := func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, content) }
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}

	for _, tc := range []struct {
		name       string
		handler    http.HandlerFunc
		etag       string
		start, end int64
		want       string
		changed    bool // fails with ErrSourceVersionChanged
		fails      bool // fails otherwise
	}{
		{name: "current version", handler: partial(`"e-1"`), etag: `"e-1"`, start: 2, end: 5, want: "2345"},
		{name: "condition met", handler: conditional(`"e-1"`), etag: `"e-1"`, start: 2, end: 5, want: "2345"},
		{name: "unquoted tag", handler: conditional(`"e-1"`), etag: `e-1`, start: 2, end: 5, want: "2345"},
		{name: "condition not met", handler: conditional(`"e-2"`), etag: `"e-1"`, start: 2, end: 5, changed: true},
		{name: "condition ignored", handler: partial(`"e-2"`), etag: `"e-1"`, start: 2, end: 5, changed: true},
		{name: "object gone", handler: status(http.StatusNotFound), etag: `"e-1"`, start: 2, end: 5, changed: true},
		{name: "server error", handler: status(http.StatusBadGateway), etag: `"e-1"`, start: 2, end: 5, fails: true},
		{name: "range ignored", handler: whole, etag: `"e-1"`, start: 2, end: 5, fails: true},
		{name: "range ignored, from the start", handler: whole, etag: `"e-1"`, start: 0, end: 3, want: "0123"},
		{name: "another range", handler: partial(`"e-1"`), etag: `"e-1"`, start: 3, end: 5, fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)
			defer server.Close()
			backend := newHTTPSBackend(HTTPSBackendOptions{ServiceURL: server.URL, TokenMode: HTTPSTokenNone})

			var got bytes.Buffer
			err := backend.fs.ReadVersionRange(t.Context(), "/obj", &got, tc.start, tc.end, tc.etag)
			if tc.changed || tc.fails {
				require.Error(t, err)
				assert.Equal(t, tc.changed, errors.Is(err, local_cache.ErrSourceVersionChanged), err)
				assert.Empty(t, got.Bytes())
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.String())
		})
	}
}
