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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/storage_plugin"
)

func skipPluginTestsOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("storage plugin tests use Unix sockets the way an origin on Linux or macOS does")
	}
}

// shortSocketPath returns a socket path in a fresh directory.  t.TempDir
// paths can exceed the ~100-byte limit on Unix socket names on macOS.
func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sp")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "p.sock")
}

// serveTestPlugin serves fs as a storage plugin on socketPath until the test
// ends.  The socket accepts connections as soon as this returns.
func serveTestPlugin(t *testing.T, socketPath string, fs webdav.FileSystem) {
	t.Helper()
	l, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- storage_plugin.ServeListener(ctx, l, fs) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-done)
	})
}

func writeMemFile(t *testing.T, fs webdav.FileSystem, name, content string) {
	t.Helper()
	f, err := fs.OpenFile(context.Background(), name, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	require.NoError(t, err)
	_, err = f.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

func readAt(t *testing.T, fs webdav.FileSystem, name string, offset int64) string {
	t.Helper()
	f, err := fs.OpenFile(context.Background(), name, os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()
	_, err = f.Seek(offset, io.SeekStart)
	require.NoError(t, err)
	b, err := io.ReadAll(f)
	require.NoError(t, err)
	return string(b)
}

func TestPluginBackendFilesystem(t *testing.T) {
	skipPluginTestsOnWindows(t)
	socket := shortSocketPath(t)
	mem := webdav.NewMemFS()
	require.NoError(t, mem.Mkdir(context.Background(), "/export", 0o755))
	serveTestPlugin(t, socket, mem)

	b := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/export"})
	require.NoError(t, b.CheckAvailability())
	assert.Equal(t, BackendModeWebDAV, b.fs.backendMode)
	fs := b.FileSystem()
	ctx := context.Background()

	// A write lands under the export's storage prefix in the plugin, with
	// missing parents created on the way.
	writeMemFile(t, fs, "/dir/hello.txt", "hello, world")
	info, err := mem.Stat(ctx, "/export/dir/hello.txt")
	require.NoError(t, err)
	assert.EqualValues(t, len("hello, world"), info.Size())

	info, err = fs.Stat(ctx, "/dir/hello.txt")
	require.NoError(t, err)
	assert.EqualValues(t, len("hello, world"), info.Size())
	assert.False(t, info.IsDir())

	assert.Equal(t, "hello, world", readAt(t, fs, "/dir/hello.txt", 0))
	assert.Equal(t, "world", readAt(t, fs, "/dir/hello.txt", 7))

	dir, err := fs.OpenFile(ctx, "/dir", os.O_RDONLY, 0)
	require.NoError(t, err)
	entries, err := dir.Readdir(-1)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "hello.txt", entries[0].Name())

	require.NoError(t, fs.RemoveAll(ctx, "/dir/hello.txt"))
	_, err = fs.Stat(ctx, "/dir/hello.txt")
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// TestPluginBackendRangeGet serves the backend through the same WebDAV
// handler the origin uses, so a client's Range request exercises the
// Seek-then-Read path end to end.
func TestPluginBackendRangeGet(t *testing.T) {
	skipPluginTestsOnWindows(t)
	socket := shortSocketPath(t)
	mem := webdav.NewMemFS()
	writeMemFile(t, mem, "/obj", "0123456789")
	serveTestPlugin(t, socket, mem)

	b := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/"})
	require.NoError(t, b.CheckAvailability())
	handler := &webdav.Handler{FileSystem: b.FileSystem(), LockSystem: webdav.NewMemLS()}

	req := httptest.NewRequest(http.MethodGet, "/obj", nil)
	req.Header.Set("Range", "bytes=4-6")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusPartialContent, rec.Code)
	assert.Equal(t, "456", rec.Body.String())
}

func TestPluginBackendUnavailableUntilListening(t *testing.T) {
	skipPluginTestsOnWindows(t)
	socket := shortSocketPath(t)
	b := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/"})

	err := b.CheckAvailability()
	require.Error(t, err)
	var coder server_utils.HTTPStatusCoder
	require.ErrorAs(t, err, &coder)
	assert.Equal(t, http.StatusServiceUnavailable, coder.HTTPStatusCode())

	serveTestPlugin(t, socket, webdav.NewMemFS())
	require.NoError(t, b.CheckAvailability())
	assert.Equal(t, BackendModeWebDAV, b.fs.backendMode,
		"a failed probe must not settle on plain HTTP the way the httpsv2 backend does")
}

// digestFS adds checksums to a memory filesystem.
type digestFS struct {
	webdav.FileSystem
}

func (digestFS) Digests(_ context.Context, name string, algorithms []string) ([]string, error) {
	if name != "/export/obj" {
		return nil, os.ErrNotExist
	}
	var out []string
	for _, a := range algorithms {
		switch a {
		case "crc32c":
			out = append(out, "crc32c=deadbeef")
		case "md5":
			out = append(out, "md5=XUFAKrxLKna5cZ2REBfFkg==")
		}
	}
	return out, nil
}

func TestPluginBackendChecksums(t *testing.T) {
	skipPluginTestsOnWindows(t)
	socket := shortSocketPath(t)
	mem := webdav.NewMemFS()
	require.NoError(t, mem.Mkdir(context.Background(), "/export", 0o755))
	writeMemFile(t, mem, "/export/obj", "hello")
	serveTestPlugin(t, socket, digestFS{mem})

	b := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/export"})
	require.NoError(t, b.CheckAvailability())
	cs := b.Checksummer()
	require.NotNil(t, cs)

	digests, err := cs.GetDigests("/obj", "md5, crc32c")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"md5=XUFAKrxLKna5cZ2REBfFkg==", "crc32c=deadbeef"}, digests)

	digests, err = cs.GetDigests("/obj", "sha-512")
	require.NoError(t, err)
	assert.Empty(t, digests)

	// No Digester means no digests, not an error.
	plainSocket := shortSocketPath(t)
	serveTestPlugin(t, plainSocket, mem)
	plain := newPluginBackend(pluginBackendOptions{SocketPath: plainSocket, StoragePrefix: "/export"})
	require.NoError(t, plain.CheckAvailability())
	digests, err = plain.Checksummer().GetDigests("/obj", "md5")
	require.NoError(t, err)
	assert.Empty(t, digests)
}

// fakeStorage stands in for the remote storage API a plugin delegates to.
// It serves one object by range GET and accepts only the current signature.
type fakeStorage struct {
	content string

	mu        sync.Mutex
	signature string
	ranges    []string
	leaked    []string // client request headers that reached the storage
}

// clientHeaders are headers of the client's request that must never reach a
// delegation's target.
var clientHeaders = []string{"Authorization", "X-Pelican-JobId", "X-Pelican-Timeout"}

func leakedHeaders(h http.Header) []string {
	var out []string
	for _, k := range clientHeaders {
		if h.Get(k) != "" {
			out = append(out, k)
		}
	}
	return out
}

func (s *fakeStorage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	sig := s.signature
	s.ranges = append(s.ranges, r.Header.Get("Range"))
	s.leaked = append(s.leaked, leakedHeaders(r.Header)...)
	s.mu.Unlock()
	if r.Header.Get("X-Signature") != sig {
		http.Error(w, "bad signature", http.StatusForbidden)
		return
	}
	http.ServeContent(w, r, "obj", time.Time{}, strings.NewReader(s.content))
}

func (s *fakeStorage) rotate(sig string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signature = sig
}

func (s *fakeStorage) seenRanges() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ranges...)
}

// delegatingFS delegates every read of /obj to a fakeStorage, signing it
// with the storage's current signature.
type delegatingFS struct {
	webdav.FileSystem
	storageURL string
	storage    *fakeStorage
	calls      atomic.Int32
}

func (f *delegatingFS) DelegateRead(_ context.Context, name string) (*storage_plugin.DelegatedRead, error) {
	if name != "/obj" {
		return nil, nil
	}
	f.calls.Add(1)
	f.storage.mu.Lock()
	sig := f.storage.signature
	f.storage.mu.Unlock()
	return &storage_plugin.DelegatedRead{
		URL:    f.storageURL + "/bucket/obj",
		Header: map[string]string{"X-Signature": sig},
	}, nil
}

func TestPluginBackendDelegatedRead(t *testing.T) {
	skipPluginTestsOnWindows(t)
	// Longer than rewindLimit, so a seek back to an early offset after
	// reading it all goes upstream again rather than to the kept start.
	content := strings.Repeat("bytes from the storage service; ", 20)

	storage := &fakeStorage{content: content, signature: "v1"}
	storageSrv := httptest.NewTLSServer(storage)
	t.Cleanup(storageSrv.Close)

	// The plugin's own copy has the right size but the wrong bytes, so a
	// read that came through the plugin would be caught.
	mem := webdav.NewMemFS()
	writeMemFile(t, mem, "/obj", strings.Repeat("x", len(content)))
	plugin := &delegatingFS{FileSystem: mem, storageURL: storageSrv.URL, storage: storage}
	socket := shortSocketPath(t)
	serveTestPlugin(t, socket, plugin)

	b := newPluginBackend(pluginBackendOptions{
		SocketPath:     socket,
		StoragePrefix:  "/",
		DelegateClient: storageSrv.Client(),
	})
	require.NoError(t, b.CheckAvailability())

	// The client's request carried Pelican headers, which the origin
	// forwards to the plugin but must not send to the storage.
	ctx := server_utils.WithPelicanHeaders(context.Background(), &server_utils.PelicanHeaders{JobId: "job-7", Timeout: "30s"})
	f, err := b.FileSystem().OpenFile(ctx, "/obj", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()

	readFrom := func(offset int64) string {
		_, err := f.Seek(offset, io.SeekStart)
		require.NoError(t, err)
		got, err := io.ReadAll(f)
		require.NoError(t, err)
		return string(got)
	}

	assert.Equal(t, content[6:], readFrom(6))
	assert.Equal(t, content, readFrom(0))
	assert.EqualValues(t, 1, plugin.calls.Load(), "a delegation is reused for later ranges of the same open file")
	assert.Equal(t, []string{"bytes=6-", "bytes=0-"}, storage.seenRanges())

	// Once the storage stops honoring the delegation, the origin asks the
	// plugin for a fresh one and carries on.
	storage.rotate("v2")
	assert.Equal(t, content[3:], readFrom(3))
	assert.EqualValues(t, 2, plugin.calls.Load())
	assert.Equal(t, []string{"bytes=6-", "bytes=0-", "bytes=3-", "bytes=3-"}, storage.seenRanges())

	storage.mu.Lock()
	defer storage.mu.Unlock()
	assert.Empty(t, storage.leaked, "nothing from the client's request reaches the storage")
}

func TestPluginBackendDelegationNotRetriedForever(t *testing.T) {
	skipPluginTestsOnWindows(t)
	storage := &fakeStorage{content: "data", signature: "never-matches"}
	storageSrv := httptest.NewTLSServer(storage)
	t.Cleanup(storageSrv.Close)

	mem := webdav.NewMemFS()
	writeMemFile(t, mem, "/obj", "data")
	plugin := &delegatingFS{FileSystem: mem, storageURL: storageSrv.URL, storage: &fakeStorage{signature: "wrong"}}
	socket := shortSocketPath(t)
	serveTestPlugin(t, socket, plugin)

	b := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/", DelegateClient: storageSrv.Client()})
	require.NoError(t, b.CheckAvailability())
	f, err := b.FileSystem().OpenFile(context.Background(), "/obj", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()

	_, err = io.ReadAll(f)
	require.ErrorContains(t, err, "403")
	assert.EqualValues(t, 1, plugin.calls.Load())
}

func TestDelegationUsable(t *testing.T) {
	now := time.Now()
	assert.True(t, delegationUsable(&storage_plugin.DelegatedRead{}, now), "no expiry means reusable")
	assert.True(t, delegationUsable(&storage_plugin.DelegatedRead{Expires: now.Add(time.Minute)}, now))
	assert.False(t, delegationUsable(&storage_plugin.DelegatedRead{Expires: now.Add(time.Second)}, now),
		"a delegation about to expire is not reused")
	assert.False(t, delegationUsable(&storage_plugin.DelegatedRead{Expires: now.Add(-time.Minute)}, now))
}

func TestRefuseInsecureRedirect(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://storage.example/obj", nil)
	assert.Error(t, refuseInsecureRedirect(req, nil))
	req = httptest.NewRequest(http.MethodGet, "https://storage.example/obj", nil)
	assert.NoError(t, refuseInsecureRedirect(req, nil))
}
