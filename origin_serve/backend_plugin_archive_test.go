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
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/archive"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/storage_plugin"
)

// fakeArchivePlugin is a plugin filesystem in front of an archive whose
// objects' localities the test sets.
type fakeArchivePlugin struct {
	webdav.FileSystem
	shape storage_plugin.ArchiveShape

	mu       sync.Mutex
	locality map[string][]archive.Locality // successive answers; the last repeats
	putHints map[string]map[string]string

	// backendFS is the origin's filesystem over this plugin, once a test
	// has made one.
	backendFS webdav.FileSystem
}

func newFakeArchivePlugin() *fakeArchivePlugin {
	return &fakeArchivePlugin{
		FileSystem: webdav.NewMemFS(),
		shape:      storage_plugin.ArchiveBackendBuffered,
		locality:   map[string][]archive.Locality{},
		putHints:   map[string]map[string]string{},
	}
}

func (p *fakeArchivePlugin) ArchiveCapabilities() storage_plugin.ArchiveCapabilities {
	return storage_plugin.ArchiveCapabilities{Shape: p.shape, LocalityOnStat: true, LocalityInListings: true}
}

func (p *fakeArchivePlugin) Locality(ctx context.Context, name string) (archive.Locality, error) {
	info, err := p.FileSystem.Stat(ctx, name)
	if err != nil {
		return archive.Locality{}, err
	}
	if info.IsDir() {
		return archive.Locality{}, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	answers := p.locality[name]
	switch len(answers) {
	case 0:
		return archive.LocalityOnline, nil
	case 1:
		return answers[0], nil
	}
	p.locality[name] = answers[1:]
	return answers[0], nil
}

func (p *fakeArchivePlugin) setLocality(name string, answers ...archive.Locality) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.locality[name] = answers
}

func (p *fakeArchivePlugin) Recall(ctx context.Context, batch []storage_plugin.RecallItem, done func(string, error)) {
}

func (p *fakeArchivePlugin) Release(context.Context, []string) error { return nil }

func (p *fakeArchivePlugin) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if flag&os.O_CREATE != 0 {
		p.mu.Lock()
		p.putHints[name] = storage_plugin.ArchiveHints(ctx)
		p.mu.Unlock()
	}
	return p.FileSystem.OpenFile(ctx, name, flag, perm)
}

// countingPlugin serves a plugin handler, counting the requests of each
// method and path that reach it.
type countingPlugin struct {
	inner http.Handler
	mu    sync.Mutex
	seen  map[string]int
}

func (c *countingPlugin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	c.seen[r.Method+" "+r.URL.Path]++
	c.mu.Unlock()
	c.inner.ServeHTTP(w, r)
}

func (c *countingPlugin) count(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seen[key]
}

// serveCountingPlugin serves fs as a plugin on a fresh socket, without
// descriptor passing, and returns the socket and the request counter.
func serveCountingPlugin(t *testing.T, fs webdav.FileSystem) (string, *countingPlugin) {
	t.Helper()
	socket := shortSocketPath(t)
	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	counter := &countingPlugin{inner: storage_plugin.NewHandler(fs), seen: map[string]int{}}
	srv := &http.Server{Handler: counter}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return socket, counter
}

func TestPluginArchiveDeclarationChecked(t *testing.T) {
	skipPluginTestsOnWindows(t)
	ctx := context.Background()
	settings := &server_utils.OriginExportArchive{Hints: map[string]string{"pelican.restoretier": "Bulk", "family": "raw"}}

	// A plugin that fronts no archive cannot serve an Archive block.
	plain := webdav.NewMemFS()
	socket, _ := serveCountingPlugin(t, plain)
	b := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/"})
	_, err := b.enableArchive(ctx, "/tape", settings)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not declare archive support")
	assert.Nil(t, b.fs.archiveExport)

	// Nor, yet, can one that needs the origin to hold its online copies.
	fake := newFakeArchivePlugin()
	fake.shape = storage_plugin.ArchiveOriginBuffered
	socket, _ = serveCountingPlugin(t, fake)
	b = newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/"})
	_, err = b.enableArchive(ctx, "/tape", settings)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "origin-buffered")

	fake = newFakeArchivePlugin()
	socket, _ = serveCountingPlugin(t, fake)
	b = newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/"})
	caps, err := b.enableArchive(ctx, "/tape", settings)
	require.NoError(t, err)
	assert.Equal(t, storage_plugin.ArchiveBackendBuffered, caps.Shape)
	assert.True(t, caps.LocalityInListings)
	require.NotNil(t, b.fs.archiveExport)
	assert.Equal(t, map[string]string{"pelican.restoreTier": "Bulk", "family": "raw"}, b.fs.archiveExport.hints)
	assert.Equal(t, BackendModeWebDAV, b.fs.backendMode)

	// Hints Pelican does not define are refused before anything is asked.
	_, err = b.enableArchive(ctx, "/tape", &server_utils.OriginExportArchive{Hints: map[string]string{"pelican.nonsense": "x"}})
	assert.ErrorContains(t, err, "Archive.Hints")
}

// newPluginArchiveEngine serves an archive plugin's /export directory as the
// export /tape, through the handler the origin uses.
func newPluginArchiveEngine(t *testing.T) (*gin.Engine, *fakeArchivePlugin, *countingPlugin) {
	t.Helper()
	skipPluginTestsOnWindows(t)
	gin.SetMode(gin.TestMode)
	fake := newFakeArchivePlugin()
	ctx := context.Background()
	require.NoError(t, fake.Mkdir(ctx, "/export", 0o755))
	writeMemFile(t, fake.FileSystem, "/export/cold", "cold data")
	writeMemFile(t, fake.FileSystem, "/export/hot", "hot data")
	writeMemFile(t, fake.FileSystem, "/export/flip", "flip data")
	writeMemFile(t, fake.FileSystem, "/export/warm", "warm data")
	fake.setLocality("/export/cold", archive.LocalityNearline)
	fake.setLocality("/export/hot", archive.LocalityOnlineNearline)

	socket, counter := serveCountingPlugin(t, fake)
	b := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/export"})
	_, err := b.enableArchive(ctx, "/tape", &server_utils.OriginExportArchive{
		Hints: map[string]string{"family": "default-family", "activity": "t0"},
	})
	require.NoError(t, err)

	fake.backendFS = b.FileSystem()
	engine := gin.New()
	handler := &webdav.Handler{FileSystem: b.FileSystem(), LockSystem: webdav.NewMemLS(), Prefix: "/tape"}
	handle := exportRequestHandler(b, handler, "/tape", "/tape")
	group := engine.Group("/tape")
	group.Any("/*path", handle)
	group.Handle("PROPFIND", "/*path", handle)
	return engine, fake, counter
}

func TestPluginArchiveReads(t *testing.T) {
	engine, fake, counter := newPluginArchiveEngine(t)

	// A nearline object is refused without asking the plugin for it.
	rec := serveArchiveRequest(engine, http.MethodGet, "/tape/cold", nil, nil)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "nearline", rec.Header().Get(archive.LocalityHeader))
	var problem archive.Problem
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &problem))
	assert.Equal(t, archive.ProblemNearline, problem.Type)
	assert.Zero(t, counter.count("GET /export/cold"), "the read reached the plugin")

	rec = serveArchiveRequest(engine, http.MethodHead, "/tape/cold", nil, nil)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "9", rec.Header().Get("Content-Length"))
	assert.Equal(t, "nearline", rec.Header().Get(archive.LocalityHeader))

	rec = serveArchiveRequest(engine, http.MethodGet, "/tape/hot", nil, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "hot data", rec.Body.String())
	assert.Equal(t, "online, nearline", rec.Header().Get(archive.LocalityHeader))

	rec = serveArchiveRequest(engine, http.MethodGet, "/tape/hot", nil, map[string]string{"Range": "bytes=4-"})
	require.Equal(t, http.StatusPartialContent, rec.Code, rec.Body.String())
	assert.Equal(t, "data", rec.Body.String())

	rec = serveArchiveRequest(engine, http.MethodGet, "/tape/missing", nil, nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// An object that goes nearline between the open and the read fails
	// the read as nearline, from the plugin's own answer.  (Through the
	// WebDAV handler the client would see a truncated 200: a failed read
	// is not reported once http.ServeContent has started.)
	fake.setLocality("/export/flip", archive.LocalityOnline, archive.LocalityNearline)
	f, err := fake.backendFS.OpenFile(context.Background(), "/flip", os.O_RDONLY, 0)
	require.NoError(t, err)
	_, err = io.ReadAll(f)
	assert.ErrorIs(t, err, archive.ErrNearline)
	require.NoError(t, f.Close())
	assert.Equal(t, 1, counter.count("GET /export/flip"))

	// A listing reports each object's locality.
	rec = serveArchiveRequest(engine, "PROPFIND", "/tape/", strings.NewReader(
		`<?xml version="1.0"?><propfind xmlns="DAV:"><allprop/></propfind>`), map[string]string{"Depth": "1"})
	require.Equal(t, http.StatusMultiStatus, rec.Code, rec.Body.String())
	listing := rec.Body.String()
	assert.Contains(t, listing, archive.WebDAVNamespace)
	assert.Contains(t, listing, ">nearline<")
	assert.Contains(t, listing, ">online, nearline<")
	assert.Contains(t, listing, ">online<")
}

func TestPluginArchiveWriteHints(t *testing.T) {
	engine, fake, _ := newPluginArchiveEngine(t)

	// The client's hints add to the export's, which win.
	rec := serveArchiveRequest(engine, http.MethodPut, "/tape/new", strings.NewReader("new data"),
		map[string]string{archive.HintsHeader: `family="raw-o4", copies=2`})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	fake.mu.Lock()
	assert.Equal(t, map[string]string{"family": "default-family", "copies": "2", "activity": "t0"}, fake.putHints["/export/new"])
	fake.mu.Unlock()

	// Without hints, the export's still go.
	rec = serveArchiveRequest(engine, http.MethodPut, "/tape/plain", strings.NewReader("data"), nil)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	fake.mu.Lock()
	assert.Equal(t, map[string]string{"family": "default-family", "activity": "t0"}, fake.putHints["/export/plain"])
	fake.mu.Unlock()

	// Hints that cannot be used are refused before the body is sent.
	for _, bad := range []string{`pelican.unknown="x"`, `family=(a b)`} {
		rec = serveArchiveRequest(engine, http.MethodPut, "/tape/bad", strings.NewReader("data"),
			map[string]string{archive.HintsHeader: bad})
		assert.Equal(t, http.StatusBadRequest, rec.Code, bad)
	}
	_, err := fake.Stat(context.Background(), "/export/bad")
	assert.ErrorIs(t, err, os.ErrNotExist)
}
