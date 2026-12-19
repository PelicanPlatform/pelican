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
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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

// chunkedContent is the object the chunked tests read: 100 distinct-looking
// bytes, so a read from the wrong offset shows.
var chunkedContent = func() string {
	var b strings.Builder
	for i := range 100 {
		b.WriteByte("abcdefghijklmnopqrstuvwxyz0123456789"[i%36])
	}
	return b.String()
}()

// chunkedStorage stands in for a storage API that keeps an object in pieces:
// /p0 holds bytes 0-29, /blob holds bytes 30-69 between unrelated data, and
// /p2 holds bytes 70-99.  /blob also needs its own key.
type chunkedStorage struct {
	objects map[string]string

	mu        sync.Mutex
	signature string
	requests  []string
	leaked    []string
}

func newChunkedStorage() *chunkedStorage {
	return &chunkedStorage{
		objects: map[string]string{
			"/p0":   chunkedContent[:30],
			"/blob": "HEADERJUNK" + chunkedContent[30:70] + "TRAILINGJUNK",
			"/p2":   chunkedContent[70:],
		},
		signature: "v1",
	}
}

func (s *chunkedStorage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	sig := s.signature
	s.requests = append(s.requests, r.URL.Path+" "+r.Header.Get("Range"))
	s.leaked = append(s.leaked, leakedHeaders(r.Header)...)
	s.mu.Unlock()
	content, ok := s.objects[r.URL.Path]
	switch {
	case !ok:
		http.NotFound(w, r)
	case r.Header.Get("X-Signature") != sig:
		http.Error(w, "bad signature", http.StatusForbidden)
	case r.URL.Path == "/blob" && r.Header.Get("X-Blob-Key") != "k":
		http.Error(w, "blob needs its key", http.StatusForbidden)
	default:
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(content))
	}
}

func (s *chunkedStorage) rotate(sig string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signature = sig
}

// takeRequests returns the requests seen since the last call.
func (s *chunkedStorage) takeRequests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.requests
	s.requests = nil
	return r
}

// chunkDelegatingFS answers every read of /obj with a chunk map over a
// chunkedStorage, signed with its current signature.  chunks, when set,
// replaces the map.
type chunkDelegatingFS struct {
	webdav.FileSystem
	storageURL string
	storage    *chunkedStorage
	chunks     []storage_plugin.DelegatedChunk
	calls      atomic.Int32
}

func (f *chunkDelegatingFS) DelegateRead(_ context.Context, name string) (*storage_plugin.DelegatedRead, error) {
	if name != "/obj" {
		return nil, nil
	}
	f.calls.Add(1)
	f.storage.mu.Lock()
	sig := f.storage.signature
	f.storage.mu.Unlock()
	chunks := f.chunks
	if chunks == nil {
		chunks = []storage_plugin.DelegatedChunk{
			{Offset: 0, Length: 30, URL: f.storageURL + "/p0"},
			{Offset: 30, Length: 40, URL: f.storageURL + "/blob", Start: 10, Header: map[string]string{"X-Blob-Key": "k"}},
			{Offset: 70, Length: 30, URL: f.storageURL + "/p2"},
		}
	}
	return &storage_plugin.DelegatedRead{Chunks: chunks, Header: map[string]string{"X-Signature": sig}}, nil
}

// newChunkedBackend serves /obj from a plugin that delegates it in chunks.
// The plugin's own copy is the right size but all 'x', so a read that came
// through the plugin would show.
func newChunkedBackend(t *testing.T, chunks func(storageURL string) []storage_plugin.DelegatedChunk) (*pluginBackend, *chunkDelegatingFS, *chunkedStorage) {
	t.Helper()
	skipPluginTestsOnWindows(t)
	storage := newChunkedStorage()
	srv := httptest.NewTLSServer(storage)
	t.Cleanup(srv.Close)

	mem := webdav.NewMemFS()
	writeMemFile(t, mem, "/obj", strings.Repeat("x", len(chunkedContent)))
	plugin := &chunkDelegatingFS{FileSystem: mem, storageURL: srv.URL, storage: storage}
	if chunks != nil {
		plugin.chunks = chunks(srv.URL)
	}
	socket := shortSocketPath(t)
	serveTestPlugin(t, socket, plugin)

	b := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/", DelegateClient: srv.Client()})
	require.NoError(t, b.CheckAvailability())
	return b, plugin, storage
}

func TestPluginBackendChunkedDelegation(t *testing.T) {
	b, plugin, storage := newChunkedBackend(t, nil)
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

	assert.Equal(t, chunkedContent, readFrom(0))
	assert.Equal(t, []string{"/p0 bytes=0-29", "/blob bytes=10-49", "/p2 bytes=0-29"}, storage.takeRequests(),
		"each chunk is fetched by a bounded range at its own offsets")

	assert.Equal(t, chunkedContent[45:], readFrom(45))
	assert.Equal(t, []string{"/blob bytes=25-49", "/p2 bytes=0-29"}, storage.takeRequests(),
		"a read starting mid-chunk starts at the matching offset in the target")

	assert.Equal(t, chunkedContent[70:], readFrom(70))
	assert.Equal(t, []string{"/p2 bytes=0-29"}, storage.takeRequests())

	assert.Empty(t, readFrom(100))
	assert.Empty(t, storage.takeRequests(), "a read at the end of the object fetches nothing")

	assert.EqualValues(t, 1, plugin.calls.Load(), "one chunk map serves every range of the open file")
	storage.mu.Lock()
	defer storage.mu.Unlock()
	assert.Empty(t, storage.leaked, "nothing from the client's request reaches the storage")
}

// TestPluginBackendChunkedRefreshAtBoundary checks that a chunk map refused
// partway through a read is refreshed when the read crosses into the next
// chunk, and the read carries on.
func TestPluginBackendChunkedRefreshAtBoundary(t *testing.T) {
	b, plugin, storage := newChunkedBackend(t, nil)
	f, err := b.FileSystem().OpenFile(context.Background(), "/obj", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()

	first := make([]byte, 30)
	_, err = io.ReadFull(f, first)
	require.NoError(t, err)
	storage.rotate("v2")
	rest, err := io.ReadAll(f)
	require.NoError(t, err)

	assert.Equal(t, chunkedContent, string(first)+string(rest))
	assert.EqualValues(t, 2, plugin.calls.Load())
	assert.Equal(t, []string{"/p0 bytes=0-29", "/blob bytes=10-49", "/blob bytes=10-49", "/p2 bytes=0-29"},
		storage.takeRequests())
}

func TestPluginBackendChunkedErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		chunks func(storageURL string) []storage_plugin.DelegatedChunk
		want   string
	}{
		"map shorter than the object": {
			chunks: func(u string) []storage_plugin.DelegatedChunk {
				return []storage_plugin.DelegatedChunk{{Offset: 0, Length: 99, URL: u + "/p0"}}
			},
			want: "covers 99 bytes of an object that lists as 100",
		},
		"map with a gap": {
			chunks: func(u string) []storage_plugin.DelegatedChunk {
				return []storage_plugin.DelegatedChunk{
					{Offset: 0, Length: 30, URL: u + "/p0"},
					{Offset: 40, Length: 60, URL: u + "/p2"},
				}
			},
			// The SDK will not send a map that fails Validate, which the
			// origin also runs on what it receives.
			want: "status 500",
		},
		"target holds less than its chunk": {
			chunks: func(u string) []storage_plugin.DelegatedChunk {
				return []storage_plugin.DelegatedChunk{
					{Offset: 0, Length: 70, URL: u + "/p0"}, // /p0 has 30 bytes
					{Offset: 70, Length: 30, URL: u + "/p2"},
				}
			},
			want: "ended 40 bytes early",
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, _, _ := newChunkedBackend(t, tc.chunks)
			f, err := b.FileSystem().OpenFile(context.Background(), "/obj", os.O_RDONLY, 0)
			require.NoError(t, err)
			defer f.Close()
			_, err = io.ReadAll(f)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestChunkBodyStopsAtChunkEnd(t *testing.T) {
	// A target that ignores the end of the range sends more than the chunk.
	body := &chunkBody{body: io.NopCloser(strings.NewReader("chunk-bytesTRAILER")), remaining: 11}
	got, err := io.ReadAll(io.LimitReader(readUntil(body), 100))
	require.NoError(t, err)
	assert.Equal(t, "chunk-bytes", string(got))

	last := &chunkBody{body: io.NopCloser(strings.NewReader("tailTRAILER")), remaining: 4, last: true}
	got, err = io.ReadAll(last)
	require.NoError(t, err, "the object's last chunk ends with io.EOF")
	assert.Equal(t, "tail", string(got))
}

// readUntil turns errChunkEnd into io.EOF so io.ReadAll can drain one chunk.
func readUntil(c *chunkBody) io.Reader {
	return readerFunc(func(p []byte) (int, error) {
		n, err := c.Read(p)
		if errors.Is(err, errChunkEnd) {
			err = io.EOF
		}
		return n, err
	})
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestFindChunk(t *testing.T) {
	chunks := []storage_plugin.DelegatedChunk{{Offset: 0, Length: 10}, {Offset: 10, Length: 5}, {Offset: 15, Length: 1}}
	for offset, want := range map[int64]int{0: 0, 9: 0, 10: 1, 14: 1, 15: 2} {
		i, ok := findChunk(chunks, offset)
		assert.True(t, ok, offset)
		assert.Equal(t, want, i, offset)
	}
	_, ok := findChunk(chunks, 16)
	assert.False(t, ok)
}
