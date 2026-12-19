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

	"github.com/pelicanplatform/pelican/storage_plugin"
)

// These tests check what the origin itself enforces on delegations.  A Go
// plugin built on the SDK cannot send a malformed delegation, so they use a
// raw plugin that answers read GETs with whatever the test writes.

// rawDelegatingPlugin serves a WebDAV namespace holding /obj, of size
// bytes, and answers every read GET that accepts delegation with answer.
func rawDelegatingPlugin(t *testing.T, size int, answer func(w http.ResponseWriter)) (*pluginBackend, *atomic.Int32) {
	t.Helper()
	skipPluginTestsOnWindows(t)
	mem := webdav.NewMemFS()
	writeMemFile(t, mem, "/obj", strings.Repeat("x", size))
	inner := storage_plugin.NewHandler(mem)
	var asked atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if storage_plugin.AcceptsDelegation(r) {
			asked.Add(1)
			answer(w)
			return
		}
		inner.ServeHTTP(w, r)
	})
	socket := shortSocketPath(t)
	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

	// Trust httptest's TLS certificate, which every TLS test server shares.
	trusting := httptest.NewUnstartedServer(nil)
	trusting.StartTLS()
	client := trusting.Client()
	trusting.Close()
	b := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/", DelegateClient: client})
	require.NoError(t, b.CheckAvailability())
	return b, &asked
}

func writeRawDelegation(w http.ResponseWriter, body any) {
	w.Header().Set(storage_plugin.HeaderDelegate, storage_plugin.DelegateVersion)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func readObj(t *testing.T, b *pluginBackend) (string, error) {
	t.Helper()
	f, err := b.FileSystem().OpenFile(context.Background(), "/obj", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()
	got, err := io.ReadAll(f)
	return string(got), err
}

// recordingStorage serves content over TLS and records what it is asked.
type recordingStorage struct {
	*httptest.Server
	mu      sync.Mutex
	headers []http.Header
}

func newRecordingStorage(t *testing.T, h http.HandlerFunc) *recordingStorage {
	s := &recordingStorage{}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.headers = append(s.headers, r.Header.Clone())
		s.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *recordingStorage) seen() []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]http.Header(nil), s.headers...)
}

func serveString(content string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(content))
	}
}

func TestOriginRejectsInvalidDelegations(t *testing.T) {
	const content = "0123456789"
	storage := newRecordingStorage(t, serveString(content))
	for name, tc := range map[string]struct {
		body any
		want string
	}{
		"plain http": {
			body: map[string]any{"url": "http" + strings.TrimPrefix(storage.URL, "https") + "/obj"},
			want: "https",
		},
		"sets Range": {
			body: map[string]any{"url": storage.URL + "/obj", "header": map[string]string{"Range": "bytes=0-"}},
			want: "Range",
		},
		"gapped chunks": {
			body: map[string]any{"chunks": []map[string]any{
				{"offset": 0, "length": 4, "url": storage.URL + "/a"},
				{"offset": 5, "length": 5, "url": storage.URL + "/b"},
			}},
			want: "unusable delegation",
		},
		"chunks the wrong size": {
			body: map[string]any{"chunks": []map[string]any{{"offset": 0, "length": 9, "url": storage.URL + "/a"}}},
			want: "covers 9 bytes of an object that lists as 10",
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := rawDelegatingPlugin(t, len(content), func(w http.ResponseWriter) { writeRawDelegation(w, tc.body) })
			before := len(storage.seen())
			_, err := readObj(t, b)
			require.ErrorContains(t, err, tc.want)
			assert.Len(t, storage.seen(), before, "an invalid delegation is never followed")
		})
	}
}

// TestOriginChecksDelegatedAnswers covers a storage service that answers an
// error with a 200 and a short text body, as greyfish does, and one that
// returns the wrong range.
func TestOriginChecksDelegatedAnswers(t *testing.T) {
	const size = 64
	for name, tc := range map[string]struct {
		storage http.HandlerFunc
		want    string
	}{
		"error text as a 200": {
			storage: func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "INVALID, File not available") },
			want:    "returned 27 bytes for a 64-byte object",
		},
		"wrong range start": {
			storage: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Range", "bytes 1-63/64")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = io.WriteString(w, strings.Repeat("y", 63))
			},
			want: "bytes from 1 for a read from 0",
		},
		"wrong total": {
			storage: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Range", "bytes 0-99/100")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = io.WriteString(w, strings.Repeat("y", 100))
			},
			want: "holds 100 bytes, but the object lists as 64",
		},
	} {
		t.Run(name, func(t *testing.T) {
			storage := newRecordingStorage(t, tc.storage)
			b, _ := rawDelegatingPlugin(t, size, func(w http.ResponseWriter) {
				writeRawDelegation(w, map[string]any{"url": storage.URL + "/obj"})
			})
			_, err := readObj(t, b)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestDelegationRedirects(t *testing.T) {
	const content = "redirected bytes"
	final := newRecordingStorage(t, serveString(content))
	t.Run("to another host drops the plugin's headers", func(t *testing.T) {
		first := newRecordingStorage(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, final.URL+"/elsewhere", http.StatusFound)
		})
		b, _ := rawDelegatingPlugin(t, len(content), func(w http.ResponseWriter) {
			writeRawDelegation(w, map[string]any{"url": first.URL + "/obj", "header": map[string]string{"X-Api-Key": "for-first-only"}})
		})
		got, err := readObj(t, b)
		require.NoError(t, err)
		assert.Equal(t, content, got)

		require.Len(t, first.seen(), 1)
		assert.Equal(t, "for-first-only", first.seen()[0].Get("X-Api-Key"))
		require.NotEmpty(t, final.seen())
		last := final.seen()[len(final.seen())-1]
		assert.Empty(t, last.Get("X-Api-Key"), "the plugin's credential stays with the host it named")
		assert.Equal(t, "bytes=0-", last.Get("Range"), "the origin's own Range survives")
	})
	t.Run("off https is refused", func(t *testing.T) {
		plain := httptest.NewServer(serveString(content))
		t.Cleanup(plain.Close)
		first := newRecordingStorage(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL+"/obj", http.StatusFound)
		})
		b, _ := rawDelegatingPlugin(t, len(content), func(w http.ResponseWriter) {
			writeRawDelegation(w, map[string]any{"url": first.URL + "/obj"})
		})
		_, err := readObj(t, b)
		require.ErrorContains(t, err, "refusing to follow")
	})
}

// TestDelegationExpiry checks that a delegation about to expire is not
// reused: the next read asks the plugin again.
func TestDelegationExpiry(t *testing.T) {
	content := strings.Repeat("e", 2*rewindLimit)
	storage := newRecordingStorage(t, serveString(content))
	b, asked := rawDelegatingPlugin(t, len(content), func(w http.ResponseWriter) {
		writeRawDelegation(w, map[string]any{"url": storage.URL + "/obj", "expires": time.Now().Add(delegationExpirySkew / 2)})
	})
	f, err := b.FileSystem().OpenFile(context.Background(), "/obj", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()
	_, err = io.ReadAll(f)
	require.NoError(t, err)
	_, err = f.Seek(rewindLimit+1, io.SeekStart)
	require.NoError(t, err)
	_, err = io.ReadAll(f)
	require.NoError(t, err)
	assert.EqualValues(t, 2, asked.Load())
}

// TestReadRewindsFromKeptStart checks that ServeContent's sniff-and-rewind
// costs one upstream request, not two, and that a seek beyond the kept
// start still goes upstream.
func TestReadRewindsFromKeptStart(t *testing.T) {
	content := strings.Repeat("0123456789", 100)
	storage := newRecordingStorage(t, serveString(content))
	b, asked := rawDelegatingPlugin(t, len(content), func(w http.ResponseWriter) {
		writeRawDelegation(w, map[string]any{"url": storage.URL + "/obj"})
	})
	handler := &webdav.Handler{FileSystem: b.FileSystem(), LockSystem: webdav.NewMemLS()}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/obj", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, content, rec.Body.String())
	assert.Len(t, storage.seen(), 1, "the sniffed start is re-read from memory")
	assert.EqualValues(t, 1, asked.Load())

	f, err := b.FileSystem().OpenFile(context.Background(), "/obj", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()
	head := make([]byte, 100)
	_, err = io.ReadFull(f, head)
	require.NoError(t, err)
	_, err = f.Seek(10, io.SeekStart)
	require.NoError(t, err)
	rest, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, content[10:], string(rest), "a rewind within the kept start, then the rest of the same stream")
	assert.Len(t, storage.seen(), 2, "one request for the second open file")

	_, err = f.Seek(int64(rewindLimit)+5, io.SeekStart)
	require.NoError(t, err)
	rest, err = io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, content[rewindLimit+5:], string(rest))
	assert.Len(t, storage.seen(), 3, "past the kept start, a seek goes upstream")
}
