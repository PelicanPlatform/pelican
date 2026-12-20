//go:build unix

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
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/storage_plugin"
)

const fdContent = "bytes handed over as a file descriptor"

// fdFS is a plugin whose /obj is listed by a memory filesystem holding the
// right size but the wrong bytes, and read through a descriptor from
// readFD.  A read that came through the plugin's socket would be caught.
type fdFS struct {
	webdav.FileSystem
	readFD func(t *testing.T, offset int64) (*storage_plugin.FDRead, error)
	t      *testing.T
	calls  atomic.Int32
}

func (f *fdFS) ReadFD(_ context.Context, name string, offset int64) (*storage_plugin.FDRead, error) {
	if name != "/obj" {
		return nil, nil
	}
	f.calls.Add(1)
	return f.readFD(f.t, offset)
}

func newFDBackend(t *testing.T, readFD func(t *testing.T, offset int64) (*storage_plugin.FDRead, error)) (*pluginBackend, *fdFS) {
	t.Helper()
	mem := webdav.NewMemFS()
	writeMemFile(t, mem, "/obj", strings.Repeat("x", len(fdContent)))
	writeMemFile(t, mem, "/plain", "streamed through the socket")
	plugin := &fdFS{FileSystem: mem, readFD: readFD, t: t}
	socket := shortSocketPath(t)
	serveTestPlugin(t, socket, plugin)
	b := newPluginBackend(pluginBackendOptions{SocketPath: socket, StoragePrefix: "/"})
	require.NoError(t, b.CheckAvailability())
	return b, plugin
}

// regularFile passes an open file holding content.
func regularFile(content string) func(t *testing.T, offset int64) (*storage_plugin.FDRead, error) {
	return func(t *testing.T, _ int64) (*storage_plugin.FDRead, error) {
		p := filepath.Join(t.TempDir(), "obj")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			return nil, err
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		return &storage_plugin.FDRead{File: f}, nil
	}
}

// pipeOf passes a pipe the plugin feeds with content from offset, after
// writing only the first limit bytes when limit >= 0.  length is what it
// declares, or the true remaining length when negative.
func pipeOf(content string, limit int, length int64) func(t *testing.T, offset int64) (*storage_plugin.FDRead, error) {
	return func(_ *testing.T, offset int64) (*storage_plugin.FDRead, error) {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		data := content[offset:]
		if limit >= 0 && limit < len(data) {
			data = data[:limit]
		}
		go func() {
			defer w.Close()
			_, _ = io.WriteString(w, data)
		}()
		declared := length
		if declared < 0 {
			declared = int64(len(content)) - offset
		}
		return &storage_plugin.FDRead{File: r, Length: declared}, nil
	}
}

func openObj(t *testing.T, b *pluginBackend, ctx context.Context) webdav.File {
	t.Helper()
	f, err := b.FileSystem().OpenFile(ctx, "/obj", os.O_RDONLY, 0)
	require.NoError(t, err)
	t.Cleanup(func() { f.Close() })
	return f
}

func readFrom(t *testing.T, f webdav.File, offset int64) (string, error) {
	t.Helper()
	_, err := f.Seek(offset, io.SeekStart)
	require.NoError(t, err)
	got, err := io.ReadAll(f)
	return string(got), err
}

func TestPluginFDRegularFile(t *testing.T) {
	b, plugin := newFDBackend(t, regularFile(fdContent))
	f := openObj(t, b, context.Background())

	for _, off := range []int64{9, 0, 30} {
		got, err := readFrom(t, f, off)
		require.NoError(t, err)
		assert.Equal(t, fdContent[off:], got)
	}
	assert.EqualValues(t, 1, plugin.calls.Load(),
		"a regular file serves every later range without asking the plugin again")

	require.NoError(t, f.Close())
	assert.Nil(t, f.(*httpsReadFile).local, "closing the file releases the descriptor")
}

// TestPluginFDRangeGet drives a descriptor read through the WebDAV handler
// the origin serves clients with.
func TestPluginFDRangeGet(t *testing.T) {
	for name, readFD := range map[string]func(*testing.T, int64) (*storage_plugin.FDRead, error){
		"regular file": regularFile(fdContent),
		"pipe":         pipeOf(fdContent, -1, -1),
	} {
		t.Run(name, func(t *testing.T) {
			b, plugin := newFDBackend(t, readFD)
			handler := &webdav.Handler{FileSystem: b.FileSystem(), LockSystem: webdav.NewMemLS()}

			// "/obj" has no extension, so ServeContent sniffs its start
			// and seeks back; that must not run the plugin's stream again.
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/obj", nil))
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, fdContent, rec.Body.String())
			assert.EqualValues(t, 1, plugin.calls.Load(), "one full GET is one ReadFD")

			req := httptest.NewRequest(http.MethodGet, "/obj", nil)
			req.Header.Set("Range", "bytes=6-13")
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusPartialContent, rec.Code)
			assert.Equal(t, fdContent[6:14], rec.Body.String())
		})
	}
}

func TestPluginFDPipe(t *testing.T) {
	b, plugin := newFDBackend(t, pipeOf(fdContent, -1, -1))
	f := openObj(t, b, context.Background())

	got, err := readFrom(t, f, 12)
	require.NoError(t, err)
	assert.Equal(t, fdContent[12:], got)
	got, err = readFrom(t, f, 0)
	require.NoError(t, err)
	assert.Equal(t, fdContent, got)
	assert.EqualValues(t, 2, plugin.calls.Load(), "a pipe cannot seek, so each new position asks the plugin")
}

func TestPluginFDSocket(t *testing.T) {
	b, _ := newFDBackend(t, func(_ *testing.T, offset int64) (*storage_plugin.FDRead, error) {
		pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			return nil, err
		}
		ours := os.NewFile(uintptr(pair[0]), "feeder")
		theirs := os.NewFile(uintptr(pair[1]), "passed")
		go func() {
			defer ours.Close()
			_, _ = io.WriteString(ours, fdContent[offset:])
		}()
		return &storage_plugin.FDRead{File: theirs, Length: int64(len(fdContent)) - offset}, nil
	})
	got, err := readFrom(t, openObj(t, b, context.Background()), 4)
	require.NoError(t, err)
	assert.Equal(t, fdContent[4:], got)
}

func TestPluginFDStreamEndsEarly(t *testing.T) {
	b, _ := newFDBackend(t, pipeOf(fdContent, 10, -1))
	_, err := readFrom(t, openObj(t, b, context.Background()), 0)
	require.Error(t, err)
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF, "a plugin that stops short must not produce a short object")
}

func TestPluginFDStreamWrongLength(t *testing.T) {
	b, _ := newFDBackend(t, pipeOf(fdContent, -1, 5))
	_, err := readFrom(t, openObj(t, b, context.Background()), 0)
	assert.ErrorContains(t, err, "needing")
}

func TestPluginFDRegularFileWrongSize(t *testing.T) {
	b, _ := newFDBackend(t, regularFile(fdContent+"and then some"))
	_, err := readFrom(t, openObj(t, b, context.Background()), 0)
	assert.ErrorContains(t, err, "lists as")
}

func TestPluginFDRefusesDirectory(t *testing.T) {
	b, _ := newFDBackend(t, func(t *testing.T, _ int64) (*storage_plugin.FDRead, error) {
		d, err := os.Open(t.TempDir())
		return &storage_plugin.FDRead{File: d}, err
	})
	_, err := readFrom(t, openObj(t, b, context.Background()), 0)
	assert.ErrorContains(t, err, "neither a regular file nor a pipe or socket")
}

func TestPluginFDDeclinedFallsThrough(t *testing.T) {
	b, plugin := newFDBackend(t, regularFile(fdContent))
	f, err := b.FileSystem().OpenFile(context.Background(), "/plain", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer f.Close()
	got, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "streamed through the socket", string(got))
	assert.Zero(t, plugin.calls.Load())
}

// TestPluginFDStreamCancelled checks that a client giving up interrupts a
// read the plugin never feeds.
func TestPluginFDStreamCancelled(t *testing.T) {
	writers := make(chan *os.File, 1)
	b, _ := newFDBackend(t, func(_ *testing.T, offset int64) (*storage_plugin.FDRead, error) {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		writers <- w // held open, never written
		return &storage_plugin.FDRead{File: r, Length: int64(len(fdContent)) - offset}, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := openObj(t, b, ctx)

	done := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(f)
		done <- err
	}()
	w := <-writers
	defer w.Close()
	cancel()

	select {
	case err := <-done:
		assert.True(t, errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.Canceled), "got %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("cancelling the request did not interrupt the read")
	}
}

// openFDCount counts this process's open descriptors by name only.  os.ReadDir
// would also stat each entry, and on macOS that fails with EBADF when any of
// them is closed between the listing and the stat, as they constantly are here.
func openFDCount(t *testing.T) int {
	t.Helper()
	dir, err := os.Open("/dev/fd")
	require.NoError(t, err)
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	require.NoError(t, err)
	return len(names)
}

// TestPluginFDNoLeaks reads repeatedly through every kind of descriptor and
// through a declined read.  The plugin runs in this process too, so the count
// covers both ends: the origin's copies and the plugin's held ones.
func TestPluginFDNoLeaks(t *testing.T) {
	for name, readFD := range map[string]func(*testing.T, int64) (*storage_plugin.FDRead, error){
		"regular file": regularFile(fdContent),
		"pipe":         pipeOf(fdContent, -1, -1),
		"short pipe":   pipeOf(fdContent, 3, -1),
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := newFDBackend(t, readFD)
			// Warm up connection pools and the plugin's listener first.
			_, _ = readFrom(t, openObj(t, b, context.Background()), 0)
			before := openFDCount(t)

			for range 20 {
				f, err := b.FileSystem().OpenFile(context.Background(), "/obj", os.O_RDONLY, 0)
				require.NoError(t, err)
				_, _ = f.Seek(5, io.SeekStart)
				_, _ = io.ReadAll(f)
				require.NoError(t, f.Close())
			}

			require.Eventually(t, func() bool { return openFDCount(t) <= before }, 30*time.Second, 20*time.Millisecond,
				"descriptors passed by the plugin are all closed once reads finish")
		})
	}
}
