//go:build !windows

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

package fed_tests

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/blobstore"
	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/storage_plugin"
	"github.com/pelicanplatform/pelican/test_utils"
)

// storageCacheBackend is the remote storage behind an origin that keeps a
// storage cache (Origin.StorageCacheLocation) in front of it.
type storageCacheBackend struct {
	// config is the origin's configuration.  NewFedTest replaces the
	// export's StoragePrefix and passes the new one to setup.
	config string
	setup  func(storagePrefix string)
	// put changes an object at the backend, behind the origin's back.
	put func(t *testing.T, name, content string)
	// etag returns the entity tag the backend shows for an object, or ""
	// when it shows none and the origin derives one.
	etag func(t *testing.T, name string) string
	// dataReads counts the backend's data requests; nil if it cannot.
	dataReads func() int
	// writable backends take writes through the origin.
	writable bool
}

// testStorageCache runs a federation over backend and checks, as a client
// sees it, what the origin's storage cache promises: a repeat read is served
// from the copy, a copy looks the same as the backend, a write through the
// origin is seen at once, and a change made behind the origin's back is not
// seen while the copy is fresh.
func testStorageCache(t *testing.T, backend storageCacheBackend) {
	ft := fed_test_utils.NewFedTest(t, backend.config, backend.setup)
	token := getHTTPSv2Token(t)
	httpClient := &http.Client{Transport: config.GetTransport()}

	fedURL := func(name string, directRead bool) string {
		u := fmt.Sprintf("pelican://%s:%d/test/%s", param.Server_Hostname.GetString(), param.Server_WebPort.GetInt(), name)
		if directRead {
			u += "?directread"
		}
		return u
	}
	download := func(t *testing.T, url string) string {
		t.Helper()
		dest := filepath.Join(t.TempDir(), "download")
		results, err := client.DoGet(ft.Ctx, url, dest, false, client.WithToken(token))
		require.NoError(t, err)
		require.Len(t, results, 1)
		data, err := os.ReadFile(dest)
		require.NoError(t, err)
		return string(data)
	}
	upload := func(t *testing.T, name, content string) {
		t.Helper()
		src := filepath.Join(t.TempDir(), "upload")
		require.NoError(t, os.WriteFile(src, []byte(content), 0644))
		_, err := client.DoPut(ft.Ctx, src, fedURL(name, false), false, client.WithToken(token))
		require.NoError(t, err)
	}
	// atOrigin returns what a client is told of an object by the origin
	// itself.
	atOrigin := func(t *testing.T, method, name string) (header http.Header, body string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ft.Ctx, method, getOriginURL(t, "/test/"+name), nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s %s", method, name)
		return resp.Header, string(data)
	}

	t.Run("ColdAndWarm", func(t *testing.T) {
		const name, content = "cold-and-warm.txt", "storage cache payload, as the backend has it"
		backend.put(t, name, content)

		// A HEAD makes no copy, and a GET makes one; the client is told
		// the same either way, and again from the copy.
		head, _ := atOrigin(t, http.MethodHead, name)
		cold, body := atOrigin(t, http.MethodGet, name)
		require.Equal(t, content, body)
		var reads int
		if backend.dataReads != nil {
			reads = backend.dataReads()
		}
		warm, body := atOrigin(t, http.MethodGet, name)
		require.Equal(t, content, body)
		require.Equal(t, content, download(t, fedURL(name, true)))
		if backend.dataReads != nil {
			assert.Equal(t, reads, backend.dataReads(), "a fresh copy is read without asking the backend")
		}
		for _, h := range []string{"ETag", "Last-Modified", "Content-Length", "Content-Type"} {
			assert.Equal(t, head.Get(h), cold.Get(h), h)
			assert.Equal(t, cold.Get(h), warm.Get(h), h)
		}
		require.NotEmpty(t, cold.Get("ETag"))
		if want := backend.etag(t, name); want != "" {
			assert.Equal(t, want, cold.Get("ETag"), "the origin shows the backend's own entity tag")
		}

		// While the copy is fresh, a change behind the origin's back is
		// not seen.
		backend.put(t, name, "changed at the backend")
		require.Equal(t, content, download(t, fedURL(name, true)))
	})

	t.Run("ThroughTheFederationCache", func(t *testing.T) {
		const name, content = "via-cache.txt", "read through the federation's cache"
		backend.put(t, name, content)
		require.Equal(t, content, download(t, fedURL(name, false)))
		require.Equal(t, content, download(t, fedURL(name, true)))
	})

	if !backend.writable {
		return
	}
	t.Run("WriteThenRead", func(t *testing.T) {
		require.NoError(t, param.Client_EnableOverwrites.Set(true))
		t.Cleanup(func() { _ = param.Client_EnableOverwrites.Set(false) })
		const name = "written.txt"

		upload(t, name, "version one")
		require.Equal(t, "version one", download(t, fedURL(name, true)))

		// The write drops the copy, so the next read sees it at once.
		upload(t, name, "version two")
		require.Equal(t, "version two", download(t, fedURL(name, true)))

		// That read made a new copy, which is fresh.
		backend.put(t, name, "version three, behind the origin's back")
		require.Equal(t, "version two", download(t, fedURL(name, true)))
	})
}

func storageCacheConfig(t *testing.T, storage string) string {
	return fmt.Sprintf(`
Origin:
%s
  StorageCacheLocation: %q
  Exports:
    - StoragePrefix: /placeholder
      FederationPrefix: /test
      Capabilities: ["PublicReads", "Reads", "DirectReads", "Writes", "Listings"]
Director:
  MinStatResponse: 1
  MaxStatResponse: 1
`, storage, t.TempDir())
}

// plainHTTPStore is an object store that speaks only GET and HEAD, so the
// origin's httpsv2 backend reads it in plain-HTTP mode.  It counts GETs.
type plainHTTPStore struct {
	mu      sync.Mutex
	objects map[string]plainHTTPObject
	gets    int
}

type plainHTTPObject struct {
	content []byte
	etag    string
	mod     time.Time
}

func (s *plainHTTPStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("Allow", "OPTIONS, GET, HEAD")
	case http.MethodGet, http.MethodHead:
		s.mu.Lock()
		obj, ok := s.objects[path.Clean(r.URL.Path)]
		if ok && r.Method == http.MethodGet {
			s.gets++
		}
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", obj.etag)
		http.ServeContent(w, r, path.Base(r.URL.Path), obj.mod, bytes.NewReader(obj.content))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// TestOriginStorageCacheHTTPS covers an httpsv2 origin over a plain HTTP
// store, which shows its own entity tags.
func TestOriginStorageCacheHTTPS(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	store := &plainHTTPStore{objects: make(map[string]plainHTTPObject)}
	srv := httptest.NewServer(store)
	t.Cleanup(srv.Close)
	var prefix string
	version := 0
	testStorageCache(t, storageCacheBackend{
		config: storageCacheConfig(t, fmt.Sprintf("  StorageType: httpsv2\n  HttpServiceUrl: %q", srv.URL)),
		setup:  func(storagePrefix string) { prefix = storagePrefix },
		put: func(t *testing.T, name, content string) {
			store.mu.Lock()
			defer store.mu.Unlock()
			version++
			store.objects[path.Join(prefix, name)] = plainHTTPObject{content: []byte(content), etag: fmt.Sprintf(`"v%d"`, version), mod: time.Now()}
		},
		etag: func(t *testing.T, name string) string {
			store.mu.Lock()
			defer store.mu.Unlock()
			return store.objects[path.Join(prefix, name)].etag
		},
		dataReads: func() int {
			store.mu.Lock()
			defer store.mu.Unlock()
			return store.gets
		},
	})
}

// TestOriginStorageCacheWebDAV covers an httpsv2 origin over a WebDAV
// server -- the way the Globus backend reads a collection too -- which shows
// entity tags of its own.
func TestOriginStorageCacheWebDAV(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	root := t.TempDir()
	davHandler := &webdav.Handler{FileSystem: webdav.Dir(root), LockSystem: webdav.NewMemLS()}
	var mu sync.Mutex
	gets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			mu.Lock()
			gets++
			mu.Unlock()
		}
		davHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	var prefix string
	testStorageCache(t, storageCacheBackend{
		config: storageCacheConfig(t, fmt.Sprintf("  StorageType: httpsv2\n  HttpServiceUrl: %q", srv.URL)),
		setup: func(storagePrefix string) {
			prefix = storagePrefix
			require.NoError(t, os.MkdirAll(filepath.Join(root, prefix), 0755))
		},
		put: func(t *testing.T, name, content string) {
			require.NoError(t, os.WriteFile(filepath.Join(root, prefix, name), []byte(content), 0644))
		},
		etag: func(t *testing.T, name string) string {
			resp, err := http.Head(srv.URL + path.Join(prefix, name))
			require.NoError(t, err)
			resp.Body.Close()
			return resp.Header.Get("ETag")
		},
		dataReads: func() int {
			mu.Lock()
			defer mu.Unlock()
			return gets
		},
		writable: true,
	})
}

// TestOriginStorageCacheS3 covers an s3v2 origin over MinIO.  The WebDAV
// handler derives the entity tag clients see from size and modification
// time.
func TestOriginStorageCacheS3(t *testing.T) {
	test_utils.SkipIfShort(t, "needs minio; TestOriginStorageCacheWebDAV covers the cache on every push")
	test_utils.SkipIfNoMinio(t)
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	const bucketName = "storage-cache"
	endpoint, accessKey, secretKey := test_utils.StartMinio(t, bucketName)
	credDir := t.TempDir()
	akFile := filepath.Join(credDir, "access-key")
	skFile := filepath.Join(credDir, "secret-key")
	require.NoError(t, os.WriteFile(akFile, []byte(accessKey), 0600))
	require.NoError(t, os.WriteFile(skFile, []byte(secretKey), 0600))

	bucket, _, err := blobstore.OpenS3(context.Background(), blobstore.S3Options{
		ServiceURL: endpoint, Region: "us-east-1", Bucket: bucketName, AccessKey: accessKey, SecretKey: secretKey,
	})
	require.NoError(t, err)
	t.Cleanup(func() { bucket.Close() })
	var prefix string
	testStorageCache(t, storageCacheBackend{
		config: storageCacheConfig(t, fmt.Sprintf("  StorageType: s3v2\n  S3ServiceUrl: %q\n  S3Region: us-east-1\n  S3Bucket: %s\n  S3AccessKeyfile: %q\n  S3SecretKeyfile: %q",
			endpoint, bucketName, akFile, skFile)),
		setup: func(storagePrefix string) { prefix = storagePrefix },
		put: func(t *testing.T, name, content string) {
			key := strings.TrimPrefix(path.Join(prefix, name), "/")
			require.NoError(t, bucket.WriteAll(t.Context(), key, []byte(content), nil))
		},
		etag:     func(*testing.T, string) string { return "" },
		writable: true,
	})
}

// countingFS counts the reads of object data a plugin serves.
type countingFS struct {
	webdav.FileSystem
	mu    sync.Mutex
	reads int
}

func (c *countingFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	f, err := c.FileSystem.OpenFile(ctx, name, flag, perm)
	if err != nil {
		return nil, err
	}
	return &countingFile{File: f, fs: c}, nil
}

func (c *countingFS) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

type countingFile struct {
	webdav.File
	fs *countingFS
}

func (f *countingFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	if n > 0 {
		f.fs.mu.Lock()
		f.fs.reads++
		f.fs.mu.Unlock()
	}
	return n, err
}

// TestOriginStorageCachePlugin covers a storage plugin origin.  The plugin
// runs in this process, on a socket the origin connects to, so the test can
// count the data it serves.
func TestOriginStorageCachePlugin(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	root := t.TempDir()
	plugin := &countingFS{FileSystem: webdav.Dir(root)}
	// Unix socket paths are limited to about 100 bytes, which a test's
	// temporary directory can exceed on macOS.
	sockDir, err := os.MkdirTemp("", "scplug")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	socket := filepath.Join(sockDir, "p.sock")
	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	pluginCtx, stopPlugin := context.WithCancel(context.Background())
	pluginDone := make(chan error, 1)
	go func() { pluginDone <- storage_plugin.ServeListener(pluginCtx, l, plugin) }()
	t.Cleanup(func() {
		stopPlugin()
		require.NoError(t, <-pluginDone)
	})

	pluginClient := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	var prefix string
	testStorageCache(t, storageCacheBackend{
		config: storageCacheConfig(t, fmt.Sprintf("  StorageType: plugin\n  StoragePluginSocket: %q", socket)),
		setup: func(storagePrefix string) {
			prefix = storagePrefix
			require.NoError(t, os.MkdirAll(filepath.Join(root, prefix), 0755))
		},
		put: func(t *testing.T, name, content string) {
			require.NoError(t, os.WriteFile(filepath.Join(root, prefix, name), []byte(content), 0644))
		},
		etag: func(t *testing.T, name string) string {
			resp, err := pluginClient.Head("http://storage-plugin" + path.Join(prefix, name))
			require.NoError(t, err)
			resp.Body.Close()
			return resp.Header.Get("ETag")
		},
		dataReads: plugin.count,
		writable:  true,
	})
}
