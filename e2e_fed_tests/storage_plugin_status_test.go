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
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/storage_plugin"
	"github.com/pelicanplatform/pelican/test_utils"
)

// failingDirFS is a plugin over a local directory whose storage fails some
// objects: one is rate-limited, one is refused.
type failingDirFS struct {
	webdav.Dir
}

func (f failingDirFS) failure(name string) error {
	switch path.Base(name) {
	case "limited.txt":
		return &storage_plugin.StatusError{
			Code:       http.StatusServiceUnavailable,
			RetryAfter: 30 * time.Second,
			Err:        errors.New("the storage service is rate-limiting this plugin"),
		}
	case "gated.txt":
		return &storage_plugin.StatusError{Code: http.StatusForbidden, Err: errors.New("the object is gated")}
	}
	return nil
}

func (f failingDirFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if err := f.failure(name); err != nil {
		return nil, err
	}
	return f.Dir.OpenFile(ctx, name, flag, perm)
}

func (f failingDirFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	if err := f.failure(name); err != nil {
		return nil, err
	}
	return f.Dir.Stat(ctx, name)
}

// TestStoragePluginFailureStatus runs a federation whose plugin's storage
// rate-limits one object and refuses another.  A client must see 503 with
// Retry-After, and 403, not the 404 the origin used to answer: a cache
// remembers a 404 as "no such object", so a rate limit reported as one
// outlives the rate limit.
func TestStoragePluginFailureStatus(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	pluginRoot := t.TempDir()
	sockDir, err := os.MkdirTemp("", "spst")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	socket := filepath.Join(sockDir, "p.sock")
	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	pluginCtx, stopPlugin := context.WithCancel(context.Background())
	pluginDone := make(chan error, 1)
	go func() { pluginDone <- storage_plugin.ServeListener(pluginCtx, l, failingDirFS{webdav.Dir(pluginRoot)}) }()
	t.Cleanup(func() {
		stopPlugin()
		require.NoError(t, <-pluginDone)
	})

	require.NoError(t, param.Cache_EnableV2.Set(true))
	ft := fed_test_utils.NewFedTest(t, fmt.Sprintf(`
Origin:
  StorageType: plugin
  StoragePluginSocket: %q
  Exports:
    - FederationPrefix: /test
      StoragePrefix: /data
      Capabilities: ["PublicReads", "Listings", "DirectReads"]
`, socket))
	require.NotNil(t, ft)
	require.NotEmpty(t, ft.Exports)
	storageDir := filepath.Join(pluginRoot, ft.Exports[0].StoragePrefix)
	require.NoError(t, os.MkdirAll(storageDir, 0o755))
	for _, name := range []string{"ok.txt", "limited.txt", "gated.txt"} {
		require.NoError(t, os.WriteFile(filepath.Join(storageDir, name), []byte("contents of "+name), 0o644))
	}

	httpClient := &http.Client{Transport: config.GetTransport()}
	do := func(method, url string) *http.Response {
		req, err := http.NewRequestWithContext(ft.Ctx, method, url, nil)
		require.NoError(t, err)
		if method == "PROPFIND" {
			req.Header.Set("Depth", "0")
		}
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}

	// The origin's own data endpoint: a plain path on the federation's web
	// server is the director's, which sends reads to the cache.
	originURL := param.Origin_Url.GetString() + "/api/v1.0/origin/data/test/"
	directorURL := param.Server_ExternalWebUrl.GetString() + "/api/v1.0/director/origin/test/"

	resp := do(http.MethodGet, originURL+"ok.txt")
	require.Equal(t, http.StatusOK, resp.StatusCode, "the plugin serves an object it has")

	for _, method := range []string{http.MethodGet, http.MethodHead, "PROPFIND"} {
		resp = do(method, originURL+"limited.txt")
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "%s of a rate-limited object", method)
		assert.Equal(t, "30", resp.Header.Get("Retry-After"), "%s of a rate-limited object", method)

		resp = do(method, originURL+"gated.txt")
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "%s of a refused object", method)

		resp = do(method, originURL+"missing.txt")
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "%s of a missing object", method)
	}

	// Through the director, which redirects the read to the origin.
	resp = do(http.MethodGet, directorURL+"limited.txt")
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "a read redirected by the director")
	assert.Equal(t, "30", resp.Header.Get("Retry-After"))
	resp = do(http.MethodGet, directorURL+"gated.txt")
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "a read redirected by the director")

	// Through the cache, which must pass the origin's answer on: the status,
	// and for a rate limit the origin's Retry-After rather than none.
	cacheURL := param.Cache_Url.GetString() + "/test/"
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		resp = do(method, cacheURL+"limited.txt")
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "%s of a rate-limited object through the cache", method)
		assert.Equal(t, "30", resp.Header.Get("Retry-After"), "%s of a rate-limited object through the cache", method)

		resp = do(method, cacheURL+"gated.txt")
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "%s of a refused object through the cache", method)

		resp = do(method, cacheURL+"missing.txt")
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "%s of a missing object through the cache", method)
	}
}
