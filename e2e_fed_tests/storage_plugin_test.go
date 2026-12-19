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
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/storage_plugin"
	"github.com/pelicanplatform/pelican/test_utils"
)

// storageAPIKey is the credential the fake storage service demands.  Only
// the plugin knows it; the origin learns it from each delegation.
const storageAPIKey = "plugin-only-secret"

// delegatingDirFS is a plugin over a local directory that delegates reads to
// a storage service serving the same directory.
type delegatingDirFS struct {
	webdav.Dir
	storageURL atomic.Pointer[string]
	delegated  atomic.Int32
}

func (f *delegatingDirFS) DelegateRead(_ context.Context, name string) (*storage_plugin.DelegatedRead, error) {
	base := f.storageURL.Load()
	if base == nil {
		return nil, nil // not up yet: stream through the plugin
	}
	f.delegated.Add(1)
	return &storage_plugin.DelegatedRead{
		URL:    *base + path.Clean("/"+name),
		Header: map[string]string{"X-Api-Key": storageAPIKey},
	}, nil
}

// TestStoragePluginDelegatedRead runs a federation whose origin fronts an
// externally run plugin that delegates reads.  The client's bytes must come
// from the storage service, not through the plugin.
func TestStoragePluginDelegatedRead(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	pluginRoot := t.TempDir()
	plugin := &delegatingDirFS{Dir: webdav.Dir(pluginRoot)}

	// The plugin runs before, and independently of, the origin, as one
	// under systemd would.  Socket paths are short-limited on macOS.
	sockDir, err := os.MkdirTemp("", "spe2e")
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

	ft := fed_test_utils.NewFedTest(t, fmt.Sprintf(`
Origin:
  StorageType: plugin
  StoragePluginSocket: %q
  Exports:
    - FederationPrefix: /test
      StoragePrefix: /data
      Capabilities: ["PublicReads", "Writes", "Listings", "DirectReads"]
Director:
  MinStatResponse: 1
  MaxStatResponse: 1
`, socket))
	require.NotNil(t, ft)
	require.NotEmpty(t, ft.Exports)
	require.NoError(t, os.MkdirAll(filepath.Join(pluginRoot, ft.Exports[0].StoragePrefix), 0o755))

	// The storage service: serves the plugin's directory over HTTPS, but
	// only to callers holding the plugin's key.  It uses the federation's
	// certificate so the origin trusts it like any other server.
	var storageRequests atomic.Int32
	files := http.FileServer(http.Dir(pluginRoot))
	storage := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != storageAPIKey {
			http.Error(w, "missing key", http.StatusForbidden)
			return
		}
		storageRequests.Add(1)
		files.ServeHTTP(w, r)
	}))
	storageListener, err := net.Listen("tcp", param.Server_Hostname.GetString()+":0")
	require.NoError(t, err)
	storage.Listener = storageListener
	storage.TLS = config.GetTransport().TLSClientConfig.Clone()
	keyPair, err := tls.LoadX509KeyPair(param.Server_TLSCertificateChain.GetString(), param.Server_TLSKey.GetString())
	require.NoError(t, err)
	storage.TLS.Certificates = []tls.Certificate{keyPair}
	storage.StartTLS()
	t.Cleanup(storage.Close)
	_, port, err := net.SplitHostPort(storageListener.Addr().String())
	require.NoError(t, err)
	storageURL := fmt.Sprintf("https://%s:%s", param.Server_Hostname.GetString(), port)
	plugin.storageURL.Store(&storageURL)

	token := getHTTPSv2Token(t)
	objectURL := fmt.Sprintf("pelican://%s:%d/test/delegated.txt",
		param.Server_Hostname.GetString(), param.Server_WebPort.GetInt())
	const contents = "these bytes skip the plugin's socket"

	local := filepath.Join(t.TempDir(), "delegated.txt")
	require.NoError(t, os.WriteFile(local, []byte(contents), 0o644))
	_, err = client.DoPut(ft.Ctx, local, objectURL, false, client.WithToken(token))
	require.NoError(t, err)
	stored, err := os.ReadFile(filepath.Join(pluginRoot, ft.Exports[0].StoragePrefix, "delegated.txt"))
	require.NoError(t, err, "the write reached the plugin's storage")
	assert.Equal(t, contents, string(stored))

	dest := filepath.Join(t.TempDir(), "fetched.txt")
	_, err = client.DoGet(ft.Ctx, objectURL+"?directread", dest, false, client.WithToken(token))
	require.NoError(t, err)
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, contents, string(got))

	assert.Positive(t, plugin.delegated.Load(), "the plugin delegated the read")
	assert.Positive(t, storageRequests.Load(), "the origin fetched the bytes from the storage service itself")
}
