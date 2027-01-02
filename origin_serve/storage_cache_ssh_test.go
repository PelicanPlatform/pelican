/***************************************************************
 *
 * Copyright (C) 2027, Pelican Project, Morgridge Institute for Research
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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/ssh_posixv2"
)

// toHelper sends every request, whatever its host, to a stand-in for the SSH
// helper.
type toHelper struct{ base *url.URL }

func (t toHelper) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = t.base.Scheme
	req.URL.Host = t.base.Host
	return http.DefaultTransport.RoundTrip(req)
}

// newSSHTestFS returns the file system of an ssh export /test over dir,
// served by a stand-in for the helper that serves dir as the helper does.
// The stand-in reaches dir through a base-path file system, not the
// helper's os.Root, which would hold dir open past the test on Windows.
func newSSHTestFS(t *testing.T, dir string) *ssh_posixv2.SSHFileSystem {
	t.Helper()
	root := afero.NewBasePathFs(afero.NewOsFs(), dir)
	mux := http.NewServeMux()
	mux.Handle("/test/", http.StripPrefix("/test", &webdav.Handler{
		FileSystem: server_utils.NewAferoFileSystem(server_utils.NewAutoCreateDirFs(root), "", nil),
		LockSystem: webdav.NewMemLS(),
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	base, err := url.Parse(srv.URL)
	require.NoError(t, err)
	return ssh_posixv2.NewSSHFileSystem(toHelper{base}, "/test", dir)
}

// The storage cache layers over an ssh export, serving its copy without the
// helper's file once it is cached, and seeing a changed file once the copy
// is stale.
func TestStorageCacheOverSSH(t *testing.T) {
	dir := t.TempDir()
	content := multiBlockContent(100_000)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "obj"), []byte(content), 0644))
	_, layer := newTestCacheLayer(t, newSSHTestFS(t, dir), time.Hour)

	require.Equal(t, content, readAllViaLayer(t, layer, "/obj"))
	assert.True(t, isCached(t, layer, "/obj"))
	require.NoError(t, os.Remove(filepath.Join(dir, "obj")))
	assert.Equal(t, content, readAllViaLayer(t, layer, "/obj"), "a fresh copy is served without the file")

	stale := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(stale, "obj"), []byte("version one"), 0644))
	_, revalidating := newTestCacheLayer(t, newSSHTestFS(t, stale), 0)
	require.Equal(t, "version one", readAllViaLayer(t, revalidating, "/obj"))
	require.NoError(t, os.WriteFile(filepath.Join(stale, "obj"), []byte("version two, longer"), 0644))
	assert.Equal(t, "version two, longer", readAllViaLayer(t, revalidating, "/obj"))
}
