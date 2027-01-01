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

package ssh_posixv2

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/local_cache"
	"github.com/pelicanplatform/pelican/server_utils"
)

// toServer sends every request, whatever its host, to one test server.
type toServer struct{ base *url.URL }

func (t toServer) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = t.base.Scheme
	req.URL.Host = t.base.Host
	return http.DefaultTransport.RoundTrip(req)
}

// newHelperFS returns an SSHFileSystem for the export /test over dir,
// talking to a stand-in for the helper that serves dir as the helper does
// (see HelperProcess.initializeHandlers and createHTTPHandler), without its
// authorization.  The stand-in reaches dir through a base-path file system,
// not the helper's os.Root, which would hold dir open past the test on
// Windows; the entity tag is webdav's either way.
func newHelperFS(t *testing.T, dir string) *SSHFileSystem {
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
	return NewSSHFileSystem(toServer{base}, "/test", dir)
}

func helperETag(t *testing.T, fs *SSHFileSystem, name string) string {
	t.Helper()
	info, err := fs.Stat(t.Context(), name)
	require.NoError(t, err)
	et, ok := info.(webdav.ETager)
	require.True(t, ok)
	etag, err := et.ETag(t.Context())
	require.NoError(t, err)
	require.NotEmpty(t, etag)
	return etag
}

// The helper's entity tag reaches the origin, in Stat and in listings, as
// the helper sends it with the file.
func TestSSHFileInfoCarriesTheHelpersETag(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "obj"), []byte("0123456789"), 0644))
	fs := newHelperFS(t, dir)
	etag := helperETag(t, fs, "/obj")

	url, err := fs.makeHelperURL("/obj")
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodHead, url, nil)
	require.NoError(t, err)
	resp, err := fs.httpClient.Do(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, resp.Header.Get("ETag"), etag)

	dirFile, err := fs.OpenFile(t.Context(), "/", os.O_RDONLY, 0)
	require.NoError(t, err)
	defer dirFile.Close()
	infos, err := dirFile.Readdir(-1)
	require.NoError(t, err)
	require.Len(t, infos, 1)
	listed, err := infos[0].(webdav.ETager).ETag(t.Context())
	require.NoError(t, err)
	assert.Equal(t, etag, listed)

	none, err := (&sshFileInfo{name: "x"}).ETag(context.Background())
	assert.Empty(t, none)
	assert.ErrorIs(t, err, webdav.ErrNotImplemented, "a file the helper gave no tag is left to the WebDAV handler")
}

func TestSSHReadVersionRange(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "obj"), []byte("0123456789"), 0644))
	fs := newHelperFS(t, dir)
	assert.True(t, fs.ShowsEntityTag())
	etag := helperETag(t, fs, "/obj")

	var buf bytes.Buffer
	require.NoError(t, fs.ReadVersionRange(t.Context(), "/obj", &buf, 2, 5, etag))
	assert.Equal(t, "2345", buf.String())
	buf.Reset()
	require.NoError(t, fs.ReadVersionRange(t.Context(), "/obj", &buf, 0, 9, etag))
	assert.Equal(t, "0123456789", buf.String())

	assert.ErrorIs(t, fs.ReadVersionRange(t.Context(), "/obj", &bytes.Buffer{}, 0, 1, `"other"`),
		local_cache.ErrSourceVersionChanged, "another version")
	assert.ErrorIs(t, fs.ReadVersionRange(t.Context(), "/missing", &bytes.Buffer{}, 0, 1, etag),
		local_cache.ErrSourceVersionChanged, "no file")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "obj"), []byte("a longer version"), 0644))
	assert.ErrorIs(t, fs.ReadVersionRange(t.Context(), "/obj", &bytes.Buffer{}, 0, 1, etag),
		local_cache.ErrSourceVersionChanged, "a file changed since the version was named")
	buf.Reset()
	require.NoError(t, fs.ReadVersionRange(t.Context(), "/obj", &buf, 2, 7, helperETag(t, fs, "/obj")))
	assert.Equal(t, "longer", buf.String())
}
