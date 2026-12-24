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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

func TestStorageCacheBackendID(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	export := server_utils.OriginExport{StoragePrefix: "/data", FederationPrefix: "/fed"}

	t.Run("existing types keep their identity", func(t *testing.T) {
		// Changing these would orphan every copy an upgraded origin made.
		require.NoError(t, param.Origin_HttpServiceUrl.Set("https://store.example.org"))
		t.Cleanup(func() { _ = param.Origin_HttpServiceUrl.Set("") })
		assert.Equal(t, "httpsv2\x00/data\x00https://store.example.org\x00",
			storageCacheBackendID(server_structs.OriginStorageHTTPSv2, export))
		s3 := export
		s3.S3Bucket = "bucket"
		assert.Equal(t, "s3v2\x00/data\x00https://store.example.org\x00bucket",
			storageCacheBackendID(server_structs.OriginStorageS3v2, s3))
	})

	t.Run("origin-run plugin", func(t *testing.T) {
		require.NoError(t, param.Origin_StoragePluginCommand.Set([]string{"/usr/libexec/p", "-user=a"}))
		t.Cleanup(func() { _ = param.Origin_StoragePluginCommand.Set([]string{}) })
		id := storageCacheBackendID(server_structs.OriginStoragePlugin, export)
		assert.Equal(t, "plugin\x00/data\x00command\x00/usr/libexec/p\x00-user=a", id,
			"the command, not the per-run socket, identifies the plugin, so copies survive a restart")

		require.NoError(t, param.Origin_StoragePluginCommand.Set([]string{"/usr/libexec/p", "-user=b"}))
		assert.NotEqual(t, id, storageCacheBackendID(server_structs.OriginStoragePlugin, export),
			"a plugin told to serve other storage gets a scope of its own")

		other := export
		other.StoragePrefix = "/other"
		assert.NotEqual(t, storageCacheBackendID(server_structs.OriginStoragePlugin, export),
			storageCacheBackendID(server_structs.OriginStoragePlugin, other))
	})

	t.Run("separately run plugin", func(t *testing.T) {
		require.NoError(t, param.Origin_StoragePluginSocket.Set("/run/p/plugin.sock"))
		t.Cleanup(func() { _ = param.Origin_StoragePluginSocket.Set("") })
		assert.Equal(t, "plugin\x00/data\x00socket\x00/run/p/plugin.sock",
			storageCacheBackendID(server_structs.OriginStoragePlugin, export))
	})
}

func TestStorageCacheRefusal(t *testing.T) {
	archived := &server_utils.OriginExportArchive{}
	tapeREST := &server_utils.OriginExportArchive{TapeREST: &server_utils.OriginExportArchiveTapeREST{}}

	// An archive that keeps its own online copies keeps the cache out.
	assert.NotEmpty(t, storageCacheRefusal(server_structs.OriginStoragePlugin, archived))
	assert.NotEmpty(t, storageCacheRefusal(server_structs.OriginStorageHTTPSv2, tapeREST))

	// A plain plugin export may be cached, and an origin-buffered archive
	// needs the cache as its online tier.
	assert.Empty(t, storageCacheRefusal(server_structs.OriginStoragePlugin, nil))
	assert.Empty(t, storageCacheRefusal(server_structs.OriginStorageHTTPSv2, archived))
	assert.Empty(t, storageCacheRefusal(server_structs.OriginStorageHTTPSv2, nil))
}
