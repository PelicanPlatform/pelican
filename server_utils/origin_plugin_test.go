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

package server_utils

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/server_structs"
)

func TestPluginOriginExports(t *testing.T) {
	// An absolute path on every platform: Windows needs a drive letter.
	socket := filepath.Join(t.TempDir(), "plugin.sock")
	for name, tc := range map[string]struct {
		command []string
		socket  string
		env     []string
		wantErr string
	}{
		"command":         {command: []string{"/usr/libexec/my-plugin", "--verbose"}},
		"socket":          {socket: socket},
		"neither":         {wantErr: "must be set"},
		"both":            {command: []string{"/usr/libexec/my-plugin"}, socket: socket, wantErr: "mutually exclusive"},
		"empty program":   {command: []string{""}, wantErr: "names no program"},
		"relative socket": {socket: "plugin.sock", wantErr: "absolute path"},
		"env":             {command: []string{"/usr/libexec/my-plugin"}, env: []string{"STORAGE_TOKEN", "MODE=fast", "EMPTY="}},
		"env for socket":  {socket: socket, env: []string{"MODE=fast"}, wantErr: "applies only when"},
		"env pelican":     {command: []string{"/usr/libexec/my-plugin"}, env: []string{"PELICAN_ORIGIN_X"}, wantErr: "hold the origin's configuration"},
		"env pelican set": {command: []string{"/usr/libexec/my-plugin"}, env: []string{"pelican_x=1"}, wantErr: "hold the origin's configuration"},
		"env listen fd":   {command: []string{"/usr/libexec/my-plugin"}, env: []string{"STORAGE_PLUGIN_LISTEN_FD=4"}, wantErr: "sets itself"},
		"env no name":     {command: []string{"/usr/libexec/my-plugin"}, env: []string{"=x"}, wantErr: "names no variable"},
	} {
		t.Run(name, func(t *testing.T) {
			ResetTestState()
			t.Cleanup(ResetTestState)
			require.NoError(t, param.Origin_StorageType.Set(string(server_structs.OriginStoragePlugin)))
			require.NoError(t, param.Origin_ExportVolumes.Set([]string{"/in/plugin:/my/namespace", "/other:/second/namespace"}))
			if tc.command != nil {
				require.NoError(t, param.Origin_StoragePluginCommand.Set(tc.command))
			}
			if tc.socket != "" {
				require.NoError(t, param.Origin_StoragePluginSocket.Set(tc.socket))
			}
			if tc.env != nil {
				require.NoError(t, param.Origin_StoragePluginEnv.Set(tc.env))
			}

			exports, err := GetOriginExports()
			if tc.wantErr != "" {
				require.ErrorIs(t, err, ErrInvalidOriginConfig)
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Len(t, exports, 2, "one plugin can back several exports")
			assert.Equal(t, "/in/plugin", exports[0].StoragePrefix)
			assert.Equal(t, "/my/namespace", exports[0].FederationPrefix)
		})
	}
}

func TestPluginStorageTypeIsNative(t *testing.T) {
	st, err := server_structs.ParseOriginStorageType("plugin")
	require.NoError(t, err)
	assert.Equal(t, server_structs.OriginStoragePlugin, st)
	assert.False(t, st.UsesXRootD())
	assert.False(t, st.IsPosixLike(), "the storage prefix is a path in the plugin, not on this host")
	assert.False(t, st.SupportsSelfTest())
}

func TestParseStoragePluginEnv(t *testing.T) {
	vars, err := ParseStoragePluginEnv([]string{"STORAGE_TOKEN", "MODE=a=b", "EMPTY="})
	require.NoError(t, err)
	assert.Equal(t, []StoragePluginEnvVar{
		{Name: "STORAGE_TOKEN"},
		{Name: "MODE", Value: "a=b", Set: true},
		{Name: "EMPTY", Value: "", Set: true},
	}, vars)
}
