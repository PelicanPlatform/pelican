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

package origin_serve

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/server_utils"
)

func TestPluginEnvironment(t *testing.T) {
	environ := []string{
		"PATH=/usr/bin",
		"HOME=/root",
		"USER=root",
		"LANG=C.UTF-8",
		"LC_ALL=C",
		"PELICAN_ORIGIN_SECRET=s3cret",
		"AWS_SECRET_ACCESS_KEY=s3cret",
		"STORAGE_TOKEN=abc",
		"PATH=/ignored",
		"NOEQUALS",
	}
	configured := []server_utils.StoragePluginEnvVar{
		{Name: "STORAGE_TOKEN"},
		{Name: "MODE", Value: "fast", Set: true},
		{Name: "UNSET_IN_ORIGIN"},
		{Name: "PATH", Value: "/opt/plugin/bin", Set: true},
	}

	t.Run("same user", func(t *testing.T) {
		assert.Equal(t, []string{
			"PATH=/opt/plugin/bin",
			"LANG=C.UTF-8",
			"LC_ALL=C",
			"HOME=/root",
			"USER=root",
			"STORAGE_TOKEN=abc",
			"MODE=fast",
		}, pluginEnvironment(environ, configured, nil))
	})

	t.Run("dropped privileges", func(t *testing.T) {
		runAs := &pluginUser{uid: 1000, gid: 1000, username: "pelican", home: "/home/pelican"}
		assert.Equal(t, []string{
			"PATH=/usr/bin",
			"LANG=C.UTF-8",
			"LC_ALL=C",
			"HOME=/home/pelican",
			"USER=pelican",
			"LOGNAME=pelican",
		}, pluginEnvironment(environ, nil, runAs), "the plugin gets its own user's identity, not root's")
	})

	t.Run("unknown user", func(t *testing.T) {
		env := pluginEnvironment(environ, nil, &pluginUser{uid: 1000, gid: 1000})
		assert.Equal(t, []string{"PATH=/usr/bin", "LANG=C.UTF-8", "LC_ALL=C"}, env,
			"with no account to describe, the plugin gets no HOME or USER rather than root's")
	})
}

// TestPluginSupervisorFiltersEnvironment runs a real plugin process and
// checks what reached it.
func TestPluginSupervisorFiltersEnvironment(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(t.TempDir(), "environ")
	t.Setenv(testPluginDirEnv, dir)
	t.Setenv(testPluginEnvFileEnv, envFile)
	t.Setenv("ORIGIN_SERVE_TEST_NOT_FOR_PLUGIN", "secret")

	env := pluginEnvironment(os.Environ(), []server_utils.StoragePluginEnvVar{
		{Name: testPluginDirEnv},
		{Name: testPluginEnvFileEnv},
		{Name: "ORIGIN_SERVE_TEST_SET", Value: "a=b", Set: true},
	}, nil)
	sup, err := startPluginSupervisor(context.Background(), []string{os.Args[0], "-test.run=^$"}, env, nil)
	require.NoError(t, err)
	t.Cleanup(sup.Stop)
	require.Eventually(t, func() bool { return sup.ready() == nil }, 30*time.Second, 50*time.Millisecond)

	var got []byte
	require.Eventually(t, func() bool {
		got, err = os.ReadFile(envFile)
		return err == nil && len(got) > 0
	}, 30*time.Second, 50*time.Millisecond)
	vars := strings.Split(string(got), "\n")

	assert.Contains(t, vars, "ORIGIN_SERVE_TEST_SET=a=b")
	assert.Contains(t, vars, "STORAGE_PLUGIN_LISTEN_FD=3")
	assert.Contains(t, vars, testPluginDirEnv+"="+dir)
	for _, v := range vars {
		assert.False(t, strings.HasPrefix(v, "ORIGIN_SERVE_TEST_NOT_FOR_PLUGIN="), "an unlisted variable reached the plugin")
	}
}
