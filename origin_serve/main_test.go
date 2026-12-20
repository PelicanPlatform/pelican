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

package origin_serve_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/storage_plugin"
	"github.com/pelicanplatform/pelican/test_utils"
)

// testStoragePluginDirEnv, when set, makes this test binary run as a storage
// plugin serving that directory instead of running tests.  The storage plugin
// supervisor tests start the binary that way.  It must not start with
// PELICAN_, which Pelican reads as configuration.
const testStoragePluginDirEnv = "ORIGIN_SERVE_TEST_STORAGE_PLUGIN_DIR"

// testStoragePluginEnvFileEnv, when set as well, names a file that the test
// plugin writes its environment to before serving.
const testStoragePluginEnvFileEnv = "ORIGIN_SERVE_TEST_STORAGE_PLUGIN_ENV_FILE"

// TestMain handles test setup and cleanup for the origin_serve_test package.
func TestMain(m *testing.M) {
	if dir := os.Getenv(testStoragePluginDirEnv); dir != "" {
		if f := os.Getenv(testStoragePluginEnvFileEnv); f != "" {
			if err := os.WriteFile(f, []byte(strings.Join(os.Environ(), "\n")), 0o600); err != nil {
				fmt.Fprintln(os.Stderr, "test storage plugin:", err)
				os.Exit(1)
			}
		}
		if err := storage_plugin.Serve(context.Background(), webdav.Dir(dir)); err != nil {
			fmt.Fprintln(os.Stderr, "test storage plugin:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	code := m.Run()
	test_utils.RemoveTestBinaries()
	os.Exit(code)
}
