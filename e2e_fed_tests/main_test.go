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
	"fmt"
	"os"
	"testing"

	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/storage_plugin"
	"github.com/pelicanplatform/pelican/test_utils"
)

// testStoragePluginDirEnv, when set, makes this test binary run as a storage
// plugin serving that directory instead of running tests; the plugin
// conformance backend has the origin start it that way.  It must not start
// with PELICAN_, which Pelican reads as configuration.
const testStoragePluginDirEnv = "E2E_TEST_STORAGE_PLUGIN_DIR"

// TestMain handles test setup and cleanup for the e2e_fed_tests package.
func TestMain(m *testing.M) {
	if dir := os.Getenv(testStoragePluginDirEnv); dir != "" {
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
