//go:build cgo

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

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPackagingStampsPelicanRelease ties the three places that spell the
// release stamp together: the variable here, the linker flag the packaging
// sets, and what pelican-server looks for in the library's build information
// (xrootd/lotman_library_check.go). Renaming the variable without the
// packaging would ship libraries that every pelican-server treats as
// development builds and never checks.
func TestPackagingStampsPelicanRelease(t *testing.T) {
	if pelicanRelease != "" {
		t.Fatalf("pelicanRelease = %q in a test build, want it unset", pelicanRelease)
	}
	spec, err := os.ReadFile(filepath.Join("..", "..", "rpm", "pelican-lotman.spec"))
	if err != nil {
		t.Fatal(err)
	}
	const flag = "-X main.pelicanRelease=%{lotman_release}"
	if !strings.Contains(string(spec), flag) {
		t.Errorf("rpm/pelican-lotman.spec does not pass %q to the linker", flag)
	}
}
