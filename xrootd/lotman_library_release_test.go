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

package xrootd

import (
	"debug/buildinfo"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLotmanLibraryRelease(t *testing.T) {
	stamped := func(ldflags string) *buildinfo.BuildInfo {
		return &buildinfo.BuildInfo{Settings: []debug.BuildSetting{{Key: "-ldflags", Value: ldflags}}}
	}
	// What rpm/pelican-lotman.spec passes, as Go records it.
	assert.Equal(t, "26.2.0", lotmanLibraryRelease(stamped(
		`-s -w -X main.pelicanRelease=26.2.0 -extldflags '-Wl,-soname,libLotMan.so'`)))
	assert.Equal(t, "26.2.0~rc.1^5.gabc12", lotmanLibraryRelease(stamped(
		`"-s -w -X main.pelicanRelease=26.2.0~rc.1^5.gabc12"`)))
	// The placeholder release of a build outside the release workflow, and a
	// development build, carry no release.
	assert.Equal(t, "", lotmanLibraryRelease(stamped(`-s -w -X main.pelicanRelease=0`)))
	assert.Equal(t, "", lotmanLibraryRelease(stamped(`-s -w`)))
	assert.Equal(t, "", lotmanLibraryRelease(&buildinfo.BuildInfo{}))
}

func TestFeatureRelease(t *testing.T) {
	for in, want := range map[string]string{
		"v26.2.0":              "v26.2",
		"26.2.3":               "v26.2",
		"26.2.0~rc.1":          "v26.2",
		"26.2.0~rc.1^5.gabc12": "v26.2",
		"v26.2.0-rc.1":         "v26.2",
		"26.2.1-next":          "v26.2",
		"dev":                  "",
		"":                     "",
	} {
		assert.Equal(t, want, featureRelease(in), in)
	}
}

func TestCheckLotmanLibraryRelease(t *testing.T) {
	const lib = "/usr/lib64/libLotMan.so"

	// An older Pelican's library is refused, and the error says which
	// release to install.
	err := checkLotmanLibraryRelease(lib, "26.1.4", "v26.2.0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "26.1.4")
	assert.Contains(t, err.Error(), "v26.2.0")
	assert.Contains(t, err.Error(), "26.2.x")
	assert.Contains(t, err.Error(), "pelican-lotman")
	// So is a newer one.
	require.Error(t, checkLotmanLibraryRelease(lib, "26.3.0~rc.1", "v26.2.0"))

	// The same feature release is accepted, a different patch included.
	require.NoError(t, checkLotmanLibraryRelease(lib, "26.2.0", "v26.2.0"))
	require.NoError(t, checkLotmanLibraryRelease(lib, "26.2.0^5.gabc12", "v26.2.1"))
	require.NoError(t, checkLotmanLibraryRelease(lib, "26.2.0~rc.1", "v26.2.0-rc.1"))

	// Nothing to compare: a development library or server.
	require.NoError(t, checkLotmanLibraryRelease(lib, "", "v26.2.0"))
	require.NoError(t, checkLotmanLibraryRelease(lib, "26.1.0", "dev"))
}
