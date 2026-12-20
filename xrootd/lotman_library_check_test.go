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

package xrootd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Stand-ins for the two libraries the check has to tell apart. Any Go build of
// Pelican records the same main module as Pelican's libLotMan, and this test
// binary is one. Any native executable that is not a Go program looks to the
// check exactly like the C++ libLotMan; /bin/sh is one on every Unix.
func pelicanGoObject(t *testing.T) string {
	exe, err := os.Executable()
	require.NoError(t, err)
	return exe
}

func foreignNativeObject(t *testing.T) string {
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skipf("no /bin/sh to stand in for a native library: %v", err)
	}
	return sh
}

// libDirWith makes a directory holding a libLotMan.so that links to target.
func libDirWith(t *testing.T, target string) string {
	dir := t.TempDir()
	require.NoError(t, os.Symlink(target, filepath.Join(dir, lotmanLibraryName)))
	return dir
}

func TestClassifyLotmanLibrary(t *testing.T) {
	kind, err := classifyLotmanLibrary(pelicanGoObject(t))
	require.NoError(t, err)
	assert.Equal(t, lotmanLibraryPelican, kind)

	kind, err = classifyLotmanLibrary(foreignNativeObject(t))
	require.NoError(t, err)
	assert.Equal(t, lotmanLibraryForeign, kind)

	notAnObject := filepath.Join(t.TempDir(), lotmanLibraryName)
	require.NoError(t, os.WriteFile(notAnObject, []byte("not a library"), 0o644))
	kind, err = classifyLotmanLibrary(notAnObject)
	assert.Error(t, err)
	assert.Equal(t, lotmanLibraryUnknown, kind)
}

func TestCheckLotmanLibraryIn(t *testing.T) {
	pelicanDir := libDirWith(t, pelicanGoObject(t))
	foreignDir := libDirWith(t, foreignNativeObject(t))

	t.Run("PelicanLibraryPasses", func(t *testing.T) {
		assert.NoError(t, checkLotmanLibraryIn([]string{pelicanDir}))
	})

	t.Run("ForeignLibraryRefused", func(t *testing.T) {
		err := checkLotmanLibraryIn([]string{foreignDir})
		require.Error(t, err)
		assert.Contains(t, err.Error(), filepath.Join(foreignDir, lotmanLibraryName))
		assert.Contains(t, err.Error(), "pelican-lotman")
		assert.Contains(t, err.Error(), "Cache.EnableLotman")
	})

	// The loader takes the first match in search order, and so must the check:
	// a Pelican library earlier on LD_LIBRARY_PATH shadows the C++ one in
	// /usr/lib64, and vice versa.
	t.Run("FirstInSearchOrderWins", func(t *testing.T) {
		assert.NoError(t, checkLotmanLibraryIn([]string{pelicanDir, foreignDir}))
		assert.Error(t, checkLotmanLibraryIn([]string{foreignDir, pelicanDir}))
	})

	// Anything the check cannot settle is allowed, so that a wrong guess can
	// never keep the cache from starting.
	t.Run("MissingLibraryAllowed", func(t *testing.T) {
		assert.NoError(t, checkLotmanLibraryIn([]string{t.TempDir()}))
	})

	t.Run("UnidentifiableLibraryAllowed", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, lotmanLibraryName), []byte("not a library"), 0o644))
		assert.NoError(t, checkLotmanLibraryIn([]string{dir}))
	})
}

func TestLotmanLoaderSearchPathsPutsLDLibraryPathFirst(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	t.Setenv("LD_LIBRARY_PATH", first+string(os.PathListSeparator)+second)
	dirs := lotmanLoaderSearchPaths()
	require.GreaterOrEqual(t, len(dirs), 2)
	assert.Equal(t, []string{filepath.Clean(first), filepath.Clean(second)}, dirs[:2])
	assert.Contains(t, dirs, "/usr/lib64")
}

// The e2e test that runs a cache on the installed libLotMan asks this which
// library that is and whether the cache would refuse it.
func TestLotmanLibraryForPurgePlugin(t *testing.T) {
	foreign := libDirWith(t, foreignNativeObject(t))
	t.Setenv("LD_LIBRARY_PATH", foreign)
	path, err := LotmanLibraryForPurgePlugin()
	assert.Equal(t, filepath.Join(foreign, lotmanLibraryName), path)
	require.Error(t, err)

	pelican := libDirWith(t, pelicanGoObject(t))
	t.Setenv("LD_LIBRARY_PATH", pelican)
	path, err = LotmanLibraryForPurgePlugin()
	assert.Equal(t, filepath.Join(pelican, lotmanLibraryName), path)
	require.NoError(t, err)
}
