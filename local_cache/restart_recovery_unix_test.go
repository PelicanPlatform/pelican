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

package local_cache

import (
	"crypto/rand"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOSSpaceProbe(t *testing.T) {
	probe, ok := osSpaceProbe()
	require.True(t, ok)
	require.NotNil(t, probe.free)
	require.NotNil(t, probe.device)
	require.NotNil(t, probe.allocated)
}

func TestFreeBytes(t *testing.T) {
	dir := t.TempDir()
	_, err := freeBytes(dir)
	require.NoError(t, err)

	_, err = freeBytes(filepath.Join(dir, "missing"))
	require.Error(t, err)
}

func TestDeviceID(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0600))

	dirID, err := deviceID(dir)
	require.NoError(t, err)

	t.Run("paths on one filesystem share an id", func(t *testing.T) {
		fileID, err := deviceID(file)
		require.NoError(t, err)
		require.Equal(t, dirID, fileID)
	})

	t.Run("another filesystem has another id", func(t *testing.T) {
		// /dev is a filesystem of its own on Linux and macOS.
		devID, err := deviceID("/dev")
		require.NoError(t, err)
		require.NotEqual(t, dirID, devID)
	})

	t.Run("a missing path is reported as not existing", func(t *testing.T) {
		_, err := deviceID(filepath.Join(dir, "missing"))
		require.ErrorIs(t, err, fs.ErrNotExist)
	})
}

func TestAllocatedBytes(t *testing.T) {
	const length = 1 << 20
	dir := t.TempDir()

	// allocated returns what allocatedBytes says of the file at path.
	allocated := func(t *testing.T, path string) uint64 {
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, int64(length), info.Size())
		return allocatedBytes(info)
	}

	t.Run("a file with nothing written occupies less than its length", func(t *testing.T) {
		path := filepath.Join(dir, "unwritten")
		f, err := os.Create(path)
		require.NoError(t, err)
		require.NoError(t, f.Truncate(length))
		require.NoError(t, f.Close())
		require.Less(t, allocated(t, path), uint64(length))
	})

	t.Run("a fully written file occupies at least its length", func(t *testing.T) {
		// Random data, so a filesystem that compresses cannot shrink it.
		data := make([]byte, length)
		_, err := rand.Read(data)
		require.NoError(t, err)
		path := filepath.Join(dir, "written")
		f, err := os.Create(path)
		require.NoError(t, err)
		_, err = f.Write(data)
		require.NoError(t, err)
		require.NoError(t, f.Sync())
		require.NoError(t, f.Close())
		require.GreaterOrEqual(t, allocated(t, path), uint64(length))
	})
}
