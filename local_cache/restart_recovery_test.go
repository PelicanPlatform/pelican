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
	"container/heap"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	recoveryTestDBBytes     = 1 << 20 // what the test database directory holds
	recoveryTestObjectBytes = 1 << 20 // the length of each test object file
)

// The three test objects, oldest first.
var (
	recoveryTestOld = InstanceHash(strings.Repeat("a", instanceHashLen))
	recoveryTestMid = InstanceHash(strings.Repeat("b", instanceHashLen))
	recoveryTestNew = InstanceHash(strings.Repeat("c", instanceHashLen))

	// In local time, as the modification time of a file is reported.
	recoveryTestEpoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.Local)
	recoveryTestTimes = map[InstanceHash]time.Time{
		recoveryTestOld: recoveryTestEpoch,
		recoveryTestMid: recoveryTestEpoch.Add(time.Hour),
		recoveryTestNew: recoveryTestEpoch.Add(2 * time.Hour),
	}
)

// writeSizedFile creates a file of the given length, modified at modTime.
func writeSizedFile(t *testing.T, path string, length int64, modTime time.Time) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(length))
	require.NoError(t, f.Close())
	require.NoError(t, os.Chtimes(path, modTime, modTime))
}

// treeBytes returns the total length of the files under root.
func treeBytes(t *testing.T, root string) uint64 {
	t.Helper()
	var total uint64
	require.NoError(t, filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += uint64(info.Size())
		return nil
	}))
	return total
}

// sizeProbe is a probe for one filesystem of the given capacity whose only
// content is the files under root.  A file occupies its length.
func sizeProbe(t *testing.T, root string, capacity uint64) spaceProbe {
	return spaceProbe{
		free: func(string) (uint64, error) {
			used := treeBytes(t, root)
			if used > capacity {
				return 0, nil
			}
			return capacity - used, nil
		},
		device: func(path string) (uint64, error) {
			if _, err := os.Stat(path); err != nil {
				return 0, err
			}
			return 1, nil
		},
		allocated: func(info fs.FileInfo) uint64 { return uint64(info.Size()) },
	}
}

// recoveryTestTree is a cache directory whose database directory holds
// recoveryTestDBBytes and which is its own single storage directory.
type recoveryTestTree struct {
	t    *testing.T
	base string
}

func newRecoveryTestTree(t *testing.T, marked bool) recoveryTestTree {
	t.Helper()
	base := t.TempDir()
	writeSizedFile(t, filepath.Join(base, dbSubDir, "data"), recoveryTestDBBytes, recoveryTestEpoch)
	if marked {
		require.NoError(t, writeCacheMarker(base))
	}
	return recoveryTestTree{t: t, base: base}
}

// objectPath returns where the object's main file is stored.
func (tree recoveryTestTree) objectPath(hash InstanceHash) string {
	return filepath.Join(tree.base, objectsSubDir, filepath.FromSlash(GetInstanceStoragePath(hash)))
}

// addObjects stores one file of recoveryTestObjectBytes for each object.
func (tree recoveryTestTree) addObjects(hashes ...InstanceHash) {
	tree.t.Helper()
	for _, hash := range hashes {
		writeSizedFile(tree.t, tree.objectPath(hash), recoveryTestObjectBytes, recoveryTestTimes[hash])
	}
}

// probeWithFree returns a probe that, as the tree stands now, reports free
// bytes of free space.
func (tree recoveryTestTree) probeWithFree(free uint64) spaceProbe {
	return sizeProbe(tree.t, tree.base, treeBytes(tree.t, tree.base)+free)
}

// recover runs restart recovery on the tree.
func (tree recoveryTestTree) recover(probe spaceProbe) ([]InstanceHash, error) {
	return recoverFullDisk(tree.base, []string{tree.base}, probe)
}

func TestRecoveryThreshold(t *testing.T) {
	const dbDirBytes = 5 << 30
	require.Equal(t, uint64(dbDirBytes)+recoveryHeadroom, recoveryThreshold(dbDirBytes))
}

func TestDirAllocatedBytes(t *testing.T) {
	const firstBytes, secondBytes = 3000, 5000
	dir := t.TempDir()
	probe := sizeProbe(t, dir, 0)

	t.Run("adds up the files below the directory", func(t *testing.T) {
		writeSizedFile(t, filepath.Join(dir, "first"), firstBytes, recoveryTestEpoch)
		writeSizedFile(t, filepath.Join(dir, "sub", "second"), secondBytes, recoveryTestEpoch)
		total, err := dirAllocatedBytes(dir, probe)
		require.NoError(t, err)
		require.Equal(t, uint64(firstBytes+secondBytes), total)
	})

	t.Run("a missing directory occupies nothing", func(t *testing.T) {
		total, err := dirAllocatedBytes(filepath.Join(dir, "missing"), probe)
		require.NoError(t, err)
		require.Equal(t, uint64(0), total)
	})
}

func TestHasCacheMarker(t *testing.T) {
	dir := t.TempDir()
	require.False(t, hasCacheMarker(dir))
	require.NoError(t, os.WriteFile(filepath.Join(dir, cacheMarkerFileName), nil, 0600))
	require.True(t, hasCacheMarker(dir))
}

func TestWriteCacheMarker(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, writeCacheMarker(dir))
	// Writing it again, as every start does, leaves it in place.
	require.NoError(t, writeCacheMarker(dir))
	content, err := os.ReadFile(filepath.Join(dir, cacheMarkerFileName))
	require.NoError(t, err)
	require.Empty(t, content)
}

func TestRecoveryObjectOlderThan(t *testing.T) {
	older := recoveryObject{hash: recoveryTestMid, modTime: recoveryTestEpoch}
	newer := recoveryObject{hash: recoveryTestOld, modTime: recoveryTestEpoch.Add(time.Second)}
	require.True(t, older.olderThan(newer))
	require.False(t, newer.olderThan(older))

	// Objects modified at the same time are ordered by hash.
	sameTime := recoveryObject{hash: recoveryTestNew, modTime: recoveryTestEpoch}
	require.True(t, older.olderThan(sameTime))
	require.False(t, sameTime.olderThan(older))
}

func TestNewestFirst(t *testing.T) {
	old := recoveryObject{hash: recoveryTestOld, modTime: recoveryTestTimes[recoveryTestOld]}
	mid := recoveryObject{hash: recoveryTestMid, modTime: recoveryTestTimes[recoveryTestMid]}
	newest := recoveryObject{hash: recoveryTestNew, modTime: recoveryTestTimes[recoveryTestNew]}

	var h newestFirst
	for _, obj := range []recoveryObject{mid, newest, old} {
		heap.Push(&h, obj)
	}
	var popped []recoveryObject
	for h.Len() > 0 {
		popped = append(popped, heap.Pop(&h).(recoveryObject))
	}
	require.Equal(t, []recoveryObject{newest, mid, old}, popped)
}

func TestOldestObjectsAdd(t *testing.T) {
	old := recoveryObject{hash: recoveryTestOld, bytes: 100, modTime: recoveryTestTimes[recoveryTestOld]}
	mid := recoveryObject{hash: recoveryTestMid, bytes: 100, modTime: recoveryTestTimes[recoveryTestMid]}
	newest := recoveryObject{hash: recoveryTestNew, bytes: 100, modTime: recoveryTestTimes[recoveryTestNew]}

	t.Run("keeps the oldest objects that add up to the need", func(t *testing.T) {
		sel := &oldestObjects{need: 150}
		for _, obj := range []recoveryObject{newest, old, mid} {
			sel.add(obj)
		}
		require.Equal(t, []recoveryObject{old, mid}, sel.sorted())
		require.Equal(t, uint64(300), sel.totalBytes)
	})

	t.Run("keeps everything when it does not add up to the need", func(t *testing.T) {
		sel := &oldestObjects{need: 1000}
		for _, obj := range []recoveryObject{newest, old, mid} {
			sel.add(obj)
		}
		require.Equal(t, []recoveryObject{old, mid, newest}, sel.sorted())
		require.Equal(t, uint64(300), sel.totalBytes)
	})

	t.Run("passes over an object that occupies nothing", func(t *testing.T) {
		empty := recoveryObject{hash: recoveryTestOld, modTime: recoveryTestTimes[recoveryTestOld]}
		sel := &oldestObjects{need: 150}
		for _, obj := range []recoveryObject{empty, mid, newest} {
			sel.add(obj)
		}
		require.Equal(t, []recoveryObject{mid, newest}, sel.sorted())
		require.Equal(t, uint64(200), sel.totalBytes)
	})
}

func TestOldestObjectsSorted(t *testing.T) {
	old := recoveryObject{hash: recoveryTestOld, bytes: 1, modTime: recoveryTestTimes[recoveryTestOld]}
	mid := recoveryObject{hash: recoveryTestMid, bytes: 1, modTime: recoveryTestTimes[recoveryTestMid]}
	newest := recoveryObject{hash: recoveryTestNew, bytes: 1, modTime: recoveryTestTimes[recoveryTestNew]}

	sel := &oldestObjects{need: 3, kept: newestFirst{newest, old, mid}}
	require.Equal(t, []recoveryObject{old, mid, newest}, sel.sorted())
}

func TestScanObjects(t *testing.T) {
	const chunkBytes = 2000
	tree := newRecoveryTestTree(t, true)
	objectsDir := filepath.Join(tree.base, objectsSubDir)
	probe := sizeProbe(t, tree.base, 0)

	t.Run("a missing directory holds no objects", func(t *testing.T) {
		sel := &oldestObjects{need: 1}
		require.NoError(t, scanObjects(objectsDir, probe, sel))
		require.Empty(t, sel.sorted())
	})

	t.Run("an object is its main file and its chunk files", func(t *testing.T) {
		tree.addObjects(recoveryTestOld, recoveryTestMid)
		// The second object has two chunk files; the last one was written latest.
		midPath := tree.objectPath(recoveryTestMid)
		chunkTime := recoveryTestTimes[recoveryTestMid].Add(time.Minute)
		writeSizedFile(t, GetChunkPath(midPath, 1), chunkBytes, recoveryTestTimes[recoveryTestMid])
		writeSizedFile(t, GetChunkPath(midPath, 2), chunkBytes, chunkTime)
		// A file that is not an object is left out.
		writeSizedFile(t, filepath.Join(objectsDir, "notes.txt"), chunkBytes, recoveryTestEpoch)

		sel := &oldestObjects{need: 1 << 40}
		require.NoError(t, scanObjects(objectsDir, probe, sel))
		require.Equal(t, []recoveryObject{
			{
				hash:    recoveryTestOld,
				files:   []string{tree.objectPath(recoveryTestOld)},
				bytes:   recoveryTestObjectBytes,
				modTime: recoveryTestTimes[recoveryTestOld],
			},
			{
				hash:    recoveryTestMid,
				files:   []string{midPath, GetChunkPath(midPath, 1), GetChunkPath(midPath, 2)},
				bytes:   recoveryTestObjectBytes + 2*chunkBytes,
				modTime: chunkTime,
			},
		}, sel.sorted())
		require.Equal(t, uint64(2*recoveryTestObjectBytes+2*chunkBytes), sel.totalBytes)
	})
}

func TestRecoveryError(t *testing.T) {
	const free, threshold = 1 << 20, 3 << 30
	err := recoveryError(errRecoveryNotEnough, "/cache/db", free, threshold, "details")
	require.ErrorIs(t, err, errRecoveryNotEnough)
	require.EqualError(t, err, errRecoveryNotEnough.Error()+
		": the filesystem holding the cache database /cache/db has 1.0 MiB free,"+
		" and the database needs 3.0 GiB free to start; details")
}

func TestRecoverFullDisk(t *testing.T) {
	threshold := recoveryThreshold(recoveryTestDBBytes)
	all := []InstanceHash{recoveryTestOld, recoveryTestMid, recoveryTestNew}

	// requireStored checks which of the three objects still have their file.
	requireStored := func(t *testing.T, tree recoveryTestTree, want ...InstanceHash) {
		t.Helper()
		var stored []InstanceHash
		for _, hash := range all {
			if _, err := os.Stat(tree.objectPath(hash)); err == nil {
				stored = append(stored, hash)
			}
		}
		require.Equal(t, want, stored)
	}

	t.Run("enough free space deletes nothing", func(t *testing.T) {
		tree := newRecoveryTestTree(t, true)
		tree.addObjects(all...)
		removed, err := tree.recover(tree.probeWithFree(threshold))
		require.NoError(t, err)
		require.Empty(t, removed)
		requireStored(t, tree, all...)
	})

	t.Run("deletes the oldest objects until there is room", func(t *testing.T) {
		tree := newRecoveryTestTree(t, true)
		tree.addObjects(all...)
		// One and a half objects short: the two oldest have to go.
		removed, err := tree.recover(tree.probeWithFree(threshold - recoveryTestObjectBytes*3/2))
		require.NoError(t, err)
		require.Equal(t, []InstanceHash{recoveryTestOld, recoveryTestMid}, removed)
		requireStored(t, tree, recoveryTestNew)
	})

	t.Run("deletes an object's chunk files with it", func(t *testing.T) {
		tree := newRecoveryTestTree(t, true)
		tree.addObjects(recoveryTestOld, recoveryTestMid)
		chunk := GetChunkPath(tree.objectPath(recoveryTestOld), 1)
		writeSizedFile(t, chunk, recoveryTestObjectBytes, recoveryTestTimes[recoveryTestOld])
		// One and a half objects short: the oldest, with its chunk, is enough.
		removed, err := tree.recover(tree.probeWithFree(threshold - recoveryTestObjectBytes*3/2))
		require.NoError(t, err)
		require.Equal(t, []InstanceHash{recoveryTestOld}, removed)
		requireStored(t, tree, recoveryTestMid)
		require.NoFileExists(t, chunk)
	})

	t.Run("reports an object once when its files are in two storage directories", func(t *testing.T) {
		tree := newRecoveryTestTree(t, true)
		tree.addObjects(recoveryTestOld)
		// A second storage directory holds a chunk of the same object.
		second := filepath.Join(tree.base, "second")
		chunk := GetChunkPath(filepath.Join(second, objectsSubDir, filepath.FromSlash(GetInstanceStoragePath(recoveryTestOld))), 1)
		writeSizedFile(t, chunk, recoveryTestObjectBytes, recoveryTestTimes[recoveryTestOld])
		require.NoError(t, writeCacheMarker(second))
		// One and a half objects short: both files have to go.
		probe := tree.probeWithFree(threshold - recoveryTestObjectBytes*3/2)
		removed, err := recoverFullDisk(tree.base, []string{tree.base, second}, probe)
		require.NoError(t, err)
		require.Equal(t, []InstanceHash{recoveryTestOld}, removed)
		requireStored(t, tree)
		require.NoFileExists(t, chunk)
	})

	t.Run("no database yet and no objects stops the start", func(t *testing.T) {
		base := t.TempDir()
		removed, err := recoverFullDisk(base, []string{base}, sizeProbe(t, base, 0))
		require.ErrorIs(t, err, errRecoveryNoObjectDir)
		require.Empty(t, removed)
	})

	t.Run("objects on another filesystem stop the start", func(t *testing.T) {
		tree := newRecoveryTestTree(t, true)
		tree.addObjects(all...)
		probe := tree.probeWithFree(0)
		objectsDir := filepath.Join(tree.base, objectsSubDir)
		probe.device = func(path string) (uint64, error) {
			if path == objectsDir {
				return 2, nil
			}
			return 1, nil
		}
		removed, err := tree.recover(probe)
		require.ErrorIs(t, err, errRecoveryNoObjectDir)
		require.Empty(t, removed)
		requireStored(t, tree, all...)
	})

	t.Run("a storage directory without the marker stops the start", func(t *testing.T) {
		tree := newRecoveryTestTree(t, false)
		tree.addObjects(all...)
		removed, err := tree.recover(tree.probeWithFree(0))
		require.ErrorIs(t, err, errRecoveryNoMarker)
		require.Empty(t, removed)
		requireStored(t, tree, all...)
	})

	t.Run("too few objects stop the start with nothing deleted", func(t *testing.T) {
		tree := newRecoveryTestTree(t, true)
		tree.addObjects(all...)
		// Four objects short, and there are only three.
		removed, err := tree.recover(tree.probeWithFree(threshold - 4*recoveryTestObjectBytes))
		require.ErrorIs(t, err, errRecoveryNotEnough)
		require.Empty(t, removed)
		requireStored(t, tree, all...)
	})

	t.Run("space that does not come back stops the start", func(t *testing.T) {
		tree := newRecoveryTestTree(t, true)
		tree.addObjects(all...)
		// Something else takes the space as fast as it is freed.
		probe := tree.probeWithFree(0)
		probe.free = func(string) (uint64, error) { return threshold - recoveryTestObjectBytes*3/2, nil }
		removed, err := tree.recover(probe)
		require.ErrorIs(t, err, errRecoveryStillFull)
		require.Empty(t, removed)
		requireStored(t, tree, recoveryTestNew)
	})
}
