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
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

func newRootTestStorage(t *testing.T) (*CacheDB, *StorageManager, string) {
	t.Helper()
	InitIssuerKeyForTests(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dir := t.TempDir()
	db, err := NewCacheDB(ctx, dir)
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	egrp, _ := errgroup.WithContext(ctx)
	sm, err := NewStorageManager(db, []string{dir}, 0, egrp)
	require.NoError(t, err)
	t.Cleanup(sm.Close)
	return db, sm, dir
}

// TestStorageRootRefusesEscapingSymlink: object files are reached through an
// os.Root on the objects directory, so a symlink planted in the fan-out tree
// cannot redirect a read or a write to somewhere else on the host.
func TestStorageRootRefusesEscapingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs privileges on Windows")
	}
	_, sm, dir := newRootTestStorage(t)

	hash := mustInstanceHash("abcd" + "000000000000000000000000000000000000000000000000000000000001")

	// objects/ab -> a directory outside the store holding cd/<rest>.
	outside := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(outside, "cd"), 0750))
	victim := filepath.Join(outside, "cd", hash.String()[4:])
	require.NoError(t, os.WriteFile(victim, []byte("not the cache's"), 0600))
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, objectsSubDir, "ab")))

	_, err := sm.openChunkFile(StorageIDFirstDisk, hash, 0, os.O_RDWR)
	assert.Error(t, err, "opening through a symlink that leaves the store must fail")

	_, err = sm.createChunkFile(StorageIDFirstDisk, hash, 0)
	assert.Error(t, err, "creating through a symlink that leaves the store must fail")

	assert.Error(t, sm.removeChunkFile(StorageIDFirstDisk, hash, 0), "so must removing through it")
	data, err := os.ReadFile(victim)
	require.NoError(t, err, "the file outside the store must survive")
	assert.Equal(t, "not the cache's", string(data))
}

// TestStorageRootUnknownDirectory: a storage ID with no directory is never
// resolved to some other directory; it reads as a missing file.
func TestStorageRootUnknownDirectory(t *testing.T) {
	_, sm, _ := newRootTestStorage(t)
	hash := testInstanceHash(7)

	_, err := sm.openChunkFile(StorageID(200), hash, 0, os.O_RDWR|os.O_CREATE)
	assert.ErrorIs(t, err, fs.ErrNotExist)
	_, err = sm.statChunkFile(StorageID(200), hash, 0)
	assert.ErrorIs(t, err, fs.ErrNotExist)
	assert.NoError(t, sm.removeChunkFile(StorageID(200), hash, 0))
}

// TestStorageRootReadOnlyMissingDirectory: an offline tool opening a store
// whose directory is not mounted still starts, and the directory's objects
// read as missing.
func TestStorageRootReadOnlyMissingDirectory(t *testing.T) {
	db, sm, dir := newRootTestStorage(t)
	hash := testInstanceHash(8)
	f, err := sm.createChunkFile(StorageIDFirstDisk, hash, 0)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	sm.Close()

	require.NoError(t, os.RemoveAll(filepath.Join(dir, objectsSubDir)))
	ro, err := NewStorageManagerReadOnly(dir, db)
	require.NoError(t, err)
	t.Cleanup(ro.Close)

	_, err = ro.statChunkFile(StorageIDFirstDisk, hash, 0)
	assert.ErrorIs(t, err, fs.ErrNotExist)
	usage := ro.DiskUsage()
	assert.Zero(t, usage.TotalFiles)
}

// TestObjectIsResolvableChecksEveryChunk: a chunked object with a chunk on a
// directory that has since been removed from the configuration is a miss --
// re-fetched, rather than failing every read -- even though its base storage
// ID still resolves.
func TestObjectIsResolvableChecksEveryChunk(t *testing.T) {
	_, sm, _ := newRootTestStorage(t)
	const removed = StorageID(3)
	chunked := func(locations ...StorageID) *CacheMetadata {
		meta := &CacheMetadata{
			StorageID:     StorageIDFirstDisk,
			ContentLength: int64(len(locations)+1) * (4 << 20),
			ChunkSizeCode: BytesToChunkSizeCode(4 << 20),
		}
		for _, id := range locations {
			meta.ChunkLocations = append(meta.ChunkLocations, ChunkLocation{StorageID: id})
		}
		return meta
	}

	assert.True(t, sm.objectIsResolvable(&CacheMetadata{StorageID: StorageIDFirstDisk}))
	assert.True(t, sm.objectIsResolvable(&CacheMetadata{StorageID: StorageIDInline}))
	assert.False(t, sm.objectIsResolvable(&CacheMetadata{StorageID: removed}))

	assert.True(t, sm.objectIsResolvable(chunked(StorageIDFirstDisk, StorageIDFirstDisk)))
	assert.True(t, sm.objectIsResolvable(chunked(StorageIDFirstDisk, StorageIDInline)),
		"an unallocated chunk is not stored anywhere yet")
	assert.False(t, sm.objectIsResolvable(chunked(StorageIDFirstDisk, removed)),
		"a chunk on a removed directory makes the whole object unreadable")

	// And the failure the check prevents: the chunk cannot be opened, nor
	// recreated, anywhere.
	hash := testInstanceHash(9)
	meta := chunked(removed)
	_, err := sm.getChunkFile(hash, meta, 1)
	assert.ErrorIs(t, err, fs.ErrNotExist)
	_, err = sm.createChunkFile(removed, hash, 1)
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

// TestStorageSymlinkCheckAtStartup: a fan-out directory that is a symlink the
// root cannot follow -- an operator spreading one storage directory over
// several disks -- is refused when the cache starts, with an error that says
// why, instead of every read beneath it failing later.  A symlink that stays
// inside the tree is followed, so it is accepted.
func TestStorageSymlinkCheckAtStartup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs privileges on Windows")
	}
	InitIssuerKeyForTests(t)

	start := func(t *testing.T, plant func(objects string)) error {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		dir := t.TempDir()
		objects := filepath.Join(dir, objectsSubDir)
		require.NoError(t, os.MkdirAll(objects, 0750))
		plant(objects)
		db, err := NewCacheDB(ctx, dir)
		require.NoError(t, err)
		t.Cleanup(func() { db.Close() })
		egrp, _ := errgroup.WithContext(ctx)
		sm, err := NewStorageManager(db, []string{dir}, 0, egrp)
		if err == nil {
			sm.Close()
		}
		return err
	}

	t.Run("FanOutToAnotherDisk", func(t *testing.T) {
		other := t.TempDir()
		err := start(t, func(objects string) {
			require.NoError(t, os.Symlink(other, filepath.Join(objects, "ab")))
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symbolic link")
	})

	t.Run("SecondLevel", func(t *testing.T) {
		other := t.TempDir()
		err := start(t, func(objects string) {
			require.NoError(t, os.MkdirAll(filepath.Join(objects, "ab"), 0750))
			require.NoError(t, os.Symlink(other, filepath.Join(objects, "ab", "cd")))
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symbolic link")
	})

	t.Run("AbsoluteBackInside", func(t *testing.T) {
		err := start(t, func(objects string) {
			require.NoError(t, os.MkdirAll(filepath.Join(objects, "aa"), 0750))
			require.NoError(t, os.Symlink(filepath.Join(objects, "aa"), filepath.Join(objects, "ab")))
		})
		require.Error(t, err, "os.Root refuses absolute links even into the tree")
	})

	t.Run("UnlistableFanOutIsOnlyAWarning", func(t *testing.T) {
		// A fan-out directory that cannot be listed (a bad sector, a stray
		// root-owned directory) costs the objects beneath it, as it would
		// have without the check, not the whole cache.
		if os.Geteuid() == 0 {
			t.Skip("root can list a directory whatever its mode")
		}
		var locked string
		err := start(t, func(objects string) {
			locked = filepath.Join(objects, "3f")
			require.NoError(t, os.MkdirAll(locked, 0750))
			require.NoError(t, os.Chmod(locked, 0))
			t.Cleanup(func() { _ = os.Chmod(locked, 0750) })
		})
		assert.NoError(t, err)
	})

	t.Run("RelativeInsideIsFine", func(t *testing.T) {
		err := start(t, func(objects string) {
			require.NoError(t, os.MkdirAll(filepath.Join(objects, "aa"), 0750))
			require.NoError(t, os.Symlink("aa", filepath.Join(objects, "ab")))
		})
		assert.NoError(t, err)
	})
}

// failingReadDirFS is an fs.FS whose listing of some directories fails.
type failingReadDirFS struct {
	fstest.MapFS
	fail map[string]bool
}

func (f failingReadDirFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if f.fail[name] {
		return nil, &fs.PathError{Op: "readdirent", Path: name, Err: syscall.EIO}
	}
	return f.MapFS.ReadDir(name)
}

// TestFanoutSymlinkCheckToleratesListingErrors: only a symlink stops the
// cache from starting.  A listing that fails -- of objects/ itself or of one
// fan-out directory -- is logged and the rest is still checked.
func TestFanoutSymlinkCheckToleratesListingErrors(t *testing.T) {
	tree := fstest.MapFS{
		"3f/aa/" + strings.Repeat("0", 60): {},
		"ab/cd":                            {Mode: fs.ModeSymlink},
		"cd/ef/" + strings.Repeat("1", 60): {},
	}
	broken := errors.New("cannot be followed")
	follow := func(name string) error {
		if name == "ab/cd" {
			return broken
		}
		return nil
	}
	noSymlink := fstest.MapFS{"3f/aa/" + strings.Repeat("0", 60): {}}

	t.Run("ObjectsDirUnlistable", func(t *testing.T) {
		fsys := failingReadDirFS{MapFS: tree, fail: map[string]bool{".": true}}
		assert.NoError(t, checkFanoutSymlinks(fsys, follow, "/data/objects"))
	})
	t.Run("FanOutUnlistable", func(t *testing.T) {
		fsys := failingReadDirFS{MapFS: noSymlink, fail: map[string]bool{"3f": true}}
		assert.NoError(t, checkFanoutSymlinks(fsys, follow, "/data/objects"))
	})
	t.Run("SymlinkStillRefusedPastAnUnlistableDir", func(t *testing.T) {
		fsys := failingReadDirFS{MapFS: tree, fail: map[string]bool{"3f": true}}
		err := checkFanoutSymlinks(fsys, follow, "/data/objects")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "symbolic link")
	})
}

// TestScansStatThroughTheRoot: the metadata scan and DiskUsage reach the
// files they list through the storage directory's root, as every other
// object-file operation does, so they keep working on the directory the
// cache opened after it is renamed (here) or mounted over.  Statting by
// absolute path instead -- which fs.DirEntry.Info does for a root's listing
// in Go 1.26.0, the release go.mod names (later releases stat through the
// root) -- made every entry fail: DiskUsage counted nothing and the scan,
// seeing walk errors, removed nothing.
func TestScansStatThroughTheRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows cannot rename a directory that has open handles")
	}
	InitIssuerKeyForTests(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := NewCacheDB(ctx, t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	parent := t.TempDir()
	dir := filepath.Join(parent, "store")
	require.NoError(t, os.Mkdir(dir, 0750))
	egrp, _ := errgroup.WithContext(ctx)
	sm, err := NewStorageManager(db, []string{dir}, 0, egrp)
	require.NoError(t, err)
	t.Cleanup(sm.Close)
	id := sm.DirIDs()[0]

	// A file no metadata record claims: an orphan, old enough to remove.
	orphan := namedInstanceHash("orphan")
	f, err := sm.createChunkFile(id, orphan, 0)
	require.NoError(t, err)
	_, err = f.Write([]byte("orphaned"))
	require.NoError(t, err)
	require.NoError(t, f.Close())
	old := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(sm.chunkFilePath(id, orphan, 0), old, old))

	require.NoError(t, os.Rename(dir, filepath.Join(parent, "moved")))

	usage := sm.DiskUsage()
	assert.Equal(t, int64(1), usage.TotalFiles, "DiskUsage must see the file through the root")
	assert.Equal(t, int64(len("orphaned")), usage.TotalBytesOnDisk)

	checker := NewConsistencyChecker(db, sm, ConsistencyConfig{MetadataScanActiveMs: 1000, MinAgeForCleanup: 0})
	require.NoError(t, checker.RunMetadataScan(ctx, nil))
	_, err = sm.statChunkFile(id, orphan, 0)
	assert.ErrorIs(t, err, fs.ErrNotExist, "the scan must remove the orphan through the root")
}
