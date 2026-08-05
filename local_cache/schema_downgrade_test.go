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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RoaringBitmap/roaring"
	"github.com/dgraph-io/badger/v4"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmihailenco/msgpack/v5"

	"github.com/pelicanplatform/pelican/config"
)

// dumpRaw returns every record of the database under baseDir, with the
// database closed again.
func dumpRaw(t *testing.T, baseDir string) map[string]string {
	t.Helper()
	db := openRawBadger(t, baseDir)
	records := make(map[string]string)
	require.NoError(t, db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			if err := it.Item().Value(func(val []byte) error {
				records[string(it.Item().Key())] = string(val)
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	}))
	require.NoError(t, db.Close())
	return records
}

// setRawVersion stamps a schema version on the closed database under baseDir,
// or removes the stamp if version is empty.
func setRawVersion(t *testing.T, baseDir, version string) {
	t.Helper()
	db := openRawBadger(t, baseDir)
	require.NoError(t, db.Update(func(txn *badger.Txn) error {
		if version == "" {
			return txn.Delete([]byte(KeySchemaVersion))
		}
		return txn.Set([]byte(KeySchemaVersion), []byte(version))
	}))
	require.NoError(t, db.Close())
}

// requireVersion2Records checks the records of a downgraded database against
// what a version-2 binary understands: no record has a field, or a key prefix,
// that version 2 lacks, no completed object is missing blocks, and each usage
// counter is what the records add up to.
func requireVersion2Records(t *testing.T, baseDir string) map[string]string {
	t.Helper()
	records := dumpRaw(t, baseDir)
	require.Equal(t, "2", records[KeySchemaVersion])
	want := make(map[string]int64)
	for key, val := range records {
		assert.False(t, strings.HasPrefix(key, PrefixTierPromote), "%s is left", key)
		hash, isMeta := strings.CutPrefix(key, PrefixMeta)
		if !isMeta {
			continue
		}
		var fields map[string]any
		require.NoError(t, msgpack.Unmarshal([]byte(val), &fields))
		assert.NotContains(t, fields, "cold", "object %s still names a kept cold copy", hash)
		var meta CacheMetadata
		require.NoError(t, msgpack.Unmarshal([]byte(val), &meta))
		if state, ok := records[string(StateKey(InstanceHash(hash)))]; ok && !meta.Completed.IsZero() {
			blocks := roaring.New()
			require.NoError(t, blocks.UnmarshalBinary([]byte(state)))
			assert.Equal(t, uint64(CalculateBlockCount(meta.ContentLength)), blocks.GetCardinality(),
				"completed object %s is missing blocks", hash)
		}
		for sid, n := range meta.ResidentBytes() {
			want[string(UsageKey(sid, meta.NamespaceID))] += n
		}
	}
	for key, val := range records {
		if strings.HasPrefix(key, PrefixUsage) {
			assert.Equal(t, want[key], decodeUsage([]byte(val)), "usage counter %s", key)
			delete(want, key)
		}
	}
	assert.Empty(t, want, "usage without a counter")
	return records
}

// fillWhole copies all of a promoted object back from its cold copy.
func (e *coldCacheEnv) fillWhole(t *testing.T, hash InstanceHash, size int) {
	t.Helper()
	awaitFill(t, e.coldFill(t, e.pc.promoter, hash, 0, CalculateBlockCount(int64(size))-1))
	e.waitPromoted(t, hash)
}

// TestDowngradeSchemaCache checks what a downgrade does to each kind of object
// cold tiering leaves in a cache: one fully copied back keeps its local copy
// and forgets the cold one, one partly copied back goes back to its cold copy
// and loses its local file, and one on the cold target, or that never left
// local storage, is left alone.  Only a partly copied back object whose copy is
// on a target the database does not know is removed.
// The newer version then opens the result like any version-2 database.
func TestDowngradeSchemaCache(t *testing.T) {
	env := newColdCache(t, 0)
	pc := env.pc
	baseDir := pc.db.baseDir
	data := coldTestData(64*BlockDataSize + 5)
	size := CalculateFileSize(int64(len(data)))

	const path = "/test/cold/full.bin"
	full := env.putColdObject(t, path, data)
	env.promoteForTest(t, full)
	env.fillWhole(t, full, len(data))
	partial := env.putColdObject(t, "/test/cold/partial.bin", data)
	env.promoteForTest(t, partial)
	awaitFill(t, env.coldFill(t, pc.promoter, partial, 3, 9))
	require.NoError(t, pc.eviction.RecordAccess(partial))
	require.NoError(t, pc.db.SetTierPromoteIntent(partial))
	partialCopy := env.coldCopy(t, partial)
	partialAccess, err := pc.storage.GetMetadata(partial)
	require.NoError(t, err)
	require.False(t, partialAccess.LastAccessTime.IsZero())
	// A partly promoted object whose copy is on a target the database no
	// longer has a record of.
	lost := env.putColdObject(t, "/test/cold/lost.bin", data)
	env.promoteForTest(t, lost)
	awaitFill(t, env.coldFill(t, pc.promoter, lost, 0, 2))
	const goneTarget = StorageID(99)
	lostMeta, err := pc.storage.GetMetadata(lost)
	require.NoError(t, err)
	lostMeta.ColdCopy.StorageID = goneTarget
	require.NoError(t, pc.db.SetMetadata(lost, lostMeta))
	nsID := pc.getNamespaceID(t.Context(), path)
	require.NoError(t, pc.db.AddUsage(env.tierID, nsID, -size))
	require.NoError(t, pc.db.AddUsage(goneTarget, nsID, size))
	resident := env.putColdObject(t, "/test/cold/resident.bin", data)
	local := InstanceHash(fmt.Sprintf("%064d", 7))
	storeTestObject(t, env.ctx, pc.storage, local, data, env.diskID, pc.getNamespaceID(t.Context(), path))
	// Left over from a promotion that ended without its record being cleared.
	require.NoError(t, pc.db.SetTierPromoteIntent(local))
	require.Equal(t, 3*size, env.usage(t, env.tierID, path))
	require.Equal(t, 4*size, env.usage(t, env.diskID, path))
	files := map[InstanceHash]string{}
	for _, hash := range []InstanceHash{full, partial, lost, local} {
		files[hash] = pc.storage.getObjectPathForDir(env.diskID, hash)
		require.FileExists(t, files[hash])
	}
	require.NoError(t, pc.Close())
	before := dumpRaw(t, baseDir)
	require.Equal(t, "3", before[KeySchemaVersion])

	result, err := DowngradeSchema(t.Context(), baseDir, StoreModeCache, 2)
	require.NoError(t, err)
	assert.Equal(t, &SchemaDowngrade{Found: 3, Versioned: true, Changed: true,
		CopiesForgotten: 1, ForgottenBytes: int64(len(data)), ObjectsMovedBack: 1, ObjectsRemoved: 1}, result)

	after := requireVersion2Records(t, baseDir)
	assert.FileExists(t, files[full])
	assert.FileExists(t, files[local])
	assert.NoFileExists(t, files[partial])
	assert.NoFileExists(t, files[lost])
	for key := range after {
		assert.NotContains(t, key, string(lost), "a record of the removed object is left")
	}
	// The partly promoted object is on its cold target again, as eviction
	// leaves it, and charged there only.
	var moved CacheMetadata
	require.NoError(t, msgpack.Unmarshal([]byte(after[string(MetaKey(partial))]), &moved))
	assert.Equal(t, env.tierID, moved.StorageID)
	require.NotNil(t, moved.Remote)
	assert.Equal(t, partialCopy, *moved.Remote)
	assert.False(t, moved.Completed.IsZero())
	assert.NotContains(t, after, string(StateKey(partial)))
	assert.Contains(t, after, string(LRUKey(env.tierID, nsID, moved.LastAccessTime, partial)))
	assert.NotContains(t, after, string(LRUKey(env.diskID, nsID, moved.LastAccessTime, partial)))
	assert.Equal(t, 2*size, decodeUsage([]byte(after[string(UsageKey(env.tierID, nsID))])),
		"the resident object, and the one moved back to its copy")
	assert.Equal(t, 2*size, decodeUsage([]byte(after[string(UsageKey(env.diskID, nsID))])))
	assert.Zero(t, decodeUsage([]byte(after[string(UsageKey(goneTarget, nsID))])))
	for _, hash := range []InstanceHash{resident, local} {
		for key, val := range before {
			if strings.Contains(key, string(hash)) && !strings.HasPrefix(key, PrefixTierPromote) {
				assert.Equal(t, val, after[key], "%s was rewritten", key)
			}
		}
	}

	// Again: there is nothing left to do.
	result, err = DowngradeSchema(t.Context(), baseDir, StoreModeCache, 2)
	require.NoError(t, err)
	assert.Equal(t, &SchemaDowngrade{Found: 2, Versioned: true}, result)
	assert.Equal(t, after, dumpRaw(t, baseDir))

	db, err := NewCacheDB(t.Context(), baseDir)
	require.NoError(t, err)
	defer db.Close()
	requireSchemaVersion(t, db, 3)
	storage, err := NewStorageManagerReadOnly(baseDir, db)
	require.NoError(t, err)
	defer storage.Close()
	for _, hash := range []InstanceHash{full, local} {
		got, err := storage.ReadBlocks(hash, 0, len(data))
		require.NoError(t, err)
		assert.Equal(t, data, got)
	}
}

// TestDowngradeSchemaInterrupted checks a downgrade that stops partway: the
// database is still at version 3, and either a second run finishes the job or
// version 3 goes on using it, with every counter right.
func TestDowngradeSchemaInterrupted(t *testing.T) {
	interrupted := func(t *testing.T) (baseDir string, env *coldCacheEnv) {
		env = newColdCache(t, 0)
		baseDir = env.pc.db.baseDir
		data := coldTestData(16 * BlockDataSize)
		for i := range 6 {
			hash := env.putColdObject(t, fmt.Sprintf("/test/cold/%d.bin", i), data)
			env.promoteForTest(t, hash)
			if i%2 == 0 {
				env.fillWhole(t, hash, len(data))
			}
			require.NoError(t, env.pc.db.SetTierPromoteIntent(hash))
		}
		require.NoError(t, env.pc.Close())

		ctx, cancel := context.WithCancelCause(t.Context())
		stopped := errors.New("stopped by the test")
		d := schemaDowngrader{batch: 1}
		batches := 0
		d.afterBatch = func() {
			if batches++; batches == 3 {
				cancel(stopped)
			}
		}
		_, err := d.run(ctx, baseDir, StoreModeCache, 2)
		require.ErrorIs(t, err, stopped)
		assert.Contains(t, err.Error(), "schema version 3")
		require.Equal(t, 3, d.report.CopiesForgotten+d.report.ObjectsMovedBack)
		require.Equal(t, "3", dumpRaw(t, baseDir)[KeySchemaVersion])
		return baseDir, env
	}

	t.Run("ThenRunAgain", func(t *testing.T) {
		baseDir, _ := interrupted(t)
		result, err := DowngradeSchema(t.Context(), baseDir, StoreModeCache, 2)
		require.NoError(t, err)
		assert.True(t, result.Changed)
		assert.Equal(t, 3, result.CopiesForgotten+result.ObjectsMovedBack, "only what the first run left")
		requireVersion2Records(t, baseDir)
	})

	t.Run("ThenUseTheNewerVersion", func(t *testing.T) {
		baseDir, env := interrupted(t)
		db, err := NewCacheDB(t.Context(), baseDir)
		require.NoError(t, err)
		defer db.Close()
		usage, err := db.GetAllUsage()
		require.NoError(t, err)
		actual := make(map[StorageUsageKey]int64)
		require.NoError(t, db.ScanMetadata(func(hash InstanceHash, meta *CacheMetadata) error {
			for sid, n := range meta.PerDirectoryBytes() {
				actual[StorageUsageKey{StorageID: sid, NamespaceID: meta.NamespaceID}] += n
			}
			if meta.ColdCopy == nil {
				state, err := db.GetBlockState(hash)
				require.NoError(t, err)
				assert.Equal(t, uint64(CalculateBlockCount(meta.ContentLength)), state.GetCardinality(),
					"an object without its cold copy must have all its blocks")
			} else {
				assert.Equal(t, env.tierID, meta.ColdCopy.StorageID)
			}
			return nil
		}))
		assert.Equal(t, actual, usage)
	})
}

// TestDowngradeSchemaUsageDeltas checks a counter that a crash left as deltas,
// which a plain read sees only the last of.
func TestDowngradeSchemaUsageDeltas(t *testing.T) {
	env := newColdCache(t, 0)
	baseDir := env.pc.db.baseDir
	data := coldTestData(16 * BlockDataSize)
	hash := env.putColdObject(t, "/test/cold/deltas.bin", data)
	env.promoteForTest(t, hash)
	env.fillWhole(t, hash, len(data))
	require.NoError(t, env.pc.Close())

	db := openRawBadger(t, baseDir)
	nsID := NamespaceID(77)
	for range 3 {
		op := db.GetMergeOperator(UsageKey(env.diskID, nsID), usageMergeFunc, time.Hour)
		require.NoError(t, op.Add(encodeUsage(100)))
		// Not stopped, which would add the deltas up: the process dies.
	}
	require.NoError(t, db.Close())

	_, err := DowngradeSchema(t.Context(), baseDir, StoreModeCache, 2)
	require.NoError(t, err)
	records := dumpRaw(t, baseDir)
	assert.Equal(t, int64(300), decodeUsage([]byte(records[string(UsageKey(env.diskID, nsID))])))
}

// TestDowngradeSchemaPStore checks that a pstore's downgrade changes the
// version and nothing else, even records that a cache's would rewrite.
func TestDowngradeSchemaPStore(t *testing.T) {
	InitIssuerKeyForTests(t)
	dir := t.TempDir()
	db, err := NewCacheDB(t.Context(), dir)
	require.NoError(t, err)
	require.NoError(t, db.EnsureStoreMode(StoreModePStore))
	hash := writeSampleObject(t, db)
	meta, err := db.GetMetadata(hash)
	require.NoError(t, err)
	meta.ColdCopy = &ColdCopy{StorageID: 9, Remote: TierObjectInfo{Size: meta.ContentLength}}
	require.NoError(t, db.SetMetadata(hash, meta))
	setRawKey(t, db, PrefixDirent+"/\x00data", []byte("entry"))
	setRawKey(t, db, string(TierPromoteKey(hash)), []byte("started"))
	require.NoError(t, db.AddUsage(1, 1, 4096))
	require.NoError(t, db.Close())
	want := dumpRaw(t, dir)
	require.Equal(t, "3", want[KeySchemaVersion])

	_, err = DowngradeSchema(t.Context(), dir, StoreModeCache, 2)
	require.ErrorContains(t, err, `belongs to a "pstore" store`)
	require.Equal(t, want, dumpRaw(t, dir), "a refused downgrade must change nothing")

	result, err := DowngradeSchema(t.Context(), dir, StoreModePStore, 2)
	require.NoError(t, err)
	assert.Equal(t, &SchemaDowngrade{Found: 3, Versioned: true, Changed: true}, result)
	want[KeySchemaVersion] = "2"
	assert.Equal(t, want, dumpRaw(t, dir))
}

// TestDowngradeSchemaChangesNothing checks the databases a downgrade has
// nothing to do for, and those it refuses: none of them is written to.
func TestDowngradeSchemaChangesNothing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string // empty for no marker
		mode    StoreMode
		to      SchemaVersion
		want    *SchemaDowngrade
		refused string
	}{
		{name: "AlreadyThere", version: "2", mode: StoreModeCache, to: 2, want: &SchemaDowngrade{Found: 2, Versioned: true}},
		{name: "Older", version: "1", mode: StoreModeCache, to: 2, want: &SchemaDowngrade{Found: 1, Versioned: true}},
		{name: "Unversioned", mode: StoreModeCache, to: 2, want: &SchemaDowngrade{}},
		{name: "Newer", version: "4", mode: StoreModeCache, to: 2, refused: "schema version 4"},
		{name: "Malformed", version: "x", mode: StoreModeCache, to: 2, refused: "not a version number"},
		{name: "ToOne", version: "3", mode: StoreModeCache, to: 1, refused: "can only downgrade a database to schema version 2"},
		{name: "ToCurrent", version: "3", mode: StoreModeCache, to: 3, refused: "can only downgrade a database to schema version 2"},
		{name: "CacheAsPStore", version: "3", mode: StoreModePStore, to: 2, refused: `belongs to a "cache" store`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			InitIssuerKeyForTests(t)
			dir := t.TempDir()
			db, err := NewCacheDB(t.Context(), dir)
			require.NoError(t, err)
			require.NoError(t, db.EnsureStoreMode(StoreModeCache))
			hash := writeSampleObject(t, db)
			require.NoError(t, db.SetTierPromoteIntent(hash))
			require.NoError(t, db.Close())
			setRawVersion(t, dir, tc.version)
			before := dumpRaw(t, dir)

			result, err := DowngradeSchema(t.Context(), dir, tc.mode, tc.to)
			if tc.refused != "" {
				require.ErrorContains(t, err, tc.refused)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.want, result)
			assert.Equal(t, before, dumpRaw(t, dir))
		})
	}
}

// TestDowngradeSchemaCannotOpen checks the databases a downgrade cannot open:
// one in use, which the error must explain, a directory without one, which it
// must not create, and one whose keys are not this server's, whose master key
// it must not replace.
func TestDowngradeSchemaCannotOpen(t *testing.T) {
	InitIssuerKeyForTests(t)
	dir := t.TempDir()
	db, err := NewCacheDB(t.Context(), dir)
	require.NoError(t, err)
	_, err = DowngradeSchema(t.Context(), dir, StoreModeCache, 2)
	require.ErrorContains(t, err, "the server is still running")
	require.NoError(t, db.Close())

	empty := t.TempDir()
	_, err = DowngradeSchema(t.Context(), empty, StoreModeCache, 2)
	require.ErrorContains(t, err, "there is no database")
	entries, err := os.ReadDir(empty)
	require.NoError(t, err)
	assert.Empty(t, entries)

	masterKey := filepath.Join(dir, masterKeyFileName)
	before, err := os.ReadFile(masterKey)
	require.NoError(t, err)
	config.ResetIssuerPrivateKeys()
	InitIssuerKeyForTests(t)
	_, err = DowngradeSchema(t.Context(), dir, StoreModeCache, 2)
	require.ErrorContains(t, err, "issuer keys")
	after, err := os.ReadFile(masterKey)
	require.NoError(t, err)
	assert.Equal(t, before, after, "the master key was replaced, and with it everything encrypted under it lost")
}
