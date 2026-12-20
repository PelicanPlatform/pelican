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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmihailenco/msgpack/v5"

	"github.com/pelicanplatform/pelican/lotman/core"
)

// coldLotTestFed is the federation newColdCache's objects belong to: the host
// of its stub discovery endpoint.
const coldLotTestFed = "cache.example:8443"

// coldLotMPA is the quota of a tiered lot under tiered-root, whose children
// must be bounded.
var coldLotMPA = core.MPA{DedicatedBytes: 1 << 20, OpportunisticBytes: -1, MaxNumObjects: -1}

// coldLotEnv is a cache with a cold tiering target and lots in both tiers:
//
//	root (local)            tiered-root (tiered)
//	 └── hot (local, /test)  └── cold (tiered, /test)
//	default (local)         tiered-default (tiered)
type coldLotEnv struct {
	*coldCacheEnv
	mgr *core.Manager
	// hot and cold are the buckets of the lots of the same names.
	hot, cold NamespaceID
}

func newColdLotCache(t *testing.T) *coldLotEnv {
	t.Helper()
	m := newCoreTestManager(t)
	unbounded := core.MPA{DedicatedBytes: -1, OpportunisticBytes: -1, MaxNumObjects: -1}
	for _, s := range []core.LotSpec{
		{LotName: core.RootLotName, Owner: "fed", Parents: []string{core.RootLotName}, MPA: unbounded},
		{LotName: core.DefaultLotName, Owner: "fed", Parents: []string{core.DefaultLotName}, MPA: unbounded},
		{LotName: core.TieredRootLotName, Owner: "fed", Parents: []string{core.TieredRootLotName}, Tier: core.TierTiered,
			MPA: core.MPA{DedicatedBytes: 1 << 30, OpportunisticBytes: -1, MaxNumObjects: -1}},
		{LotName: core.TieredDefaultLotName, Owner: "fed", Parents: []string{core.TieredDefaultLotName}, Tier: core.TierTiered, MPA: unbounded},
		{LotName: "hot", Owner: "fed", Parents: []string{core.RootLotName},
			Paths: []core.PathSpec{{Path: "/" + coldLotTestFed + "/test", Recursive: true}}, MPA: unbounded},
		{LotName: "cold", Owner: "fed", Parents: []string{core.TieredRootLotName}, Tier: core.TierTiered,
			Paths: []core.PathSpec{{Path: "/" + coldLotTestFed + "/test", Recursive: true}}, MPA: coldLotMPA},
	} {
		require.NoError(t, m.AddLot(s, ""), "adding %s", s.LotName)
	}
	env := newColdCacheConfigured(t, 0,
		map[string]interface{}{"ProviderURL": "mem://", "Prefix": "cold", "MaxSize": "1GB", "Cold": true}, m)
	require.NotNil(t, env.pc.lotIndex, "a lot manager should turn on lot tracking")
	e := &coldLotEnv{coldCacheEnv: env, mgr: m, hot: env.pc.bucketIDFor("hot"), cold: env.pc.bucketIDFor("cold")}
	require.NotEqual(t, e.hot, e.cold)
	return e
}

func (e *coldLotEnv) bucketUsage(t *testing.T, sid StorageID, bucket NamespaceID) int64 {
	t.Helper()
	u, err := e.pc.db.GetUsage(sid, bucket)
	require.NoError(t, err)
	return u
}

func (e *coldLotEnv) objectCount(t *testing.T, sid StorageID, bucket NamespaceID) int64 {
	t.Helper()
	n, err := e.pc.db.GetObjectCount(sid, bucket)
	require.NoError(t, err)
	return n
}

// requireCharges checks the usage of the hot and cold buckets on the local
// directory and on the cold target.
func (e *coldLotEnv) requireCharges(t *testing.T, msg string, localHot, targetCold int64) {
	t.Helper()
	assert.Equal(t, localHot, e.bucketUsage(t, e.diskID, e.hot), "%s: local storage, hot lot", msg)
	assert.Zero(t, e.bucketUsage(t, e.diskID, e.cold), "%s: local storage is never charged to a tiered lot", msg)
	assert.Equal(t, targetCold, e.bucketUsage(t, e.tierID, e.cold), "%s: cold target, cold lot", msg)
	assert.Zero(t, e.bucketUsage(t, e.tierID, e.hot), "%s: the cold target is never charged to a local lot", msg)
}

// requireScanAgrees runs the metadata scan, which recounts every bucket from
// the records, and checks that it finds what the charges and refunds left.
func (e *coldLotEnv) requireScanAgrees(t *testing.T) {
	t.Helper()
	before, err := e.pc.db.GetAllUsage()
	require.NoError(t, err)
	require.NoError(t, e.pc.consistency.RunMetadataScan(e.ctx, nil))
	after, err := e.pc.db.GetAllUsage()
	require.NoError(t, err)
	for key, n := range before {
		assert.Equal(t, n, after[key], "the scan recounted storage %d bucket %d differently", key.StorageID, key.NamespaceID)
	}
	for key, n := range after {
		if _, ok := before[key]; !ok {
			assert.Zero(t, n, "the scan found usage for storage %d bucket %d that was never charged", key.StorageID, key.NamespaceID)
		}
	}
}

// TestKeptColdCopyChargedToTieredLot follows an object through a promotion
// and back with lots in both tiers.  The object counts toward the lot of the
// tier it is in; the copy it keeps on the cold target while it is local stays
// charged to the tiered lot, and every refund of that copy -- a demotion back
// to it, or dropping it -- comes out of the tiered lot it was charged to, even
// after the lots have changed.
func TestKeptColdCopyChargedToTieredLot(t *testing.T) {
	e := newColdLotCache(t)
	const path = "/test/cold/kept.bin"
	data := coldTestData(256 << 10)
	size := CalculateFileSize(int64(len(data)))

	hash := e.putColdObject(t, path, data)
	meta, err := e.pc.storage.GetMetadata(hash)
	require.NoError(t, err)
	require.Equal(t, e.cold, meta.NamespaceID, "on the cold target the object is in the tiered lot")
	e.requireCharges(t, "demoted by upload", 0, size)
	assert.Equal(t, int64(1), e.objectCount(t, e.tierID, e.cold))

	require.NoError(t, e.pc.db.UpdateLRU(hash, 0))
	n, err := e.pc.db.CountLRUEntries(e.tierID, e.cold)
	require.NoError(t, err)
	require.Equal(t, int64(1), n)

	// Promoted: the object is local, in the local lot, and keeps its copy on
	// the target, which stays charged to the tiered lot.
	meta = e.promoteForTest(t, hash)
	require.Equal(t, e.diskID, meta.StorageID)
	assert.Equal(t, e.hot, meta.NamespaceID, "on local storage the object is in the local lot")
	assert.Equal(t, LotID(e.hot), meta.LotID)
	require.NotNil(t, meta.ColdCopy)
	assert.Equal(t, e.cold, meta.ColdCopy.NamespaceID, "the copy records the bucket it is charged to")
	e.requireCharges(t, "promoted", size, size)
	assert.Equal(t, int64(1), e.objectCount(t, e.diskID, e.hot), "the object counts where it lives")
	assert.Zero(t, e.objectCount(t, e.tierID, e.cold), "a kept copy is not another object")
	n, err = e.pc.db.CountLRUEntries(e.diskID, e.hot)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n, "the LRU entry follows the object to the local lot")
	n, err = e.pc.db.CountLRUEntries(e.tierID, e.cold)
	require.NoError(t, err)
	assert.Zero(t, n)
	e.fillWhole(t, hash, len(data))
	e.requireScanAgrees(t)

	// A tiered lot that would own the object if it were tiered now.  The
	// copy is already charged, and is refunded where it was charged.
	require.NoError(t, e.mgr.AddLot(core.LotSpec{LotName: "colder", Owner: "fed", Parents: []string{core.TieredRootLotName}, Tier: core.TierTiered,
		Paths: []core.PathSpec{{Path: "/" + coldLotTestFed + "/test/cold", Recursive: true}},
		MPA:   coldLotMPA}, ""))
	require.NoError(t, e.pc.RebuildLotIndex())
	colder := e.pc.bucketIDFor("colder")
	require.Equal(t, colder, e.pc.bucketInTier(meta, core.TierTiered))

	// Demoted back to the copy: the local lot is refunded, and the object is
	// on the target again in the bucket its copy is charged to.
	e.demoteToKeptCopy(t, path, hash)
	meta, err = e.pc.storage.GetMetadata(hash)
	require.NoError(t, err)
	require.Equal(t, e.tierID, meta.StorageID)
	assert.Equal(t, e.cold, meta.NamespaceID)
	assert.Equal(t, LotID(e.cold), meta.LotID)
	e.requireCharges(t, "demoted to the kept copy", 0, size)
	assert.Zero(t, e.bucketUsage(t, e.tierID, colder))
	assert.Zero(t, e.objectCount(t, e.diskID, e.hot))
	assert.Equal(t, int64(1), e.objectCount(t, e.tierID, e.cold))
	n, err = e.pc.db.CountLRUEntries(e.tierID, e.cold)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n, "the LRU entry follows the object back to the tiered lot")
	e.requireScanAgrees(t)

	// Promoted again, then the copy is dropped: the tiered lot is refunded.
	e.promoteForTest(t, hash)
	e.fillWhole(t, hash, len(data))
	e.requireCharges(t, "promoted again", size, size)
	dropped, err := e.pc.storage.dropColdCopy(hash, e.tierID, e.coldCopy(t, hash), nil)
	require.NoError(t, err)
	require.True(t, dropped)
	e.requireCharges(t, "copy dropped", size, 0)
	assert.Zero(t, e.bucketUsage(t, e.tierID, colder))
	e.requireScanAgrees(t)
}

// TestDeletedPromotedObjectRefundsBothLots checks that deleting an object that
// keeps a cold copy -- by a purge, which deletes rather than demotes, and by a
// plain delete -- refunds each copy to the lot it was charged to.
func TestDeletedPromotedObjectRefundsBothLots(t *testing.T) {
	e := newColdLotCache(t)
	data := coldTestData(64 << 10)
	size := CalculateFileSize(int64(len(data)))

	purged := e.putColdObject(t, "/test/cold/purged.bin", data)
	e.promoteForTest(t, purged)
	deleted := e.putColdObject(t, "/test/cold/deleted.bin", data)
	e.promoteForTest(t, deleted)
	e.requireCharges(t, "promoted", 2*size, 2*size)

	require.NoError(t, e.pc.eviction.MarkPurgeFirst(purged))
	evicted, _, _, err := e.pc.storage.EvictByLRU(e.diskID, e.hot, 0, 0)
	require.NoError(t, err)
	require.Len(t, evicted, 1)
	assert.Zero(t, evicted[0].demotedTo, "a purge deletes rather than demotes")
	e.requireCharges(t, "purged", size, size)
	assert.Equal(t, int64(1), e.objectCount(t, e.diskID, e.hot))

	require.NoError(t, e.pc.db.DeleteObject(deleted))
	e.requireCharges(t, "deleted", 0, 0)
	assert.Zero(t, e.objectCount(t, e.diskID, e.hot))
	assert.Zero(t, e.objectCount(t, e.tierID, e.cold))
}

// TestDowngradeRefundsKeptCopyToItsLot checks that the schema downgrade, which
// forgets every kept cold copy, refunds each to the lot it was charged to.
func TestDowngradeRefundsKeptCopyToItsLot(t *testing.T) {
	e := newColdLotCache(t)
	baseDir := e.pc.db.baseDir
	data := coldTestData(64*BlockDataSize + 5)
	size := CalculateFileSize(int64(len(data)))

	full := e.putColdObject(t, "/test/cold/full.bin", data)
	e.promoteForTest(t, full)
	e.fillWhole(t, full, len(data))
	partial := e.putColdObject(t, "/test/cold/partial.bin", data)
	e.promoteForTest(t, partial)
	awaitFill(t, e.coldFill(t, e.pc.promoter, partial, 3, 9))
	e.requireCharges(t, "promoted", 2*size, 2*size)
	require.NoError(t, e.pc.Close())

	result, err := DowngradeSchema(t.Context(), baseDir, StoreModeCache, 2)
	require.NoError(t, err)
	assert.Equal(t, 1, result.CopiesForgotten)
	assert.Equal(t, 1, result.ObjectsMovedBack)

	after := dumpRaw(t, baseDir)
	usage := func(sid StorageID, bucket NamespaceID) int64 {
		return decodeUsage([]byte(after[string(UsageKey(sid, bucket))]))
	}
	assert.Equal(t, size, usage(e.diskID, e.hot), "the fully promoted object stays local")
	assert.Equal(t, size, usage(e.tierID, e.cold), "the partly promoted object is on its copy again; the other copy is forgotten")
	assert.Zero(t, usage(e.diskID, e.cold))
	assert.Zero(t, usage(e.tierID, e.hot))
	var moved CacheMetadata
	require.NoError(t, msgpack.Unmarshal([]byte(after[string(MetaKey(partial))]), &moved))
	assert.Equal(t, e.cold, moved.NamespaceID, "the object moved back is in the bucket its copy was charged to")
}

// TestColdCopyBucketIsReadableByOlderBinaries pins the record format: the
// bucket recorded with a kept copy is an added field, which a binary that does
// not know it reads past, and which a record written without it falls back
// from to the object's own bucket.
func TestColdCopyBucketIsReadableByOlderBinaries(t *testing.T) {
	meta := CacheMetadata{
		StorageID:     StorageIDFirstDisk,
		NamespaceID:   3,
		ContentLength: 4096,
		ColdCopy:      &ColdCopy{StorageID: 200, Remote: TierObjectInfo{Size: 4096, ETag: "e"}, NamespaceID: 9},
	}
	data, err := msgpack.Marshal(&meta)
	require.NoError(t, err)

	// The ColdCopy of a binary from before the bucket was recorded.
	type olderColdCopy struct {
		StorageID StorageID      `msgpack:"sid"`
		Remote    TierObjectInfo `msgpack:"rmt"`
	}
	var older struct {
		NamespaceID NamespaceID    `msgpack:"ns"`
		ColdCopy    *olderColdCopy `msgpack:"cold,omitempty"`
	}
	require.NoError(t, msgpack.Unmarshal(data, &older))
	require.NotNil(t, older.ColdCopy)
	assert.Equal(t, StorageID(200), older.ColdCopy.StorageID)
	assert.Equal(t, "e", older.ColdCopy.Remote.ETag)

	fileSize := CalculateFileSize(4096)
	assert.Equal(t, map[StorageUsageKey]int64{
		{StorageID: StorageIDFirstDisk, NamespaceID: 3}: fileSize,
		{StorageID: 200, NamespaceID: 9}:                fileSize,
	}, meta.UsageByBucket())

	// Written by an older binary: the copy is in the object's own bucket.
	data, err = msgpack.Marshal(&older)
	require.NoError(t, err)
	var reread CacheMetadata
	require.NoError(t, msgpack.Unmarshal(data, &reread))
	reread.StorageID = StorageIDFirstDisk
	reread.ContentLength = 4096
	assert.Equal(t, NamespaceID(3), reread.coldCopyBucket())
	assert.Equal(t, map[StorageUsageKey]int64{
		{StorageID: StorageIDFirstDisk, NamespaceID: 3}: fileSize,
		{StorageID: 200, NamespaceID: 3}:                fileSize,
	}, reread.UsageByBucket())
}
