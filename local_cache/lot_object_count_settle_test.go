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
	"testing"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/lotman/core"
)

// TestStoreWithoutLotsKeepsNoObjectCounts pins that only a store opened
// WithObjectCounts pays for the per-bucket object counts: a cache without lot
// tracking, a pstore or a sourced cache writes none, whatever it does to its
// records, and the metadata scan does not write them either.
func TestStoreWithoutLotsKeepsNoObjectCounts(t *testing.T) {
	InitIssuerKeyForTests(t)
	cdb, err := NewCacheDB(context.Background(), t.TempDir())
	require.NoError(t, err)
	defer cdb.Close()
	require.False(t, cdb.KeepsObjectCounts())

	hashes := seedLotObjectsForTest(t, cdb, 7, 4)
	require.NoError(t, cdb.MergeMetadata(instanceHashForTest("merged"),
		&CacheMetadata{StorageID: StorageIDInline, NamespaceID: 7, ContentLength: 10}))
	_, err = cdb.EvictByLRU(StorageIDInline, 7, 1, 0, nil)
	require.NoError(t, err)
	require.NoError(t, cdb.DeleteObject(hashes[3]))
	require.NoError(t, cdb.DeleteMetadata(hashes[2]))

	cc := &ConsistencyChecker{db: cdb}
	require.NoError(t, cc.reconcileObjectCounts(context.Background(), log.WithField("t", "test"),
		map[StorageUsageKey]int64{{StorageID: StorageIDInline, NamespaceID: 7}: 2}, true))

	counts, err := cdb.GetAllObjectCounts()
	require.NoError(t, err)
	assert.Empty(t, counts, "a store without lot tracking keeps no object counts")
	assert.False(t, cdb.ObjectCountsSettled())
}

// TestObjectCountsUnsettledAfterRunningWithoutLots covers turning lot tracking
// on for a cache that ran without it.  Objects stored meanwhile were never
// counted, so the stored counts say the lot is empty.  Until a complete
// metadata scan has settled the counts, the object-cap trim must count the LRU
// index rather than trust them, and the usage sync must not publish them;
// afterwards both use them.
func TestObjectCountsUnsettledAfterRunningWithoutLots(t *testing.T) {
	InitIssuerKeyForTests(t)
	dir := t.TempDir()
	const bucket NamespaceID = 7

	// A run without lot tracking stores six objects in the bucket.
	plain, err := NewCacheDB(context.Background(), dir)
	require.NoError(t, err)
	seedLotObjectsForTest(t, plain, bucket, 6)
	require.NoError(t, plain.Close())

	// Lots are turned on: the lot "capped" owns the bucket and allows 4.
	m := newCoreTestManager(t)
	for _, s := range []core.LotSpec{
		{LotName: "root", Owner: "fed", Parents: []string{"root"},
			MPA: core.MPA{DedicatedBytes: -1, OpportunisticBytes: -1, MaxNumObjects: -1}},
		{LotName: "capped", Owner: "fed", Parents: []string{"root"},
			MPA: core.MPA{DedicatedBytes: -1, OpportunisticBytes: -1, MaxNumObjects: 4}},
	} {
		require.NoError(t, m.AddLot(s, ""))
	}
	cdb, err := NewCacheDB(context.Background(), dir, WithObjectCounts())
	require.NoError(t, err)
	defer cdb.Close()
	egrp, _ := errgroup.WithContext(context.Background())
	sm, err := NewStorageManager(cdb, []string{t.TempDir()}, 0, egrp)
	require.NoError(t, err)
	pc := &PersistentCache{
		db:           cdb,
		lotMgr:       m,
		namespaceMap: map[string]NamespaceID{"capped": bucket, "root": 8},
		eviction:     &EvictionManager{db: cdb, storage: sm},
	}
	require.False(t, cdb.ObjectCountsSettled())
	count, err := cdb.GetObjectCount(StorageIDInline, bucket)
	require.NoError(t, err)
	require.Zero(t, count, "nothing counted the objects stored without lots")

	// The sync publishes bytes but leaves the lot's object count alone.
	require.NoError(t, pc.syncLotUsage())
	view, err := m.GetLot("capped")
	require.NoError(t, err)
	assert.Zero(t, view.Usage.SelfObjects, "unsettled counts must not be published")

	// The trim does not believe the zero count.
	require.NoError(t, pc.trimObjectCaps())
	assert.Equal(t, int64(4), lruCountForTest(t, cdb, bucket), "the cap holds before the counts settle")

	// A complete metadata scan settles the counts; then they are used.
	cc := &ConsistencyChecker{db: cdb}
	require.NoError(t, cc.reconcileObjectCounts(context.Background(), log.WithField("t", "test"),
		map[StorageUsageKey]int64{{StorageID: StorageIDInline, NamespaceID: bucket}: 4}, true))
	require.True(t, cdb.ObjectCountsSettled())
	require.NoError(t, pc.syncLotUsage())
	view, err = m.GetLot("capped")
	require.NoError(t, err)
	assert.Equal(t, int64(4), view.Usage.SelfObjects)

	// A partial scan would not have settled them.
	other, err := NewCacheDB(context.Background(), t.TempDir(), WithObjectCounts())
	require.NoError(t, err)
	defer other.Close()
	require.NoError(t, (&ConsistencyChecker{db: other}).reconcileObjectCounts(context.Background(),
		log.WithField("t", "test"), map[StorageUsageKey]int64{}, false))
	assert.False(t, other.ObjectCountsSettled())
}

// BenchmarkMetadataCreateDelete measures creating and deleting an object
// record, with and without the per-bucket object counts.  A store without lot
// tracking should cost what it did before the counts existed.
func BenchmarkMetadataCreateDelete(b *testing.B) {
	for _, tc := range []struct {
		name string
		opts []CacheDBOption
	}{
		{"without-counts", nil},
		{"with-counts", []CacheDBOption{WithObjectCounts()}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			InitIssuerKeyForTests(b)
			cdb, err := NewCacheDB(context.Background(), b.TempDir(), tc.opts...)
			require.NoError(b, err)
			defer cdb.Close()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				hash := InstanceHash(fmt.Sprintf("%064x", i))
				meta := &CacheMetadata{StorageID: 1, NamespaceID: NamespaceID(1 + i%8), ContentLength: 100}
				if err := cdb.SetMetadata(hash, meta); err != nil {
					b.Fatal(err)
				}
				if err := cdb.DeleteObject(hash); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
