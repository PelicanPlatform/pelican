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
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/lotman/core"
)

// These tests tier to a shared-filesystem target, which the cache does not
// support on Windows; hence the build constraint.

// lotTierTestFed is the federation the test lots' paths are qualified with.
const lotTierTestFed = "fed.example"

// newLotTierTestCache builds a cache with one local storage directory and one
// shared-filesystem tiering target, and lots in both tiers:
//
//	root (local)            tiered-root (tiered, 1 GB)
//	 └── ns (local, /atlas)  └── cold (tiered, /atlas/data)
//	default (local)         tiered-default (tiered)
//
// The tiered lot claims a longer path than the local one, so an object under
// /atlas/data must still count toward ns while it is local.
func newLotTierTestCache(t *testing.T, ctx context.Context, mpas map[string]core.MPA) (*PersistentCache, *posixTierEnv) {
	t.Helper()
	env := newPosixTierEnv(t, ctx, TierTargetConfig{})
	env.public["/atlas"] = true

	m := newCoreTestManager(t)
	mpaOf := func(name string, def core.MPA) core.MPA {
		if v, ok := mpas[name]; ok {
			return v
		}
		return def
	}
	unbounded := core.MPA{DedicatedBytes: -1, OpportunisticBytes: -1, MaxNumObjects: -1}
	for _, s := range []core.LotSpec{
		{LotName: core.RootLotName, Owner: "fed", Parents: []string{core.RootLotName}, MPA: unbounded},
		{LotName: core.DefaultLotName, Owner: "fed", Parents: []string{core.DefaultLotName}, MPA: unbounded},
		{LotName: core.TieredRootLotName, Owner: "fed", Parents: []string{core.TieredRootLotName}, Tier: core.TierTiered,
			MPA: core.MPA{DedicatedBytes: 1 << 30, OpportunisticBytes: -1, MaxNumObjects: -1}},
		{LotName: core.TieredDefaultLotName, Owner: "fed", Parents: []string{core.TieredDefaultLotName}, Tier: core.TierTiered, MPA: unbounded},
		{LotName: "ns", Owner: "fed", Parents: []string{core.RootLotName},
			Paths: []core.PathSpec{{Path: "/" + lotTierTestFed + "/atlas", Recursive: true}}, MPA: mpaOf("ns", unbounded)},
		{LotName: "cold", Owner: "fed", Parents: []string{core.TieredRootLotName}, Tier: core.TierTiered,
			Paths: []core.PathSpec{{Path: "/" + lotTierTestFed + "/atlas/data", Recursive: true}},
			MPA:   mpaOf("cold", core.MPA{DedicatedBytes: 1 << 20, OpportunisticBytes: -1, MaxNumObjects: -1})},
	} {
		require.NoError(t, m.AddLot(s, ""), "adding %s", s.LotName)
	}

	pc := &PersistentCache{
		db:           env.db,
		storage:      env.storage,
		eviction:     env.eviction,
		lotMgr:       m,
		lotIndex:     newLotIndex(),
		namespaceMap: map[string]NamespaceID{},
		defaultFed:   lotTierTestFed,
	}
	require.NoError(t, pc.lotIndex.rebuildFromManager(m))
	env.uploader.targetBucket = func(meta *CacheMetadata) NamespaceID {
		return pc.bucketInTier(meta, core.TierTiered)
	}
	return pc, env
}

// ingestForLotTierTest stores a completed object on local storage the way a
// fetch does: in the bucket of the local lot owning its path (which the store
// charges), and in the LRU index.
func ingestForLotTierTest(t *testing.T, ctx context.Context, pc *PersistentCache, env *posixTierEnv, objectPath string, size int) InstanceHash {
	t.Helper()
	sourceURL := "pelican://director.example" + objectPath
	hash := env.db.InstanceHash("e", env.db.ObjectHash(sourceURL))
	ns := pc.getNamespaceID(ctx, objectPath)
	storeTestObject(t, ctx, env.storage, hash, bytes.Repeat([]byte("x"), size), env.diskID, ns)
	meta, err := env.storage.GetMetadata(hash)
	require.NoError(t, err)
	meta.SourceURL = sourceURL
	meta.ETag = "e"
	meta.LotID = pc.lotIDOf(ns)
	require.NoError(t, env.storage.SetMetadata(hash, meta))
	require.NoError(t, env.db.SetLatestETag(env.db.ObjectHash(sourceURL), "e", time.Now()))
	require.NoError(t, env.db.UpdateLRU(hash, 0))
	return hash
}

func lotSelfBytes(t *testing.T, pc *PersistentCache, lot string) int64 {
	t.Helper()
	u, err := pc.lotMgr.GetLotUsage(lot)
	require.NoError(t, err)
	return u.SelfBytes
}

// TestTieredObjectsCountTowardTieredLots follows objects from local storage to
// a tiering target. On local storage an object counts toward the local lot
// owning its path; once tiered it counts toward the tiered lot owning its
// path, or toward tiered-default -- and no longer toward the local lot.
func TestTieredObjectsCountTowardTieredLots(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc, env := newLotTierTestCache(t, ctx, nil)

	const size = 4096
	fileSize := CalculateFileSize(size)
	inCold := ingestForLotTierTest(t, ctx, pc, env, "/atlas/data/a.bin", size)
	unlotted := ingestForLotTierTest(t, ctx, pc, env, "/atlas/other/b.bin", size)

	require.NoError(t, pc.syncLotUsage())
	assert.Equal(t, 2*fileSize, lotSelfBytes(t, pc, "ns"), "local objects count toward the local lot, however long a tiered lot's claim")
	assert.Equal(t, int64(0), lotSelfBytes(t, pc, "cold"))

	for _, hash := range []InstanceHash{inCold, unlotted} {
		require.NoError(t, env.uploader.processObject(ctx, hash))
		meta, err := env.storage.GetMetadata(hash)
		require.NoError(t, err)
		require.Equal(t, env.tierID, meta.StorageID, "the object should have been tiered")
	}

	coldNS := pc.bucketIDFor("cold")
	tieredDefaultNS := pc.bucketIDFor(core.TieredDefaultLotName)
	localNS := pc.bucketIDFor("ns")
	for hash, want := range map[InstanceHash]NamespaceID{inCold: coldNS, unlotted: tieredDefaultNS} {
		meta, err := env.storage.GetMetadata(hash)
		require.NoError(t, err)
		assert.Equal(t, want, meta.NamespaceID, "a tiered object moves to its tiered lot's bucket")
		assert.Equal(t, LotID(want), meta.LotID)
		assert.True(t, lruKeyExists(t, env.db, env.tierID, want, meta.LastAccessTime, hash), "its LRU entry follows it")
		n, err := env.db.GetObjectCount(env.tierID, want)
		require.NoError(t, err)
		assert.Equal(t, int64(1), n, "its object count follows it")
	}
	for ns, want := range map[NamespaceID]int64{coldNS: fileSize, tieredDefaultNS: fileSize, localNS: 0} {
		sid := env.tierID
		if ns == localNS {
			sid = env.diskID
		}
		got, err := env.db.GetUsage(sid, ns)
		require.NoError(t, err)
		assert.Equal(t, want, got, "usage of bucket %d on storage %d", ns, sid)
	}

	require.NoError(t, pc.syncLotUsage())
	assert.Equal(t, int64(0), lotSelfBytes(t, pc, "ns"), "a tiered object no longer counts toward the local lot")
	assert.Equal(t, fileSize, lotSelfBytes(t, pc, "cold"))
	assert.Equal(t, fileSize, lotSelfBytes(t, pc, core.TieredDefaultLotName))

	// Deleting a tiered object refunds the tiered bucket it was charged to.
	require.NoError(t, env.storage.Delete(inCold))
	got, err := env.db.GetUsage(env.tierID, coldNS)
	require.NoError(t, err)
	assert.Equal(t, int64(0), got)
}

// TestLotEvictionStaysWithinTier checks that freeing space on a tiering target
// only ever drains tiered lots, and freeing local space only local ones, even
// when a lot's bucket holds bytes on storage of the other tier.
func TestLotEvictionStaysWithinTier(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Both lots are far over a 1-byte dedicated quota.
	overQuota := core.MPA{DedicatedBytes: 1, OpportunisticBytes: 0, MaxNumObjects: -1}
	pc, env := newLotTierTestCache(t, ctx, map[string]core.MPA{"ns": overQuota, "cold": overQuota})

	localNS := pc.bucketIDFor("ns")
	coldNS := pc.bucketIDFor("cold")
	mustSeed(t, env.db, env.diskID, localNS, 10_000)
	mustSeed(t, env.db, env.tierID, coldNS, 10_000)
	// Each lot's bucket also holds bytes on storage of the other tier, as an
	// object tiered before lots had tiers would leave.
	mustSeed(t, env.db, env.tierID, localNS, 5_000)
	mustSeed(t, env.db, env.diskID, coldNS, 5_000)
	require.NoError(t, pc.syncLotUsage())
	assert.Equal(t, int64(10_000), lotSelfBytes(t, pc, "ns"), "a lot counts only what is on storage of its tier")
	assert.Equal(t, int64(10_000), lotSelfBytes(t, pc, "cold"), "a lot counts only what is on storage of its tier")

	buckets := func(sid StorageID) []NamespaceID {
		var out []NamespaceID
		for _, target := range pc.priorityBuckets(sid) {
			out = append(out, target.bucket)
		}
		return out
	}
	assert.Equal(t, []NamespaceID{coldNS}, buckets(env.tierID), "a tiering target gives up space held for tiered lots only")
	assert.Equal(t, []NamespaceID{localNS}, buckets(env.diskID), "a local directory gives up space held for local lots only")
}
