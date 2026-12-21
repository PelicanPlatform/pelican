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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/lotman/core"
)

const lineageTestPath = "/fed.example/atlas"

// addGeneration adds one renewal generation of the /atlas namespace lot: a
// UUID-like name, the namespace's path, and a window like renewal's.
func addGeneration(t *testing.T, m *core.Manager, name string, createMs, expireMs, deleteMs, dedicated int64) {
	t.Helper()
	require.NoError(t, m.AddLot(core.LotSpec{LotName: name, Owner: "fed", Parents: []string{"root"},
		Paths: []core.PathSpec{{Path: lineageTestPath, Recursive: true}},
		MPA: core.MPA{DedicatedBytes: dedicated, OpportunisticBytes: -1, MaxNumObjects: -1,
			CreationTime: createMs, ExpirationTime: expireMs, DeletionTime: deleteMs}}, ""))
}

func newLineageTestCache(t *testing.T) (*PersistentCache, *core.Manager) {
	t.Helper()
	m := newCoreTestManager(t)
	require.NoError(t, m.AddLot(core.LotSpec{LotName: "root", Owner: "fed", Parents: []string{"root"},
		MPA: core.MPA{DedicatedBytes: -1, OpportunisticBytes: -1, MaxNumObjects: -1}}, ""))
	InitIssuerKeyForTests(t)
	cdb, err := NewCacheDB(context.Background(), t.TempDir(), WithObjectCounts())
	require.NoError(t, err)
	t.Cleanup(func() { cdb.Close() })
	return &PersistentCache{
		db:           cdb,
		lotMgr:       m,
		lotIndex:     newLotIndex(),
		namespaceMap: map[string]NamespaceID{},
		defaultFed:   "fed.example",
	}, m
}

// TestRenewalKeepsTheNamespaceBucket covers renewal, which replaces a
// namespace's lot with a fresh-UUID successor every lot lifetime.  Objects
// stored under every generation must land in one bucket, so buckets (and the
// keys and merge operators each one brings) do not grow with every renewal.
func TestRenewalKeepsTheNamespaceBucket(t *testing.T) {
	pc, m := newLineageTestCache(t)
	ctx := context.Background()
	now := time.Now().UnixMilli()
	day := int64(24 * 3600_000)

	addGeneration(t, m, "gen-1", now-day/2, now+day/2, now+day, -1)
	require.NoError(t, pc.RebuildLotIndex())
	first := pc.getNamespaceID(ctx, "/atlas/a")
	require.Equal(t, "gen-1", pc.lotIndex.Resolve(lineageTestPath+"/a"))

	// Thirty renewals later, each generation live in turn.
	for g := 2; g <= 30; g++ {
		addGeneration(t, m, fmt.Sprintf("gen-%d", g), now+int64(g-2)*day+day/2, now+int64(g-1)*day+day/2, now+int64(g)*day, -1)
	}
	require.NoError(t, pc.RebuildLotIndex())
	for g := 2; g <= 30; g++ {
		at := now + int64(g-2)*day + day/2 + 1
		name := pc.lotIndex.ResolveInAt(lineageTestPath+"/a", core.TierLocal, at)
		require.Equal(t, fmt.Sprintf("gen-%d", g), name)
		require.Equal(t, first, pc.bucketIDFor(pc.lotIndex.bucketKeyOf(name)), "generation %d must share the namespace's bucket", g)
	}
	assert.Equal(t, first, pc.getNamespaceID(ctx, "/atlas/b"))
	assert.Len(t, pc.namespaceMap, 1, "renewal must not add buckets")
}

// TestRetiredGenerationsLeaveTheIndex pins that retired generations, which the
// store keeps for two months, cost resolution nothing and are not read back
// on every rebuild.
func TestRetiredGenerationsLeaveTheIndex(t *testing.T) {
	pc, m := newLineageTestCache(t)
	now := time.Now().UnixMilli()
	day := int64(24 * 3600_000)
	for g := 1; g <= 40; g++ {
		start := now - int64(41-g)*day
		addGeneration(t, m, fmt.Sprintf("old-%02d", g), start, start+day, start+2*day, -1)
	}
	addGeneration(t, m, "live", now-day/2, now+day/2, now+day, -1)
	require.NoError(t, pc.RebuildLotIndex())

	pc.lotIndex.mu.RLock()
	entries := len(pc.lotIndex.entries)
	facts := len(pc.lotIndex.facts)
	fetched := pc.lotIndex.facts["old-01"].fetchedMs
	pc.lotIndex.mu.RUnlock()
	assert.Equal(t, 1, entries, "only the live generation can resolve a path")
	assert.Equal(t, 42, facts, "every lot is still known (40 retired, live, root)")

	// A rebuild soon after reuses what it knows of retired lots.
	require.NoError(t, pc.RebuildLotIndex())
	f, ok := pc.lotIndex.factsOf("old-01")
	require.True(t, ok)
	assert.Equal(t, fetched, f.fetchedMs, "a retired lot is not read again within the refresh period")
	assert.Equal(t, pc.lotIndex.bucketKeyOf("live"), f.bucketKey, "retired generations keep their lineage")
}

// TestNamespaceOverQuotaAcrossGenerations is the eviction case: a namespace
// whose objects arrived under several generations is over quota as a whole,
// and lot-aware eviction must see that.  Before lineages each generation was
// measured against its quota on its own objects, so a namespace three times
// over its reservation gave tier 1 nothing to drain.  The buckets here are
// the per-generation ones a database written before lineages has.
func TestNamespaceOverQuotaAcrossGenerations(t *testing.T) {
	pc, m := newLineageTestCache(t)
	now := time.Now().UnixMilli()
	hour := int64(3600_000)
	addGeneration(t, m, "gen1", now-72*hour, now-48*hour, now-24*hour, 1000) // past deletion
	addGeneration(t, m, "gen2", now-48*hour, now-24*hour, now+hour, 1000)    // past expiration
	addGeneration(t, m, "gen3", now-24*hour, now+24*hour, now+48*hour, 1000) // live
	require.NoError(t, pc.RebuildLotIndex())
	pc.namespaceMap = map[string]NamespaceID{"gen1": 51, "gen2": 52, "gen3": 53, "root": 50}
	for _, ns := range []NamespaceID{51, 52, 53} {
		mustSeed(t, pc.db, 3, ns, 1000)
	}
	require.NoError(t, pc.syncLotUsage())

	view, err := m.GetLot("gen3")
	require.NoError(t, err)
	assert.Equal(t, int64(3000), view.Usage.SelfBytes, "the live generation carries the namespace's usage")
	for _, retired := range []string{"gen1", "gen2"} {
		view, err := m.GetLot(retired)
		require.NoError(t, err)
		assert.Zero(t, view.Usage.SelfBytes, "%s holds nothing of its own", retired)
	}

	targets := pc.priorityBuckets(3)
	require.NotEmpty(t, targets, "a namespace 3x over its reservation must give tier 1 something to drain")
	var total int64
	for _, tg := range targets {
		assert.Equal(t, "gen3", tg.lot)
		assert.Equal(t, int64(2000), tg.lotOverage)
		total += tg.maxBytes
	}
	assert.GreaterOrEqual(t, total, int64(2000))
	assert.NotEqual(t, NamespaceID(53), targets[0].bucket, "the oldest generations' buckets drain first")

	// New objects go to the lineage's bucket, which the live lot owns too.
	lineage := pc.bucketIDFor(pc.lotIndex.bucketKeyOf("gen3"))
	mustSeed(t, pc.db, 3, lineage, 500)
	require.NoError(t, pc.syncLotUsage())
	view, err = m.GetLot("gen3")
	require.NoError(t, err)
	assert.Equal(t, int64(3500), view.Usage.SelfBytes)
}

// TestRetiredLotChangedBackResolves covers a lot the index last saw retired
// and the store has since made live again: an administrator extends its
// expiration, or removes it and creates it again under the same name.  The
// index must read it again at the next rebuild rather than keep resolving its
// paths to the default lot -- objects stored meanwhile would stay in the
// default lot's bucket.
func TestRetiredLotChangedBackResolves(t *testing.T) {
	hour := int64(3600_000)
	path := lineageTestPath + "/a"

	t.Run("extended", func(t *testing.T) {
		pc, m := newLineageTestCache(t)
		now := time.Now().UnixMilli()
		addGeneration(t, m, "gen1", now-3*hour, now-hour, now+48*hour, -1)
		require.NoError(t, pc.RebuildLotIndex())
		require.Equal(t, core.DefaultLotFor(core.TierLocal), pc.lotIndex.Resolve(path))

		require.NoError(t, m.UpdateLot(core.LotUpdate{LotName: "gen1", MPA: &core.MPA{
			DedicatedBytes: -1, OpportunisticBytes: -1, MaxNumObjects: -1,
			CreationTime: now - 3*hour, ExpirationTime: now + 24*hour, DeletionTime: now + 48*hour}}, ""))
		require.NoError(t, pc.RebuildLotIndex())
		assert.Equal(t, "gen1", pc.lotIndex.Resolve(path))
	})

	t.Run("re-created", func(t *testing.T) {
		pc, m := newLineageTestCache(t)
		now := time.Now().UnixMilli()
		addGeneration(t, m, "ops-atlas", now-3*hour, now-hour, now+48*hour, -1)
		require.NoError(t, pc.RebuildLotIndex())
		require.NoError(t, m.RemoveLot("ops-atlas", core.RemoveOptions{}, ""))
		addGeneration(t, m, "ops-atlas", now-hour, now+24*hour, now+48*hour, -1)
		require.NoError(t, pc.RebuildLotIndex())
		assert.Equal(t, "ops-atlas", pc.lotIndex.Resolve(path))
	})
}

// TestRetiredLotRefreshIsSpread pins that retired lots read in one rebuild --
// every one of them, at startup -- are read again spread over an hour, not
// all in the one rebuild an hour later: the store keeps two months of
// generations, and each read is a query on the shared server database.
func TestRetiredLotRefreshIsSpread(t *testing.T) {
	_, m := newLineageTestCache(t)
	now := time.Now().UnixMilli()
	day := int64(24 * 3600_000)
	const n = 40
	for g := 1; g <= n; g++ {
		start := now - int64(n+1-g)*day
		addGeneration(t, m, fmt.Sprintf("old-%02d", g), start, start+day, start+2*day, -1)
	}
	_, facts, err := buildLotIndex(m, nil, now)
	require.NoError(t, err)

	reread := func(at int64) int {
		_, next, err := buildLotIndex(m, facts, at)
		require.NoError(t, err)
		count := 0
		for g := 1; g <= n; g++ {
			if next[fmt.Sprintf("old-%02d", g)].fetchedMs != now {
				count++
			}
		}
		return count
	}
	hour := retiredLotRefresh.Milliseconds()
	assert.Zero(t, reread(now+hour-1), "no retired lot is read again within the refresh period")
	half := reread(now + hour + hour/2)
	assert.Greater(t, half, 0)
	assert.Less(t, half, n, "retired lots must not all be read again in one rebuild")
	assert.Equal(t, n, reread(now+2*hour), "every retired lot is read again within two periods")
}

// TestConcurrentLotUsageSyncsAtRenewal covers the periodic usage sync and the
// pre-eviction one running at once across a renewal.  The sync that saw the
// old generation as the namespace's owner wrote the namespace's usage to it;
// had the other, which saw the new generation, committed first and recorded
// the old generation as holding nothing, every later sync would skip the old
// generation and its stale usage would never be corrected.  The second sync
// must also run, after the first, rather than be dropped: the pre-eviction
// caller acts on the usage it publishes.
func TestConcurrentLotUsageSyncsAtRenewal(t *testing.T) {
	pc, m := newLineageTestCache(t)
	now := time.Now().UnixMilli()
	hour := int64(3600_000)
	addGeneration(t, m, "gen1", now-hour, now+hour, now+48*hour, -1)
	addGeneration(t, m, "gen2", now+hour, now+25*hour, now+48*hour, -1)
	require.NoError(t, pc.RebuildLotIndex())
	mustSeed(t, pc.db, 3, pc.bucketIDFor(pc.lotIndex.bucketKeyOf("gen1")), 1000)

	// Renewal, as the second sync sees it: gen2 owns the namespace.
	renewed := []lotPathEntry{
		{lotName: "gen1", path: lineageTestPath, recursive: true, creationMs: now - 2*hour, expirationMs: now - 1, deletionMs: now + 48*hour},
		{lotName: "gen2", path: lineageTestPath, recursive: true, creationMs: now - 1, expirationMs: now + 24*hour, deletionMs: now + 48*hour},
	}
	bDone := make(chan struct{})
	calls := 0
	var gen1AtSecondWrite int64 = -1
	pc.lotPushed.beforeWrite = func() {
		calls++
		switch calls {
		case 1: // the first sync, about to write gen1's usage
			pc.lotIndex.setEntries(renewed, map[string]core.Tier{"root": core.TierLocal})
			go func() {
				defer close(bDone)
				assert.NoError(t, pc.syncLotUsage())
			}()
		case 2: // the second sync, which must come after the first's write
			view, err := m.GetLot("gen1")
			if assert.NoError(t, err) {
				gen1AtSecondWrite = view.Usage.SelfBytes
			}
		}
	}
	require.NoError(t, pc.syncLotUsage())
	<-bDone
	pc.lotPushed.beforeWrite = nil
	assert.Equal(t, 2, calls, "the second sync must run, not be dropped")
	assert.Equal(t, int64(1000), gen1AtSecondWrite, "the second sync must write after the first committed")

	require.NoError(t, pc.syncLotUsage())
	for name, want := range map[string]int64{"gen1": 0, "gen2": 1000} {
		view, err := m.GetLot(name)
		require.NoError(t, err)
		assert.Equal(t, want, view.Usage.SelfBytes, "%s's usage after the next sync", name)
	}
}

// TestSuccessorWithOtherPathsInheritsTheNamespace covers a renewal whose
// successor's paths differ from its predecessor's, so the two do not share a
// lineage: an operator's lot with an exclusion, renewed by the planner into
// a lot holding only the namespace's path.  The namespace's older objects,
// in the predecessor's bucket, must still count toward the live lot and
// drain first, rather than be measured against the retired lot's quota.
func TestSuccessorWithOtherPathsInheritsTheNamespace(t *testing.T) {
	pc, m := newLineageTestCache(t)
	now := time.Now().UnixMilli()
	hour := int64(3600_000)
	require.NoError(t, m.AddLot(core.LotSpec{LotName: "ops", Owner: "fed", Parents: []string{"root"},
		Paths: []core.PathSpec{{Path: lineageTestPath, Recursive: true}, {Path: lineageTestPath + "/scratch", Recursive: true, Exclude: true}},
		MPA: core.MPA{DedicatedBytes: 1000, OpportunisticBytes: -1, MaxNumObjects: -1,
			CreationTime: now - 48*hour, ExpirationTime: now - 24*hour, DeletionTime: now + hour}}, ""))
	addGeneration(t, m, "succ", now-24*hour, now+24*hour, now+48*hour, 1000)
	require.NoError(t, pc.RebuildLotIndex())
	require.NotEqual(t, pc.lotIndex.bucketKeyOf("ops"), pc.lotIndex.bucketKeyOf("succ"), "the path sets differ")
	old := pc.bucketIDFor(pc.lotIndex.bucketKeyOf("ops"))
	cur := pc.bucketIDFor(pc.lotIndex.bucketKeyOf("succ"))
	mustSeed(t, pc.db, 3, old, 1500)
	mustSeed(t, pc.db, 3, cur, 800)
	require.NoError(t, pc.syncLotUsage())

	for name, want := range map[string]int64{"succ": 2300, "ops": 0} {
		view, err := m.GetLot(name)
		require.NoError(t, err)
		assert.Equal(t, want, view.Usage.SelfBytes, "%s's usage", name)
	}
	targets := pc.priorityBuckets(3)
	require.NotEmpty(t, targets)
	var total int64
	for _, tg := range targets {
		assert.Equal(t, "succ", tg.lot)
		total += tg.maxBytes
	}
	assert.Equal(t, old, targets[0].bucket, "the inherited bucket's older objects drain first")
	assert.GreaterOrEqual(t, total, int64(1300), "tier 1 may free the whole namespace overage")
}

// TestRetiredLineageWithoutHeirKeepsItsLot pins that a lineage no live lot
// covers -- a namespace the federation no longer advertises -- stays with its
// last generation, which the planner drains as expired.
func TestRetiredLineageWithoutHeirKeepsItsLot(t *testing.T) {
	pc, m := newLineageTestCache(t)
	now := time.Now().UnixMilli()
	hour := int64(3600_000)
	addGeneration(t, m, "last", now-48*hour, now-24*hour, now+hour, 1000)
	require.NoError(t, pc.RebuildLotIndex())
	id := pc.bucketIDFor(pc.lotIndex.bucketKeyOf("last"))
	mustSeed(t, pc.db, 3, id, 700)
	_, owned := pc.bucketOwners()
	require.Len(t, owned["last"], 1)
	assert.Equal(t, id, owned["last"][0].id)
	targets := pc.priorityBuckets(3)
	require.Len(t, targets, 1)
	assert.Equal(t, "last", targets[0].lot)
}
