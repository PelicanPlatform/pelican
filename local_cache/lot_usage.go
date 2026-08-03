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
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/lotman/core"
)

// defaultLotUsageSyncInterval is how often the cache pushes its per-lot byte
// usage into the lotman core when no interval is configured.
const defaultLotUsageSyncInterval = time.Minute

// aggregateUsageByLot folds per-(StorageID, bucket) byte usage into per-lot
// totals, mapping each accounting bucket id back to its lot name. Buckets with
// no known name (e.g. stale namespace-prefix buckets left over from before lot
// tracking was enabled) are skipped.
func aggregateUsageByLot(usage map[StorageUsageKey]int64, idToName map[NamespaceID]string) map[string]int64 {
	perLot := make(map[string]int64)
	for key, bytes := range usage {
		if name, ok := idToName[key.NamespaceID]; ok {
			perLot[name] += bytes
		}
	}
	return perLot
}

// syncLotUsage pushes the cache's current per-lot byte usage into the lotman
// core so quota and eviction-priority queries reflect what the cache holds. It
// reads the per-(StorageID, bucket) byte counters (the bucket is the lot when
// lot tracking is on), aggregates across storage directories, and writes the
// absolute self usage for every lot known to the core — lots with no cached
// bytes are reset to 0. Object counts are synced alongside the bytes.
//
// It is safe to call on demand (e.g. before an eviction pass) as well as on the
// periodic schedule. A no-op when lot tracking is disabled.
func (pc *PersistentCache) syncLotUsage() error {
	if pc.lotMgr == nil {
		return nil
	}

	usage, err := pc.db.GetAllUsage()
	if err != nil {
		return errors.Wrap(err, "reading cache usage for lot sync")
	}
	objCounts, err := pc.db.GetAllObjectCounts()
	if err != nil {
		return errors.Wrap(err, "reading cache object counts for lot sync")
	}

	// Reverse the persisted bucket mapping: bucket id -> lot name.
	pc.namespaceMapMu.RLock()
	idToName := make(map[NamespaceID]string, len(pc.namespaceMap))
	for name, id := range pc.namespaceMap {
		idToName[id] = name
	}
	pc.namespaceMapMu.RUnlock()

	perLotBytes := aggregateUsageByLot(usage, idToName)
	perLotObjects := aggregateUsageByLot(objCounts, idToName)

	// Write absolute self usage for every lot, so lots with no cached bytes are
	// reset to 0. Iterating the core's lots (rather than just the observed
	// buckets) is what lets a lot drop back to zero. Each update also recomputes
	// the affected ancestors' rollups.
	names, err := pc.lotMgr.ListAllLots()
	if err != nil {
		return errors.Wrap(err, "listing lots for usage sync")
	}
	for _, name := range names {
		bytes := perLotBytes[name]
		objects := perLotObjects[name]
		if err := pc.lotMgr.UpdateLotUsage(core.UsageUpdate{LotName: name, SelfBytes: &bytes, SelfObjects: &objects}, false, ""); err != nil {
			log.Warnf("lot usage sync: failed to update lot %q: %v", name, err)
		}
	}
	return nil
}

// priorityBuckets returns the accounting bucket ids to evict first within a
// storage directory, in priority order: lots past their deletion time, then
// past expiration, then over their dedicated+opportunistic quota, then over
// their dedicated quota. The result is restricted to lots that actually have
// usage in the given directory and is de-duplicated, preserving priority order.
// Implements lotEvictionPlanner.
func (pc *PersistentCache) priorityBuckets(storageID StorageID) []NamespaceID {
	if pc.lotMgr == nil {
		return nil
	}
	now := time.Now().UnixMilli()

	var lotNames []string
	appendLots := func(names []string, err error) {
		if err != nil {
			log.Warnf("lot eviction planning query failed: %v", err)
			return
		}
		lotNames = append(lotNames, names...)
	}
	// Recursive for the time-based passes so descendants of an expired/deleted
	// lot are included; hierarchical for the quota passes so the deepest
	// over-quota lots come first.
	appendLots(pc.lotMgr.LotsPastDel(now, true, false))
	appendLots(pc.lotMgr.LotsPastExp(now, true, false))
	appendLots(pc.lotMgr.LotsPastOpp(false, false, false, true))
	appendLots(pc.lotMgr.LotsPastDed(false, false, false, true))

	// Restrict to lots present in this storage directory.
	dirUsage, err := pc.db.GetDirUsage(storageID)
	if err != nil {
		log.Warnf("lot eviction planning: failed to read dir usage: %v", err)
		return nil
	}
	present := make(map[NamespaceID]bool, len(dirUsage))
	for id := range dirUsage {
		present[id] = true
	}

	pc.namespaceMapMu.RLock()
	defer pc.namespaceMapMu.RUnlock()
	seen := make(map[NamespaceID]bool)
	var out []NamespaceID
	for _, name := range lotNames {
		id, ok := pc.namespaceMap[name]
		if !ok || seen[id] || !present[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// defaultObjectCapTrimInterval is how often object-count caps are enforced when
// no interval is configured.
const defaultObjectCapTrimInterval = time.Minute

// trimObjectCaps enforces lots' max_num_objects caps as a rolling window,
// independent of disk pressure: for every lot with a finite object cap, it
// reads the per-bucket object counts (O(buckets), not O(objects)), and evicts
// the oldest excess so the lot is brought back to its cap. This is the
// mechanism behind the monitoring lot's bounded object count. A no-op when lot
// tracking is disabled.
//
// The counts follow every object created, removed or moved, but they are
// adjusted after the change commits, so one can briefly be off. A lot whose
// count says it is over its cap is therefore counted again in the LRU index,
// which is what eviction removes from, and only the excess found there is
// evicted: a count that is still high must never cost a lot objects it is
// entitled to keep.
func (pc *PersistentCache) trimObjectCaps() error {
	if pc.lotMgr == nil {
		return nil
	}
	names, err := pc.lotMgr.ListAllLots()
	if err != nil {
		return errors.Wrap(err, "listing lots for object-cap trim")
	}
	counts, err := pc.db.GetAllObjectCounts()
	if err != nil {
		return errors.Wrap(err, "reading object counts for trim")
	}
	rl := log.WithField("component", "lotObjTrim")

	// Buckets can hold inline objects (StorageID 0) as well as disk objects.
	storageIDs := append([]StorageID{StorageIDInline}, pc.eviction.dirIDs...)

	for _, name := range names {
		view, err := pc.lotMgr.GetLot(name)
		if err != nil {
			continue
		}
		objCap := view.MaxNumObjects
		// -1 is the unbounded sentinel. Treat any non-positive cap the same way:
		// a lot permitted to hold zero objects is not a meaningful configuration,
		// and honouring it literally would evict the lot's entire bucket on every
		// tick, independent of disk pressure.
		if objCap <= 0 {
			continue
		}
		pc.namespaceMapMu.RLock()
		bucket, ok := pc.namespaceMap[name]
		pc.namespaceMapMu.RUnlock()
		if !ok { // no objects ever ingested for this lot
			continue
		}

		var total int64
		for _, sid := range storageIDs {
			total += counts[StorageUsageKey{StorageID: sid, NamespaceID: bucket}]
		}
		if total <= objCap {
			continue
		}

		// Confirm against the LRU index before evicting anything.
		evictable := make(map[StorageID]int64, len(storageIDs))
		var confirmed int64
		recountFailed := false
		for _, sid := range storageIDs {
			n, err := pc.db.CountLRUEntries(sid, bucket)
			if err != nil {
				rl.Warnf("object-cap trim: counting lot %q dir %d: %v", name, sid, err)
				recountFailed = true
				break
			}
			evictable[sid] = n
			confirmed += n
		}
		if recountFailed || confirmed <= objCap {
			continue
		}

		excess := confirmed - objCap
		rl.WithFields(log.Fields{"lot": name, "objects": confirmed, "cap": objCap, "evict": excess}).Debug("trimming object-capped lot")
		for _, sid := range storageIDs {
			if excess <= 0 {
				break
			}
			want := min(excess, evictable[sid])
			if want <= 0 {
				continue
			}
			// A cap limits how many objects the lot keeps, so the trim
			// deletes rather than demoting to a cold target.
			_, count, _, _, err := pc.eviction.evictFromNamespace(rl, sid, bucket, int(want), 0, false)
			if err != nil {
				rl.Warnf("object-cap trim: evicting lot %q dir %d: %v", name, sid, err)
				continue
			}
			excess -= int64(count)
		}
	}
	return nil
}

// startObjectCapTrim runs trimObjectCaps on a fixed interval until ctx is
// cancelled. A no-op when lot tracking is disabled.
func (pc *PersistentCache) startObjectCapTrim(ctx context.Context, egrp *errgroup.Group, interval time.Duration) {
	if pc.lotMgr == nil {
		return
	}
	if interval <= 0 {
		interval = defaultObjectCapTrimInterval
	}
	egrp.Go(func() error {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				if err := pc.trimObjectCaps(); err != nil {
					log.Warnf("object-cap trim failed: %v", err)
				}
			}
		}
	})
}

// startLotUsageSync runs syncLotUsage on a fixed interval until ctx is
// cancelled. A no-op when lot tracking is disabled.
func (pc *PersistentCache) startLotUsageSync(ctx context.Context, egrp *errgroup.Group, interval time.Duration) {
	if pc.lotMgr == nil {
		return
	}
	if interval <= 0 {
		interval = defaultLotUsageSyncInterval
	}
	egrp.Go(func() error {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				// Refresh the lot index first so lots created since the last
				// tick (renewal successors, API creations) are resolvable
				// before we attribute usage. This is the only refresh after
				// startup: a new lot applies to objects stored after the next
				// tick, and objects stored before it keep the lot they had.
				if err := pc.RebuildLotIndex(); err != nil {
					log.Warnf("periodic lot index rebuild failed: %v", err)
				}
				if err := pc.syncLotUsage(); err != nil {
					log.Warnf("periodic lot usage sync failed: %v", err)
				}
			}
		}
	})
}
