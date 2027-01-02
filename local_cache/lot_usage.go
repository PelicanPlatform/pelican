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
	"sort"
	"sync"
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
// totals, mapping each accounting bucket id to the lot that owns it (see
// bucketOwners). Buckets with no owner (e.g. stale namespace-prefix buckets
// left over from before lot tracking was enabled) are skipped.
//
// A lot counts only what is held on storage of its own tier (counts reports
// whether a lot's usage on a storage ID is counted): bytes a local lot's bucket
// still holds on a tiering target, or a tiered lot's on local storage, are no
// part of the space either lot reserves.
func aggregateUsageByLot(usage map[StorageUsageKey]int64, idToName map[NamespaceID]string, counts func(lot string, sid StorageID) bool) map[string]int64 {
	perLot := make(map[string]int64)
	for key, bytes := range usage {
		name, ok := idToName[key.NamespaceID]
		if !ok || !counts(name, key.StorageID) {
			continue
		}
		perLot[name] += bytes
	}
	return perLot
}

// lotCountsOn reports whether a lot's usage on a storage ID counts toward it:
// whether the storage is in the lot's tier.
func (pc *PersistentCache) lotCountsOn(lot string, sid StorageID) bool {
	return pc.lotTier(lot) == pc.storageTier(sid)
}

// syncLotUsage pushes the cache's current per-lot byte usage into the lotman
// core so quota and eviction-priority queries reflect what the cache holds. It
// reads the per-(StorageID, bucket) byte counters (the bucket is the lot when
// lot tracking is on), aggregates across storage directories, and writes the
// absolute self usage for every lot known to the core — lots with no cached
// bytes are reset to 0. Object counts are synced alongside the bytes.
//
// Syncs run one at a time: two at once could commit out of order -- the older
// view last -- while lotPushed remembered the newer one, so a later sync would
// skip the lot the older view wrote and never correct it. A call made while
// another sync is running waits for it and then syncs, so a caller about to
// act on the usage (an eviction pass) sees the usage as of its call. The
// periodic sync uses trySyncLotUsage instead. A no-op when lot tracking is
// disabled.
func (pc *PersistentCache) syncLotUsage() error {
	if pc.lotMgr == nil {
		return nil
	}
	pc.lotPushed.running.Lock()
	defer pc.lotPushed.running.Unlock()
	return pc.syncLotUsageLocked()
}

// trySyncLotUsage is syncLotUsage for the periodic schedule: when another
// sync is running -- one before an eviction pass -- it returns at once, as
// that sync is publishing the same usage.
func (pc *PersistentCache) trySyncLotUsage() error {
	if pc.lotMgr == nil {
		return nil
	}
	if !pc.lotPushed.running.TryLock() {
		return nil
	}
	defer pc.lotPushed.running.Unlock()
	return pc.syncLotUsageLocked()
}

// syncLotUsageLocked is the sync itself; the caller holds lotPushed.running.
func (pc *PersistentCache) syncLotUsageLocked() error {

	usage, err := pc.db.GetAllUsage()
	if err != nil {
		return errors.Wrap(err, "reading cache usage for lot sync")
	}
	// Object counts are published only once a complete metadata scan has
	// settled them (see CacheDB.ObjectCountsSettled); until then the lots
	// keep the object counts they had.
	countsSettled := pc.db.ObjectCountsSettled()
	var objCounts map[StorageUsageKey]int64
	if countsSettled {
		if objCounts, err = pc.db.GetAllObjectCounts(); err != nil {
			return errors.Wrap(err, "reading cache object counts for lot sync")
		}
	}

	// Attribute each bucket to the lot that owns it: with renewal, every
	// generation of a namespace's lot shares one bucket, which counts toward
	// the generation live now (see lot_lineage.go).
	idToName, owned := pc.bucketOwners()

	perLotBytes := aggregateUsageByLot(usage, idToName, pc.lotCountsOn)
	perLotObjects := aggregateUsageByLot(objCounts, idToName, pc.lotCountsOn)

	// Write absolute self usage for every lot, so lots with no cached bytes are
	// reset to 0. Iterating the core's lots (rather than just the observed
	// buckets) is what lets a lot drop back to zero.
	names, err := pc.lotMgr.ListAllLots()
	if err != nil {
		return errors.Wrap(err, "listing lots for usage sync")
	}
	updates := make([]core.UsageUpdate, 0, len(names))
	published := make(map[string]lotUsageSnapshot, len(names))
	for _, name := range names {
		bytes := perLotBytes[name]
		objects := perLotObjects[name]
		snap := lotUsageSnapshot{bytes: bytes, objects: objects, withObjects: countsSettled}
		// A lot that owns no bucket -- a retired generation, of which the
		// store keeps two months' worth -- holds nothing; once this process
		// has published that, it is not read again.
		if _, owns := owned[name]; !owns && pc.lotPushed.matches(name, snap) {
			published[name] = snap
			continue
		}
		// Skip lots whose stored usage already matches. On a cache with many
		// namespaces most lots are unchanged between ticks, and every update
		// carries an ancestor-rollup recomputation, so this is the difference
		// between a write proportional to churn and one proportional to the
		// size of the federation.
		if view, err := pc.lotMgr.GetLot(name); err == nil &&
			view.Usage.SelfBytes == bytes && (!countsSettled || view.Usage.SelfObjects == objects) {
			published[name] = snap
			continue
		}
		published[name] = snap
		update := core.UsageUpdate{LotName: name, SelfBytes: &bytes}
		if countsSettled {
			update.SelfObjects = &objects
		}
		updates = append(updates, update)
	}
	if pc.lotPushed.beforeWrite != nil {
		pc.lotPushed.beforeWrite()
	}
	if len(updates) > 0 {
		// One transaction for the whole reconcile. In V2 the lot store *is*
		// the shared Pelican server database, and under the project DSN each
		// separate transaction is a BEGIN IMMEDIATE holding the server-wide
		// write lock.
		if err := pc.lotMgr.UpdateLotUsageBatch(updates, false, ""); err != nil {
			return errors.Wrap(err, "syncing lot usage")
		}
	}
	pc.lotPushed.set(published)
	return nil
}

// lotUsageSnapshot is the usage a sync published for one lot.
type lotUsageSnapshot struct {
	bytes, objects int64
	withObjects    bool
}

// lotPushedUsage remembers what the last lot usage sync published, so the
// next need not read back lots that cannot have changed.
type lotPushedUsage struct {
	// running is held by the sync in progress; see syncLotUsage.
	running sync.Mutex
	// beforeWrite, when set, runs after a sync has worked out its updates
	// and before it writes them.  Set only by tests.
	beforeWrite func()

	mu   sync.Mutex
	last map[string]lotUsageSnapshot
}

func (p *lotPushedUsage) matches(name string, snap lotUsageSnapshot) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	prev, ok := p.last[name]
	return ok && prev == snap
}

func (p *lotPushedUsage) set(published map[string]lotUsageSnapshot) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.last = published
}

// priorityBuckets returns the accounting buckets to evict first within a storage
// directory, in priority order: lots past their deletion time, then past
// expiration, then over their dedicated+opportunistic quota, then over their
// dedicated quota. The result is restricted to lots of the directory's tier
// that actually have usage in it and is de-duplicated, preserving priority
// order: a tiering target only ever gives up space held for tiered lots, and a
// local directory only for local ones. Implements lotEvictionPlanner.
func (pc *PersistentCache) priorityBuckets(storageID StorageID) []lotEvictionTarget {
	if pc.lotMgr == nil {
		return nil
	}
	now := time.Now().UnixMilli()

	// A lot selected because its lifetime is over may be drained completely; one
	// selected for being over a storage quota may only be drained back *to* that
	// quota. Losing that distinction means a lot 1 GB over a 5 TB reservation can
	// have terabytes taken from inside its guarantee -- which inverts the meaning
	// of a dedicated quota -- while unlotted data sits untouched.
	const unbounded int64 = -1
	type candidate struct {
		name    string
		overage int64 // bytes reclaimable lot-wide; unbounded to drain it entirely
	}
	var candidates []candidate
	appendLots := func(quotaOf func(core.LotView) int64) func([]string, error) {
		return func(names []string, err error) {
			if err != nil {
				log.Warnf("lot eviction planning query failed: %v", err)
				return
			}
			for _, name := range names {
				over := unbounded
				if quotaOf != nil {
					view, err := pc.lotMgr.GetLot(name)
					if err != nil {
						log.Warnf("lot eviction planning: reading lot %q: %v", name, err)
						continue
					}
					quota := quotaOf(*view)
					if quota < 0 { // unbounded quota: the lot cannot be over it
						continue
					}
					// Measure the overage against the lot's whole usage, not one
					// directory's share of it: a lot spread over several
					// directories is over quota as a whole, and each directory
					// contributes at most what it holds (capped below).
					over = view.Usage.SelfBytes - quota
					if over <= 0 {
						continue
					}
				}
				candidates = append(candidates, candidate{name: name, overage: over})
			}
		}
	}
	// A retired lot may only be drained in full if the data it holds is really
	// orphaned. Renewal retires a lot by minting a fresh-UUID successor on the
	// same path, so a lot being past its expiration says nothing about whether
	// the *namespace* is still wanted -- and the bytes sitting in the retired
	// lot's bucket are ordinary cached objects of a live namespace. Treat those
	// as ordinary eviction candidates instead of free-to-delete.
	stillCovered := func(name string) bool {
		if pc.lotIndex == nil {
			return false
		}
		facts, ok := pc.lotIndex.factsOf(name)
		if !ok {
			return false
		}
		tier := facts.tier
		for _, p := range facts.paths {
			if owner := pc.lotIndex.ResolveInAt(p.path, tier, now); owner != name && owner != core.DefaultLotFor(tier) {
				return true
			}
		}
		return false
	}
	// Each bucket counts toward the lot that owns it now (see
	// lot_lineage.go); a lot that owns none -- a retired generation whose
	// namespace a later generation holds -- has nothing to give up.
	_, owned := pc.bucketOwners()
	retired := func(names []string, err error) ([]string, error) {
		if err != nil {
			return nil, err
		}
		out := names[:0:0]
		for _, n := range names {
			if _, owns := owned[n]; !owns {
				continue
			}
			if stillCovered(n) {
				log.Debugf("lot eviction planning: %q is retired but its paths are covered by a live lot; not draining it wholesale", n)
				continue
			}
			out = append(out, n)
		}
		return out, nil
	}

	// Recursive for the time-based passes so descendants of an expired/deleted
	// lot are included; hierarchical for the quota passes so the deepest
	// over-quota lots come first.
	appendLots(nil)(retired(pc.lotMgr.LotsPastDel(now, true, false)))
	appendLots(nil)(retired(pc.lotMgr.LotsPastExp(now, true, false)))
	appendLots(func(v core.LotView) int64 {
		if v.DedicatedBytes < 0 || v.OpportunisticBytes < 0 {
			return unbounded
		}
		return v.DedicatedBytes + v.OpportunisticBytes
	})(pc.lotMgr.LotsPastOpp(false, false, false, true))
	appendLots(func(v core.LotView) int64 {
		return v.DedicatedBytes
	})(pc.lotMgr.LotsPastDed(false, false, false, true))

	// Restrict to lots present in this storage directory.
	dirUsage, err := pc.db.GetDirUsage(storageID)
	if err != nil {
		log.Warnf("lot eviction planning: failed to read dir usage: %v", err)
		return nil
	}

	dirTier := pc.storageTier(storageID)
	seen := make(map[NamespaceID]bool)
	var out []lotEvictionTarget
	for _, c := range candidates {
		if pc.lotTier(c.name) != dirTier {
			continue
		}
		// A lot may own several buckets: its lineage's, and buckets that
		// single generations had before lineages, which hold its oldest
		// objects and come first.
		for _, b := range owned[c.name] {
			if seen[b.id] {
				continue
			}
			usage, present := dirUsage[b.id]
			if !present {
				continue
			}
			seen[b.id] = true
			target := lotEvictionTarget{bucket: b.id, lot: c.name, maxBytes: unbounded, lotOverage: c.overage}
			if c.overage >= 0 {
				// This directory can give back at most what it holds of the
				// lot; if that is not enough, the other directories holding
				// the lot take the rest, and a later tick revisits it if it is
				// still over.
				budget := c.overage
				if budget > usage {
					budget = usage
				}
				target.maxBytes = budget
			}
			out = append(out, target)
		}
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
	// Only a lot that owns a bucket holds objects to trim; with renewal,
	// that is one generation per namespace however many the store keeps.
	_, owned := pc.bucketOwners()
	names := make([]string, 0, len(owned))
	for name := range owned {
		names = append(names, name)
	}
	sort.Strings(names)
	var err error
	// The stored counts are a cheap first look at which lots are over their
	// cap, but only once settled (see CacheDB.ObjectCountsSettled); before
	// that, every capped lot is counted in the LRU index.
	countsSettled := pc.db.ObjectCountsSettled()
	var counts map[StorageUsageKey]int64
	if countsSettled {
		if counts, err = pc.db.GetAllObjectCounts(); err != nil {
			return errors.Wrap(err, "reading object counts for trim")
		}
	}
	rl := log.WithField("component", "lotObjTrim")

	// Buckets can hold inline objects (StorageID 0) as well as disk objects.
	allStorageIDs := append([]StorageID{StorageIDInline}, pc.eviction.dirIDs...)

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
		buckets := owned[name]
		// A lot's cap covers only the objects stored in its own tier.
		storageIDs := allStorageIDs[:0:0]
		for _, sid := range allStorageIDs {
			if pc.lotCountsOn(name, sid) {
				storageIDs = append(storageIDs, sid)
			}
		}
		type place struct {
			sid    StorageID
			bucket NamespaceID
		}

		if countsSettled {
			var total int64
			for _, b := range buckets {
				for _, sid := range storageIDs {
					total += counts[StorageUsageKey{StorageID: sid, NamespaceID: b.id}]
				}
			}
			if total <= objCap {
				continue
			}
		}

		// Confirm against the LRU index before evicting anything.
		var places []place
		evictable := make(map[place]int64)
		var confirmed int64
		recountFailed := false
	count:
		for _, b := range buckets {
			for _, sid := range storageIDs {
				n, err := pc.db.CountLRUEntries(sid, b.id)
				if err != nil {
					rl.Warnf("object-cap trim: counting lot %q dir %d: %v", name, sid, err)
					recountFailed = true
					break count
				}
				pl := place{sid: sid, bucket: b.id}
				places = append(places, pl)
				evictable[pl] = n
				confirmed += n
			}
		}
		if recountFailed || confirmed <= objCap {
			continue
		}

		excess := confirmed - objCap
		rl.WithFields(log.Fields{"lot": name, "objects": confirmed, "cap": objCap, "evict": excess}).Debug("trimming object-capped lot")
		// Buckets from before lineages hold the lot's oldest objects and
		// come first (see bucketOwners).
		for _, pl := range places {
			if excess <= 0 {
				break
			}
			want := min(excess, evictable[pl])
			if want <= 0 {
				continue
			}
			// A cap limits how many objects the lot keeps, so the trim
			// deletes rather than demoting to a cold target.
			_, count, _, _, _, err := pc.eviction.evictFromNamespace(rl, pl.sid, pl.bucket, int(want), 0, false, time.Now())
			if err != nil {
				rl.Warnf("object-cap trim: evicting lot %q dir %d: %v", name, pl.sid, err)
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
				if err := pc.trySyncLotUsage(); err != nil {
					log.Warnf("periodic lot usage sync failed: %v", err)
				}
			}
		}
	})
}
